"""v0.8.1 read-only pagination resilience.

Use bounded header reads for date-only queries, including old archives. Retry a
smaller candidate page after transient IMAP errors; retain the exact cursor and
UIDVALIDITY. Never skip a failed page silently or retry SMTP.
"""
from __future__ import annotations
import time
import read_guard as guard
from fastapi import HTTPException
from starlette.concurrency import run_in_threadpool
import release_080 as base
import smart_search as smart
import large_attachment_send as large
import owner_send as sending
import owner_send_once as once
import owner_session as sessions
import chat_file_send as legacy

VERSION="0.8.1"
ORIGINAL_SCAN=base.scan
ORIGINAL_PARAMS=base.legacy_parameters
ORIGINAL_USE=base.use_local
MAX_ATTEMPTS=3

def retry_scan(norm,folder,name,before_uid=None,expected=None,factory=smart.connect,scanner=ORIGINAL_SCAN):
    size=norm["scan_limit"]
    start=time.monotonic()
    for attempt in range(MAX_ATTEMPTS):
        guard.checkpoint()
        try:
            page=scanner({**norm,"scan_limit":size},folder,name,before_uid,expected,factory)
            # If a batch returned partial header data, retry the same cursor
            # at a smaller size. No successful page advances twice.
            if not page.get("errors") or size<=1 or attempt==MAX_ATTEMPTS-1 or guard.expired() or time.monotonic()-start>=22:
                return page
        except guard.DeadlineExceeded:raise
        except HTTPException as e:
            if e.status_code not in (500,502,503,504) or attempt==MAX_ATTEMPTS-1 or size<=1 or guard.expired() or time.monotonic()-start>=22:
                raise
        except Exception:
            if attempt==MAX_ATTEMPTS-1 or size<=1 or guard.expired() or time.monotonic()-start>=22:
                raise
        size=max(1,size//2)
    raise HTTPException(503,"Header read unavailable")

def date_only(args):
    return isinstance(args,dict) and isinstance(args.get("query",""),str) and not args.get("query","").strip() and bool(args.get("since") or args.get("before"))

def use_local(args):
    return ORIGINAL_USE(args) or date_only(args)

def parameters(args):
    if not date_only(args):return ORIGINAL_PARAMS(args)
    # Reuse the legacy input validation, but do not add a dummy predicate.
    if args.get("field","text") not in ("text","body","subject","from","to"):
        raise HTTPException(422,"Unsupported search field")
    f,n,b,uv=ORIGINAL_PARAMS({**args,"field":"subject","query":"date-only-validation"})
    return f,{**n,"criteria":[]},b,uv

def tests():
    checks={}
    calls=[]
    def transient(norm,f,n,b,uv,factory):
        calls.append((norm["scan_limit"],f,b,uv))
        if norm["scan_limit"]>12:raise HTTPException(502,"Synthetic")
        return {"records":[{"uid":"9"}],"errors":[],"scanned":1,"next_before_uid":"9","uidvalidity":uv}
    norm={"scan_limit":50}
    p=retry_scan(norm,"INBOX","INBOX",20,"42",scanner=transient)
    checks["retry_smaller_same_cursor"]=calls==[(50,"INBOX",20,"42"),(25,"INBOX",20,"42"),(12,"INBOX",20,"42")] and p["next_before_uid"]=="9"
    calls.clear()
    def partial(norm,f,n,b,uv,factory):
        calls.append(norm["scan_limit"])
        return {"records":[],"errors":[{"uid":"9"}] if norm["scan_limit"]>2 else [],"scanned":1,"next_before_uid":"9","uidvalidity":uv}
    p=retry_scan({"scan_limit":8},"INBOX","INBOX",20,"42",scanner=partial)
    checks["partial_page_retry"]=calls==[8,4,2] and not p["errors"]
    calls.clear()
    def changed(*a):
        calls.append(1)
        raise HTTPException(409,"UIDVALIDITY changed")
    try:
        retry_scan(norm,"INBOX","INBOX",20,"42",scanner=changed)
        checks["uidvalidity_error_not_retried"]=False
    except HTTPException as e:checks["uidvalidity_error_not_retried"]=e.status_code==409 and len(calls)==1
    calls.clear()
    def unavailable(*a):
        calls.append(1)
        raise HTTPException(503,"Synthetic")
    try:
        retry_scan(norm,"INBOX","INBOX",20,"42",scanner=unavailable)
        checks["bounded_failure_not_success"]=False
    except HTTPException as e:checks["bounded_failure_not_success"]=e.status_code==503 and len(calls)==MAX_ATTEMPTS
    p=retry_scan({"scan_limit":8},"INBOX","INBOX",20,"42",scanner=lambda *a:{"records":[],"errors":[{"uid":"9"}],"scanned":1,"next_before_uid":"9"})
    checks["persistent_partial_explicit"]=len(p["errors"])==1
    f,n,b,uv=parameters({"before":"2006-04-10","query":"","field":"text","limit":10,"folder":"INBOX"})
    checks["date_only_no_dummy_criteria"]=f=="INBOX" and n["criteria"]==[] and n["before"]=="2006-04-10" and n["scan_limit"]==10
    checks["date_only_uses_header_scan"]=use_local({"before":"2006-04-10"})
    checks["unbounded_blank_search_preserved"]=not use_local({"query":""})
    checks["header_query_preserved"]=use_local({"query":"Allianz","field":"subject","since":"2026-11-23","before":"2026-12-03"})
    checks["body_query_preserved"]=not use_local({"query":"Allianz","field":"body","since":"2026-11-23","before":"2026-12-03"})
    try:
        parameters({"before":"2006-04-10","before_uid":10,"query":""})
        checks["continuation_requires_uidvalidity"]=False
    except HTTPException:checks["continuation_requires_uidvalidity"]=True
    return {"checks":checks,"passed":sum(bool(v) for v in checks.values()),"total":len(checks)}

def register(app,authorize):
    base.register(app,authorize)
    base.scan=retry_scan
    smart.scan=retry_scan
    base.use_local=use_local
    base.legacy_parameters=parameters
    large.VERSION=VERSION;once.VERSION=VERSION;sessions.VERSION=VERSION;sending.VERSION=VERSION;legacy.VERSION=VERSION
    prior=large.selftest
    async def diagnostics():
        r=await prior()
        try:extra=await run_in_threadpool(tests)
        except Exception as e:extra={"checks":{"resilience_tests_completed":False},"passed":0,"total":1,"error_type":type(e).__name__}
        r["checks"].update({"resilience_"+k:v for k,v in extra["checks"].items()})
        r["passed"]=sum(bool(v) for v in r["checks"].values());r["total"]=len(r["checks"])
        r["search_resilience_tests"]=extra
        return r
    large.selftest=diagnostics
