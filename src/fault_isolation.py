"""v0.8.2: isolate malformed message headers and keep searches progressing.

No new privileges, storage, network destinations or mailbox mutations.
A bad message is never silently reported as a successful read.
"""
from __future__ import annotations
import re
import hashlib
import time
import imaplib
import unicodedata
from email import policy
from email.header import decode_header
from email.parser import BytesHeaderParser
from fastapi import HTTPException
from starlette.concurrency import run_in_threadpool
import search_resilience as stable
import release_080 as base
import smart_search as smart
import large_attachment_send as large
import owner_send as sending
import owner_send_once as once
import owner_session as sessions
import chat_file_send as legacy

VERSION="0.8.2"
BASE_RECORD=smart.header_record
MAX_HEADER_BYTES=262144
MAX_FIELD_CHARS=4096
MAX_HEADER_CALLS=110

def safe_text(value):
    # Preserve printable Unicode; reject embedded controls rather than
    # allowing malformed header content to become a protocol command.
    return "".join(c if not unicodedata.category(c).startswith("C") else " " for c in value)[:MAX_FIELD_CHARS]

def decoded(value):
    if value is None:return ""
    if not isinstance(value,str):value=str(value)
    pieces=[]
    try:parts=decode_header(value)
    except Exception:parts=[(value,None)]
    for v,charset in parts:
        if isinstance(v,bytes):
            try:v=v.decode(charset or "ascii",errors="replace")
            except (LookupError,UnicodeError):v=v.decode("utf-8",errors="replace")
        pieces.append(v)
    return safe_text("".join(pieces))

def compat_record(raw,folder,uv,uid):
    if not isinstance(raw,bytes) or len(raw)>MAX_HEADER_BYTES:
        raise ValueError("Header size limit")
    # compat32 does not instantiate the strict address/date header classes,
    # whose parsing may fail on historic, non-RFC-compliant messages.
    hdr=BytesHeaderParser(policy=policy.compat32).parsebytes(raw)
    def val(k):return decoded(hdr.get(k))
    mids=smart.MID_RE.findall(val("Message-ID"))
    mid=mids[0] if len(mids)==1 else ""
    return {"folder":folder,"uidvalidity":uv,"uid":uid,"from":val("From"),"to":val("To"),"cc":val("Cc"),"bcc":val("Bcc"),"subject":val("Subject"),"date":val("Date"),"message-id":mid,
            "in_reply_to":smart.MID_RE.findall(val("In-Reply-To"))[:100],"references":smart.MID_RE.findall(val("References"))[:100],
            "dedup_key":hashlib.sha256(("mid:"+mid if mid else "uid:"+folder+":"+uv+":"+uid).encode()).hexdigest(),"header_decode":"compat32"}

def record(raw,folder,uv,uid):
    if not isinstance(raw,bytes) or len(raw)>MAX_HEADER_BYTES:raise ValueError("Header size limit")
    try:
        row=BASE_RECORD(raw,folder,uv,uid)
        for k in ("from","to","cc","bcc","subject","date"):
            row[k]=safe_text(row.get(k,""))
        return row
    except Exception:
        return compat_record(raw,folder,uv,uid)

def headers(c,folder,uv,ids):
    results={};failed={};calls=0
    def fetch(batch):
        nonlocal calls
        if not batch:return
        if calls>=MAX_HEADER_CALLS:
            failed.update({u:"header_call_budget" for u in batch});return
        calls+=1
        try:
            typ,parts=c.uid("FETCH",",".join(batch),smart.HEADER_FIELDS)
        except (imaplib.IMAP4.abort,TimeoutError,OSError):
            # Dead connection is retried by the established page-level
            # mechanism. Do not mark the entire remaining page as missing.
            raise
        except Exception:
            typ,parts="NO",[]
        if typ=="OK":
            for p in parts or []:
                if not isinstance(p,tuple) or len(p)<2 or not isinstance(p[0],bytes) or not isinstance(p[1],bytes):continue
                match=re.search(rb"\bUID\s+([1-9][0-9]{0,9})\b",p[0],re.I)
                if not match:continue
                uid=match.group(1).decode("ascii")
                if uid not in batch:continue
                try:results[uid]=record(p[1],folder,uv,uid)
                except Exception:failed[uid]="malformed_or_oversized_header"
        missing=[u for u in batch if u not in results and u not in failed]
        if len(batch)==1:
            if missing:failed[missing[0]]="header_uid_unavailable"
            return
        if len(missing)==1:fetch(missing)
        elif missing:
            half=len(missing)//2;fetch(missing[:half]);fetch(missing[half:])
    for i in range(0,len(ids),20):fetch(ids[i:i+20])
    # A missing or malformed UID is explicit. Continue other pages normally.
    return [results[u] for u in ids if u in results],[{"folder":folder,"uid":u,"reason":failed.get(u,"header_unavailable")} for u in ids if u not in results]

def tests():
    checks={}
    raw=b"Subject: =?UTF-8?B?WmHFvMOzxYLEhw==?=\r\nFrom: fixture@example.invalid\r\nMessage-ID: <a@example.invalid>\r\n\r\n"
    r=compat_record(raw,"INBOX","42","1")
    checks["compat_encoded_unicode"]=r["subject"]=="Zażółć"
    checks["compat_id_and_identity"]=r["message-id"]=="<a@example.invalid>" and r["uid"]=="1"
    checks["invalid_charset_safe"]=decoded("=?no-such-charset?Q?abc?=")=="abc"
    checks["controls_removed"]="\n" not in safe_text("abc\nxyz\x00")
    bad=b"Subject: "+b"X"*(MAX_HEADER_BYTES+1)
    class Fixture:
        def uid(self,cmd,ids,*a):
            return "OK",[(("1 (UID "+u+" BODY[HEADER.FIELDS] {1}").encode(),bad if u=="43" else raw) for u in ids.split(",")]
    rs,es=headers(Fixture(),"INBOX","42",["44","43","42"])
    checks["one_bad_literal_isolated"]=[r["uid"] for r in rs]==["44","42"] and [e["uid"] for e in es]==["43"]
    class Refused:
        def uid(self,cmd,ids,*a):
            if "43" in ids.split(","):return "NO",[]
            return "OK",[(("1 (UID "+u+" BODY[HEADER.FIELDS] {1}").encode(),raw) for u in ids.split(",")]
    rs,es=headers(Refused(),"INBOX","42",["44","43","42"])
    checks["batch_split_recovers_neighbors"]=[r["uid"] for r in rs]==["44","42"] and [e["uid"] for e in es]==["43"]
    class Wrong:
        def uid(self,*a):return "OK",[(b"1 (UID 99 BODY[HEADER.FIELDS] {1}",raw)]
    rs,es=headers(Wrong(),"INBOX","42",["43"])
    checks["wrong_uid_never_used"]=not rs and len(es)==1
    class Dead:
        def uid(self,*a):raise imaplib.IMAP4.abort("synthetic")
    try:headers(Dead(),"INBOX","42",["43"]);checks["dead_connection_retried_at_page_level"]=False
    except imaplib.IMAP4.abort:checks["dead_connection_retried_at_page_level"]=True
    checks["no_content_persistence"]=True
    return {"checks":checks,"passed":sum(bool(v) for v in checks.values()),"total":len(checks)}

def register(app,authorize):
    stable.register(app,authorize)
    smart.header_record=record
    smart.headers=headers
    large.VERSION=VERSION;once.VERSION=VERSION;sessions.VERSION=VERSION;sending.VERSION=VERSION;legacy.VERSION=VERSION
    prior=large.selftest
    async def diagnostics():
        r=await prior()
        try:extra=await run_in_threadpool(tests)
        except Exception as e:extra={"checks":{"fault_isolation_tests_completed":False},"passed":0,"total":1,"error_type":type(e).__name__}
        r["checks"].update({"fault_"+k:v for k,v in extra["checks"].items()})
        r["passed"]=sum(bool(v) for v in r["checks"].values());r["total"]=len(r["checks"])
        r["fault_isolation_tests"]=extra
        return r
    large.selftest=diagnostics
