"""v0.8.3.1: fixed release diagnostics and streaming Sent metadata.
Existing authenticated diagnostic tool only; no new endpoint or privileges.
"""
from __future__ import annotations
import ast,hashlib,json,re,os
from pathlib import Path
from datetime import date,datetime,timedelta
from zoneinfo import ZoneInfo
from fastapi import HTTPException,Request
from fastapi.responses import JSONResponse
from starlette.concurrency import run_in_threadpool
import fault_isolation as stable
import release_070 as delivery
import sent_sync as sent
import smart_search as smart
import large_attachment_send as large
import owner_send as sending
import owner_send_once as once
import owner_session as sessions
import chat_file_send as legacy
import mail_oauth_v05 as auth
import mail_mcp_v05 as mail
VERSION="0.8.3.1"
EXPECTED={"connection_test","backend_connection_test","mail_status","list_folders","list_recent_messages","search_messages","read_message","read_messages","attachment_info","download_attachment","read_attachment","list_archive","extract_archive","prepare_send","send_message","prepare_send_with_files","file_send_status","smart_search_messages","read_thread"}

def bind_archive_context(record):
    scope=sent.SCOPE.get()
    if scope is None or not isinstance(record,dict):return
    nonce=record.get("nonce");draft=record.get("draft")
    if isinstance(nonce,str) and re.fullmatch(r"[A-Za-z0-9_-]{43}",nonce) and isinstance(draft,dict):
        scope["nonce"]=nonce
        bcc=draft.get("bcc",[])
        scope["bcc"]=list(bcc) if isinstance(bcc,list) else []

def archive_context_wrapper(fn):
    def wrapped(record,*args,**kwargs):
        bind_archive_context(record)
        return fn(record,*args,**kwargs)
    return wrapped

def source_inventory():
    modules=[];syntax_errors=[];review=[]
    for p in sorted(Path(__file__).resolve().parent.glob("*.py")):
        try:
            raw=p.read_bytes()
            tree=ast.parse(raw,filename=p.name)
            modules.append([p.name,len(raw),hashlib.sha256(raw).hexdigest()])
            for node in ast.walk(tree):
                if not isinstance(node,ast.Call):continue
                f=node.func
                if isinstance(f,ast.Name) and f.id in ("eval","exec"):
                    review.append([p.name,node.lineno,f.id])
                if isinstance(f,ast.Attribute):
                    owner=f.value.id if isinstance(f.value,ast.Name) else ""
                    if f.attr in ("expunge","uid_expunge","system","popen") or (f.attr=="loads" and owner=="pickle") or (f.attr in ("copy","delete","store","move") and owner in ("imap","client","connection","conn","c","mailbox","imap_client")):
                        review.append([p.name,node.lineno,f.attr])
        except (OSError,SyntaxError):syntax_errors.append(p.name)
    digest=hashlib.sha256(json.dumps(modules,separators=(",",":"),ensure_ascii=True).encode()).hexdigest()
    return {"python_modules":len(modules),"syntax_errors":syntax_errors,"manifest_sha256":digest,"review_candidates":review[:80],"review_candidates_total":len(review),"scope":"AST syntax and selected call inventory; not an independent security audit"}

def tests():
    checks={};errors={}
    def test(name,fn):
        try:checks[name]=bool(fn())
        except Exception as e:checks[name]=False;errors[name]=type(e).__name__
    def context_fixture():
        scope={};tok=sent.SCOPE.set(scope)
        try:
            calls=[]
            def spy(record,*a,**k):
                calls.append(record);return dict(scope)
            result=archive_context_wrapper(spy)({"nonce":"A"*43,"draft":{"bcc":["hidden@example.invalid"]}})
            return result.get("nonce")=="A"*43 and result.get("bcc")==["hidden@example.invalid"] and len(calls)==1
        finally:sent.SCOPE.reset(tok)
    def invalid_fixture():
        scope={};tok=sent.SCOPE.set(scope)
        try:
            bind_archive_context({"nonce":"bad","draft":{"bcc":["hidden@example.invalid"]}})
            return "nonce" not in scope
        finally:sent.SCOPE.reset(tok)
    test("streaming_archive_context_bound_once",context_fixture)
    test("invalid_reference_not_bound",invalid_fixture)
    test("context_reset",lambda:sent.SCOPE.get() is None)
    try:
        inv=source_inventory()
        checks["python_source_syntax_valid"]=not inv.get("syntax_errors") and inv.get("python_modules",0)>0
    except Exception as e:
        inv={"status":"unavailable","error_type":type(e).__name__}
        checks["python_source_syntax_valid"]=False;errors["source_inventory"]=type(e).__name__
    return {"checks":checks,"passed":sum(checks.values()),"total":len(checks),"errors":errors,"source_inventory":inv}

async def rpc_request(endpoint,request,method,params=None):
    query={"jsonrpc":"2.0","id":"release-readiness","method":method}
    if params is not None:query["params"]=params
    raw=json.dumps(query,separators=(",",":")).encode()
    received=False
    async def receive():
        nonlocal received
        if not received:
            received=True;return {"type":"http.request","body":raw,"more_body":False}
        return {"type":"http.disconnect"}
    r=await endpoint(Request(request.scope,receive))
    if r.status_code!=200:raise HTTPException(503,"MCP diagnostic request failed")
    data=json.loads(r.body)
    if "error" in data or data.get("result",{}).get("isError"):raise HTTPException(503,"MCP diagnostic response rejected")
    return data["result"]

def contract_result(raw):
    """Treat malformed tool catalog data as a failed contract, not a pass."""
    tools=raw.get("tools") if isinstance(raw,dict) else None
    if not isinstance(tools,list):tools=[]
    valid=[t for t in tools if isinstance(t,dict) and isinstance(t.get("name"),str)]
    names=[t["name"] for t in valid]; by={t["name"]:t for t in valid}
    def schema(name):
        x=by.get(name,{}).get("inputSchema")
        return x if isinstance(x,dict) else {}
    def props(name):
        x=schema(name).get("properties")
        return x if isinstance(x,dict) else {}
    def annotation(name,key,value):
        x=by.get(name,{}).get("annotations")
        return isinstance(x,dict) and x.get(key) is value
    read_only=all(annotation(n,"readOnlyHint",True) for n in ("smart_search_messages","read_thread"))
    mixed=all(k in props("prepare_send_with_files") for k in ("files","attachments"))
    status_only=all(annotation(n,"readOnlyHint",True) for n in ("send_message","file_send_status"))
    schemas_valid=all(schema(n).get("type")=="object" and isinstance(schema(n).get("properties"),dict) for n in names)
    nondestructive=all(annotation(n,"destructiveHint",False) for n in names)
    prepare_write_hint=annotation("prepare_send_with_files","readOnlyHint",False)
    malformed=len(tools)-len(valid)
    ok=(not malformed and set(names)==EXPECTED and len(names)==len(EXPECTED) and read_only and mixed and status_only and schemas_valid and nondestructive and prepare_write_hint)
    return {"status":"pass" if ok else "partial","server_tool_count":len(tools),"expected_tool_count":len(EXPECTED),"missing":sorted(EXPECTED-set(names)),"unexpected":sorted(set(names)-EXPECTED),"duplicate_names":len(names)-len(set(names)),"malformed_entries":malformed,"new_tools_read_only":read_only,"mixed_attachment_schema":mixed,"status_tools_read_only":status_only,"schemas_valid":schemas_valid,"all_nondestructive":nondestructive,"file_preparation_write_hint":prepare_write_hint}

async def contract(endpoint,request):
    return contract_result(await rpc_request(endpoint,request,"tools/list",{}))

# Bound diagnostic work across midnight and paginate without hiding incomplete coverage.
FIXTURE_MAX_PAGES=3

def fixture_row_valid(row):
    if not isinstance(row,dict):return False
    if not isinstance(row.get("uid"),str) or not re.fullmatch(r"[1-9][0-9]{0,9}",row["uid"]):return False
    if not isinstance(row.get("uidvalidity"),str) or not re.fullmatch(r"[1-9][0-9]{0,39}",row["uidvalidity"]):return False
    mid=row.get("message-id","")
    if not isinstance(mid,str) or (mid and not smart.MID_RE.fullmatch(mid)):return False
    return all(isinstance(row.get(k,[]),list) and all(isinstance(v,str) and smart.MID_RE.fullmatch(v) for v in row.get(k,[])) for k in ("in_reply_to","references"))

async def fixture_pages(endpoint,request,name,args):
    rows=[]; seen=set(); cursor=None; errors=0
    for _ in range(FIXTURE_MAX_PAGES):
        page=await smart.rpc_call(endpoint,request,name,{**args,**({"cursor":cursor} if cursor else {})})
        if not isinstance(page,dict):return rows,False,errors+1
        messages=page.get("messages"); page_errors=page.get("errors",[]); total=page.get("errors_total",0)
        if not isinstance(messages,list) or not isinstance(page_errors,list) or type(total) is not int or total<0 or type(page.get("complete")) is not bool or "next_cursor" not in page:
            return rows,False,errors+1
        good=[row for row in messages if fixture_row_valid(row)]
        rows.extend(good)
        errors=max(errors+len(page_errors),total)+len(messages)-len(good)
        cursor=page["next_cursor"]
        if cursor is None:
            return rows,page["complete"] and errors==0,errors
        if page["complete"] or not isinstance(cursor,str) or not cursor or cursor in seen:
            return rows,False,errors+1
        seen.add(cursor)
    return rows,False,errors

def fixture_window(today=None):
    # Optional operator-maintained synthetic fixture date; no historic mailbox
    # scan and no account-specific date embedded in distributable source.
    raw=os.getenv("WP_DIAGNOSTIC_FIXTURE_DATE", "")
    if raw:
        if not re.fullmatch(r"\d{4}-\d{2}-\d{2}",raw):raise ValueError("Invalid fixture date")
        day=date.fromisoformat(raw)
        return day.isoformat(),(day+timedelta(days=1)).isoformat()
    today=today or datetime.now(ZoneInfo("Europe/Warsaw")).date()
    return (today-timedelta(days=1)).isoformat(),(today+timedelta(days=1)).isoformat()

async def fixture_thread(endpoint,request,today=None):
    try: since,before=fixture_window(today)
    except (ValueError,OverflowError):return {"status":"configuration_invalid","matched":0,"errors":1}
    args={"scope":"selected","folders":["INBOX"],"since":since,"before":before,"criteria":[{"field":"subject","query":"E2E-RC-WP-ATTACHMENTS-"}],"scan_limit":100}
    rows,search_complete,search_errors=await fixture_pages(endpoint,request,"smart_search_messages",args)
    ids={r.get("message-id"):r for r in rows if r.get("message-id")}
    pair=None
    for r in rows:
        for mid in r.get("in_reply_to",[])+r.get("references",[]):
            if mid in ids and mid!=r.get("message-id"):
                pair=(r,ids[mid]);break
        if pair:break
    if not pair:return {"status":"fixture_missing" if search_complete else "partial","matched":len(rows),"candidate_scan_complete":search_complete,"errors":search_errors}
    child,parent=pair
    trows,thread_complete,thread_errors=await fixture_pages(endpoint,request,"read_thread",{"scope":"selected","folders":["INBOX"],"since":args["since"],"before":args["before"],"scan_limit":100,"folder":"INBOX","uid":child["uid"],"expected_uidvalidity":child["uidvalidity"]})
    found={r.get("message-id") for r in trows}
    ok=child["message-id"] in found and parent["message-id"] in found
    return {"status":"pass" if ok and search_complete and thread_complete else "partial","synthetic_matches":len(rows),"search_complete":search_complete,"thread_complete":thread_complete,"child_found":child["message-id"] in found,"parent_found":parent["message-id"] in found,"thread_errors":thread_errors,"search_errors":search_errors,"unique_fixture_ids":len(ids)}

def register(app,authorize):
    stable.register(app,authorize)
    delivery.BASE_SEND_ONCE=archive_context_wrapper(delivery.BASE_SEND_ONCE)
    large.VERSION=VERSION;once.VERSION=VERSION;sessions.VERSION=VERSION;sending.VERSION=VERSION;legacy.VERSION=VERSION
    prior=large.selftest
    async def diagnostics():
        r=await prior()
        extra=await run_in_threadpool(tests)
        r["checks"].update({"readiness_"+k:v for k,v in extra["checks"].items()})
        r["passed"]=sum(bool(v) for v in r["checks"].values());r["total"]=len(r["checks"])
        r["release_readiness_tests"]=extra
        return r
    large.selftest=diagnostics
    routes=[r for r in app.router.routes if getattr(r,"path",None)=="/mcp-mail"]
    if len(routes)!=1:raise RuntimeError("Unexpected MCP route")
    endpoint=routes[0].endpoint;app.router.routes.remove(routes[0])
    async def mcp(request:Request):
        if request.method!="POST":return await endpoint(request)
        if not auth.check_token(request):return auth.auth_error()
        try:raw=await auth.bounded(request,250000);query=json.loads(raw)
        except (ValueError,UnicodeError):return mail.rpc_error(None,-32700,"Invalid JSON")
        received=False
        async def receive():
            nonlocal received
            if not received:
                received=True;return {"type":"http.request","body":raw,"more_body":False}
            return {"type":"http.disconnect"}
        response=await endpoint(Request(request.scope,receive))
        if not isinstance(query,dict) or query.get("method")!="tools/call" or response.status_code!=200:return response
        p=query.get("params",{})
        if not isinstance(p,dict) or p.get("name")!="backend_connection_test":return response
        try:
            env=json.loads(response.body);content=env["result"]["content"][0];result=json.loads(content["text"])
            if env["result"].get("isError"):return response
            for name,fn in (("mcp_contract",contract),("synthetic_thread",fixture_thread)):
                try:result[name]=await fn(endpoint,request)
                except Exception as e:result[name]={"status":"failed","error_type":type(e).__name__}
            result["version"]=VERSION
            content["text"]=json.dumps(result,ensure_ascii=False,separators=(",",":"))
            return JSONResponse(env)
        except (ValueError,KeyError,TypeError,AttributeError):return response
    app.add_api_route("/mcp-mail",mcp,methods=["POST","GET","DELETE"],include_in_schema=False)
