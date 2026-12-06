"""Unified, owner-approved attachment delivery for WP Mail v0.7.3.

Reuse the v0.7 streaming MIME, SMTP and Sent synchronization pipeline.
WP attachment references are bound to UIDVALIDITY, UID, index and SHA-256.
No HTTP retrieval for WP references. No new storage or write privileges.
"""
from __future__ import annotations

import base64
import contextvars
import hashlib
import hmac
import json
import re
import time
from fastapi import HTTPException, Request
from fastapi.responses import JSONResponse
from starlette.concurrency import run_in_threadpool
from pydantic import ValidationError
import mail_oauth_v05 as auth
import mail_mcp_v05 as mail
import owner_send as sending
import owner_send_once as once
import owner_session as sessions
import chat_file_send as legacy
import large_attachment_send as large
import release_070 as previous
import mail_v04_core as core
import release_controls as limits

VERSION="0.7.3"
INTERNAL="wp-mail-internal://attachment"
WP_ID="wpref:"
SCOPE=contextvars.ContextVar("verified_wp_attachment_manifest",default=False)
BASE_VALIDATE=None
BASE_UNSEAL=None
BASE_BUILD=None
BASE_PREPARE=None
FIELDS={"folder","expected_uidvalidity","uid","index"}
NOTE="Show all recipients, subject, body, attachment names, sizes and hashes before offering the single-use Send via WP link. Preparation never sends. Use file_send_status for delivery and Sent-copy status."

def fail(code,message):
    raise HTTPException(code,message)

def validate_ref(value):
    if not isinstance(value,dict) or set(value)-FIELDS or not {"expected_uidvalidity","uid","index"}<=set(value):
        fail(422,"Invalid WP attachment reference")
    v={**value,"folder":value.get("folder","INBOX")}
    if not isinstance(v["folder"],str) or not re.fullmatch(r"(?:INBOX|f_[A-Za-z0-9_-]{1,400})",v["folder"]):
        fail(422,"Invalid WP folder")
    if not isinstance(v["expected_uidvalidity"],str) or not re.fullmatch(r"[1-9][0-9]{0,39}",v["expected_uidvalidity"]):
        fail(422,"Invalid UIDVALIDITY")
    if not isinstance(v["uid"],str) or not re.fullmatch(r"[1-9][0-9]{0,9}",v["uid"]) or int(v["uid"])>4294967295:
        fail(422,"Invalid WP UID")
    if type(v["index"]) is not int or not 0<=v["index"]<=10000:
        fail(422,"Invalid WP attachment index")
    return v

def ref_id(value):
    return WP_ID+base64.urlsafe_b64encode(sending.canonical(validate_ref(value))).decode("ascii").rstrip("=")

def decode_ref(value):
    if not isinstance(value,str) or not re.fullmatch(r"wpref:[A-Za-z0-9_-]{1,1200}",value):
        fail(422,"Invalid internal attachment reference")
    try:
        s=value[len(WP_ID):];ref=validate_ref(json.loads(base64.urlsafe_b64decode(s+"="*(-len(s)%4))))
        if ref_id(ref)!=value:raise ValueError
        return ref
    except (ValueError,TypeError,UnicodeError,HTTPException):
        fail(422,"Invalid internal attachment reference")

def wp_meta(ref,name,mime):
    # Reuse the established safe filename and MIME validation. The inert
    # fixture URL is only validated locally; never fetched.
    surrogate={"file_id":"file_wp_internal","download_url":"https://files.oaiusercontent.com/internal-validation-only","file_name":name,"mime_type":mime}
    # message/rfc822 and multipart are sent as opaque original bytes.
    if not isinstance(mime,str) or not re.fullmatch(legacy.MIME_RE,mime):surrogate["mime_type"]="application/octet-stream"
    checked=BASE_VALIDATE(surrogate)
    return {**checked,"file_id":ref_id(ref),"download_url":INTERNAL}

def validate_file(value):
    if isinstance(value,dict) and (value.get("download_url")==INTERNAL or str(value.get("file_id","")).startswith(WP_ID)):
        if not SCOPE.get() or set(value)-set(legacy.FILE_SCHEMA["properties"]) or value.get("download_url")!=INTERNAL:
            fail(422,"Internal WP reference requires the approved WP attachment path")
        ref=decode_ref(value.get("file_id"))
        return wp_meta(ref,value.get("file_name"),value.get("mime_type"))
    return BASE_VALIDATE(value)

def wp_read(ref):
    try:
        return limits.read_attachment(core.AttachmentRef.model_validate(ref))
    except ValidationError:
        fail(422,"Invalid WP attachment reference")

def wp_bytes(ref,reader=wp_read):
    name,mime,data=reader(validate_ref(ref))
    if not isinstance(data,bytes):fail(415,"Unsupported WP attachment bytes")
    if len(data)>large.MAX_RAW:fail(413,"WP attachment exceeds size budget")
    return name,mime,data

def stream_wp(ref,budget,sink=None,deadline=None,reader=wp_read):
    if ref.get("download_url")!=INTERNAL:
        fail(422,"Invalid internal WP source")
    wp=decode_ref(ref["file_id"])
    if deadline and time.monotonic()>deadline:fail(504,"Attachment processing deadline")
    name,mime,data=wp_bytes(wp,reader)
    if deadline and time.monotonic()>deadline:fail(504,"Attachment processing deadline")
    if wp_meta(wp,name,mime)!= {k:ref[k] for k in legacy.FILE_SCHEMA["properties"]}:
        fail(409,"WP attachment metadata changed since approval")
    if len(data)>budget:fail(413,"WP attachment exceeds remaining size budget")
    digest=hashlib.sha256()
    for i in range(0,len(data),large.CHUNK):
        if deadline and time.monotonic()>deadline:fail(504,"Attachment processing deadline")
        chunk=data[i:i+large.CHUNK]
        digest.update(chunk)
        if sink:sink(chunk)
    return len(data),digest.hexdigest()

def validate_inputs(value):
    if not isinstance(value,dict) or set(value)-{"to","cc","bcc","subject","body","files","attachments"}:
        fail(422,"Invalid unified email draft")
    wp=value.get("attachments",[]);chat=value.get("files",[])
    if not isinstance(wp,list) or not isinstance(chat,list) or not 1<=len(wp)+len(chat)<=large.MAX_FILES:
        fail(422,"Select between 1 and 20 total attachments")
    refs=[validate_ref(r) for r in wp]
    if len({ref_id(r) for r in refs})!=len(refs):fail(422,"Duplicate WP attachment selection")
    # Explicitly disallow forged internal references in native fileParams.
    for f in chat:
        if not isinstance(f,dict) or f.get("download_url")==INTERNAL or str(f.get("file_id","")).startswith(WP_ID):
            fail(422,"Invalid ChatGPT file selection")
    draft=large.normalize({**{k:v for k,v in value.items() if k not in ("attachments","files")},"files":chat})
    return draft,refs,chat

def build_manifest(draft,wp,chat,nonce,sender,cap,reader=wp_read,chat_fetch=previous.secure_stream):
    refs=[];total=0
    for ref in wp:
        name,mime,data=wp_bytes(ref,reader)
        item={**wp_meta(ref,name,mime),"size_bytes":len(data),"sha256":hashlib.sha256(data).hexdigest()}
        total+=len(data);del data
        refs.append(item)
        if total>large.MAX_RAW or large.estimate_wire(draft,nonce,sender,refs)>cap:
            fail(413,"WP attachments exceed SMTP size budget")
    if chat:
        # Reserve the exact MIME contribution of the already-selected WP files.
        wp_wire=large.estimate_wire(draft,nonce,sender,refs)-large.estimate_wire(draft,nonce,sender,[])
        refs+=large.manifest(chat,draft,nonce,sender,cap-wp_wire,chat_fetch)
    if sum(r["size_bytes"] for r in refs)>large.MAX_RAW or large.estimate_wire(draft,nonce,sender,refs)>cap:
        fail(413,"Combined attachments exceed SMTP size budget")
    return refs

def prepare(value,reader=wp_read,chat_fetch=previous.secure_stream,limit_probe=legacy.smtp_limit,credentials=None):
    if not sending.enabled():fail(403,"Owner-approved SMTP is disabled")
    draft,wp,chat=validate_inputs(value)
    if not auth.rate("chat-file-prepare",10,300):fail(429,"Too many attachment drafts")
    if credentials is None:
        from app import credentials
    sender,_=credentials()
    smtp=limit_probe()
    if not smtp.get("authenticated"):fail(503,"SMTP unavailable")
    cap=large.effective_wire(smtp.get("advertised_size_bytes"))
    nonce=auth.token()
    refs=build_manifest(draft,wp,chat,nonce,sender,cap,reader,chat_fetch)
    record={"draft":draft,"files":refs,"owner":auth.owner_version(),"nonce":nonce,"exp":int(time.time())+large.TTL,"purpose":large.PURPOSE,"wire_cap":cap}
    token=large.seal(record)
    auth.put(legacy.PENDING,auth.sha(nonce),{"owner":record["owner"],"digest":large.fingerprint(record),"exp":record["exp"]},large.TTL)
    public=[{"file_name":r["file_name"],"mime_type":r["mime_type"],"size_bytes":r["size_bytes"],"sha256":r["sha256"],"source":"wp" if r["download_url"]==INTERNAL else "chatgpt"} for r in refs]
    return {"status":"awaiting_owner_approval","message_sent":False,"direct_send_url":auth.BASE+large.PATH+"#"+once.direct_token(token),"confirmation_token":nonce,"expires_in_seconds":large.TTL,"preview":{**draft,"chat_attachments":public},"total_attachment_bytes":sum(r["size_bytes"] for r in refs),"estimated_mime_bytes":large.estimate_wire(draft,nonce,sender,refs),"effective_smtp_wire_cap_bytes":cap,"smtp_advertised_size_bytes":smtp.get("advertised_size_bytes"),"status_tool":"file_send_status","message":NOTE}

def unseal(value):
    # Only the existing HMAC/Fernet verification can authorize internal refs.
    token=SCOPE.set(True)
    try:return BASE_UNSEAL(value)
    finally:SCOPE.reset(token)

def build_wire(record,sender,out,fetch=previous.secure_stream):
    def combined(ref,budget,sink=None,deadline=None):
        if ref.get("download_url")==INTERNAL:
            return stream_wp(ref,budget,sink,deadline)
        return fetch(ref,budget,sink=sink,deadline=deadline)
    return BASE_BUILD(record,sender,out,combined)

def install():
    global BASE_VALIDATE,BASE_UNSEAL,BASE_BUILD,BASE_PREPARE
    BASE_VALIDATE=legacy.validate_file
    BASE_UNSEAL=large.unseal
    BASE_BUILD=large.build_wire
    BASE_PREPARE=large.prepare
    legacy.validate_file=validate_file
    large.unseal=unseal
    large.build_wire=build_wire

def tests():
    from io import BytesIO
    from email.parser import BytesParser
    checks={}
    payload=b"WP fixture \r\n"+bytes(range(256))
    chat_data=b"ChatGPT fixture"
    wp={"folder":"INBOX","expected_uidvalidity":"42","uid":"17","index":0}
    chat={"file_id":"file_fixture","download_url":"https://files.oaiusercontent.com/fixture","file_name":"chat.txt","mime_type":"text/plain"}
    def reader(ref):return "Załącznik.bin","application/octet-stream",payload
    def cf(ref,budget,sink=None,deadline=None):
        if len(chat_data)>budget:fail(413,"Fixture budget")
        if sink:sink(chat_data)
        return len(chat_data),hashlib.sha256(chat_data).hexdigest()
    value={"to":["fixture@example.invalid"],"subject":"Fixture","body":"Synthetic only","attachments":[wp],"files":[chat]}
    draft,refs,files=validate_inputs(value)
    nonce=auth.token();sender="sender@example.invalid"
    manifest=build_manifest(draft,refs,files,nonce,sender,100000,reader,cf)
    checks["mixed_manifest"]=len(manifest)==2 and manifest[0]["download_url"]==INTERNAL and manifest[1]["download_url"]==chat["download_url"]
    checks["original_sha256"]=manifest[0]["sha256"]==hashlib.sha256(payload).hexdigest() and manifest[1]["sha256"]==hashlib.sha256(chat_data).hexdigest()
    checks["reference_roundtrip"]=decode_ref(ref_id(wp))==wp
    record={"draft":draft,"files":manifest,"owner":auth.owner_version(),"nonce":nonce,"exp":int(time.time())+large.TTL,"purpose":large.PURPOSE,"wire_cap":100000}
    signed=once.direct_token(large.seal(record))
    checks["signed_mixed_manifest_roundtrip"]=unseal(signed)==record
    out=BytesIO()
    def combined(ref,budget,sink=None,deadline=None):
        return stream_wp(ref,budget,sink,deadline,reader) if ref["download_url"]==INTERNAL else cf(ref,budget,sink,deadline)
    recipients,size=BASE_BUILD(record,sender,out,combined)
    msg=BytesParser(policy=__import__("email").policy.default).parsebytes(out.getvalue())
    parts=list(msg.iter_attachments())
    checks["mixed_mime_bytes_exact"]=len(parts)==2 and parts[0].get_payload(decode=True)==payload and parts[1].get_payload(decode=True)==chat_data
    checks["original_unicode_name"]=parts[0].get_filename()=="Załącznik.bin"
    checks["exact_mime_budget"]=size==large.estimate_wire(draft,nonce,sender,manifest)
    checks["no_internal_source_in_mime"]=INTERNAL.encode() not in out.getvalue()
    for key,bad in (
        ("duplicate_wp",{**value,"attachments":[wp,wp]}),
        ("invalid_uid",{**value,"attachments":[{**wp,"uid":"4294967296"}]}),
        ("invalid_folder",{**value,"attachments":[{**wp,"folder":"../etc/passwd"}]}),
        ("forged_native_ref",{**value,"files":[{k:manifest[0][k] for k in legacy.FILE_SCHEMA["properties"]}]}),
        ("too_many",{**value,"attachments":[{**wp,"index":i} for i in range(20)]}),
    ):
        try:validate_inputs(bad);checks[key]=False
        except HTTPException:checks[key]=True
    try:validate_file({k:manifest[0][k] for k in legacy.FILE_SCHEMA["properties"]});checks["internal_ref_not_public"]=False
    except HTTPException:checks["internal_ref_not_public"]=True
    try:build_manifest(draft,refs,files,nonce,sender,100,reader,cf);checks["wire_limit_enforced"]=False
    except HTTPException:checks["wire_limit_enforced"]=True
    try:stream_wp(manifest[0],len(payload),reader=lambda r:("changed.bin","application/octet-stream",payload));checks["changed_name_rejected"]=False
    except HTTPException:checks["changed_name_rejected"]=True
    try:
        BASE_BUILD(record,sender,BytesIO(),lambda r,budget,sink=None,deadline=None:stream_wp(r,budget,sink,deadline,lambda rr:("Załącznik.bin","application/octet-stream",b"X"*len(payload))) if r["download_url"]==INTERNAL else cf(r,budget,sink,deadline))
        checks["changed_bytes_rejected"]=False
    except HTTPException:checks["changed_bytes_rejected"]=True
    return {"checks":checks,"passed":sum(bool(v) for v in checks.values()),"total":len(checks)}

def register(app,authorize,stable):
    stable.register(app,authorize)
    install()
    large.VERSION=VERSION;once.VERSION=VERSION;sessions.VERSION=VERSION;sending.VERSION=VERSION;legacy.VERSION=VERSION
    prior=large.selftest
    async def diagnostic():
        result=await prior()
        try:
            extra=await run_in_threadpool(tests)
        except Exception as e:
            extra={"checks":{"unified_tests_completed":False},"passed":0,"total":1,"error_type":type(e).__name__}
            if isinstance(e,HTTPException):extra["http_status"]=e.status_code;extra["detail"]=str(e.detail)[:120]
        result["checks"].update({"unified_"+k:v for k,v in extra["checks"].items()})
        result["passed"]=sum(bool(v) for v in result["checks"].values());result["total"]=len(result["checks"])
        result["unified_attachment_tests"]=extra
        return result
    large.selftest=diagnostic
    routes=[r for r in app.router.routes if getattr(r,"path",None)=="/mcp-mail"]
    if len(routes)!=1:raise RuntimeError("Unexpected MCP route")
    endpoint=routes[0].endpoint;app.router.routes.remove(routes[0])
    async def mcp(request:Request):
        if request.method!="POST":return await endpoint(request)
        if not auth.check_token(request):return auth.auth_error()
        try:raw=await auth.bounded(request,250000);query=json.loads(raw)
        except (ValueError,UnicodeError):return mail.rpc_error(None,-32700,"Invalid JSON")
        if isinstance(query,dict) and query.get("jsonrpc")=="2.0" and query.get("method")=="tools/call" and "id" in query:
            p=query.get("params",{})
            args=p.get("arguments",{}) if isinstance(p,dict) else {}
            if isinstance(args,dict) and p.get("name") in ("prepare_send","prepare_send_with_files") and args.get("attachments"):
                # Legacy prepare_send exposes only WP refs; never accepts
                # arbitrary host file objects in an unexpected field.
                if p["name"]=="prepare_send" and "files" in args:return mail.rpc(query["id"],mail.text_result({"status":"rejected","message":"Use prepare_send_with_files for ChatGPT files"},True))
                try:
                    result=await run_in_threadpool(prepare,args)
                    return mail.rpc(query["id"],mail.text_result(result))
                except HTTPException as e:return mail.rpc(query["id"],mail.text_result({"status":"rejected","http_status":e.status_code,"message":str(e.detail)},True))
                except Exception:return mail.rpc(query["id"],mail.text_result({"status":"unavailable","message":"Unified attachment preparation unavailable; no message sent"},True))
        received=False
        async def receive():
            nonlocal received
            if not received:received=True;return {"type":"http.request","body":raw,"more_body":False}
            return {"type":"http.disconnect"}
        response=await endpoint(Request(request.scope,receive))
        if not isinstance(query,dict) or query.get("method")!="tools/list" or response.status_code!=200:return response
        try:
            env=json.loads(response.body);tools=env["result"]["tools"]
            plain=next(t for t in tools if t["name"]=="prepare_send")
            native=next(t for t in tools if t["name"]=="prepare_send_with_files")
            ref_schema=plain["inputSchema"]["properties"]["attachments"]
            ref_schema["maxItems"]=large.MAX_FILES
            plain["description"]+=" For WP attachments, returns the unified file approval link and file_send_status token. No manual download needed."
            native["inputSchema"]["properties"]["attachments"]=ref_schema
            native["description"]+=" Optionally include existing WP attachment references; total count across WP and ChatGPT is 20. Use file_send_status."
            return JSONResponse(env)
        except (ValueError,KeyError,TypeError,AttributeError,StopIteration):return response
    app.add_api_route("/mcp-mail",mcp,methods=["POST","GET","DELETE"],include_in_schema=False)
