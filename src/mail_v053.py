"""v0.5.3: structured encrypted attachment errors and bounded read-only retry."""
import asyncio, json, os, re
from contextvars import ContextVar
import httpx
from fastapi import Request
from fastapi.responses import Response
import mail_v052 as stable
import mail_mcp_v05 as mail
import mail_oauth_v05 as auth

VERSION="0.5.3"
ATTACHMENT_PATHS={"/mail/attachment/read","/mail/attachment/chunk","/mail/attachment/zip/chunk"}
RETRY_CODES={502,503,504}
LAST_ERROR=ContextVar("wp_attachment_safe_error",default=None)

def classify(path,status,payload,args):
    # Only interpret application-level, explicitly password-related errors.
    # Never use Pydantic error input, raw exception output or submitted passwords.
    if path not in ATTACHMENT_PATHS or status not in (400,403,422) or not isinstance(payload,dict):return None
    d=payload.get("detail",payload)
    if isinstance(d,str):s=d.lower()
    elif isinstance(d,dict):
        s=" ".join(str(d.get(k,"")) for k in ("code","status","error","message","reason") if isinstance(d.get(k),str)).lower()
    else:return None
    s=re.sub(r"[_-]+"," ",s)[:1000]
    if ("office" in s or "docx" in s or "xlsx" in s or "pptx" in s) and ("encrypt" in s or "password" in s):
        return {"status":"encrypted_office_unsupported","message":"Download the original encrypted Office file; in-chat decryption is not implemented."}
    if not (("password" in s and any(x in s for x in ("require","invalid","incorrect","wrong","missing","bad","protect","encrypt","decrypt","needed","not correct"))) or ("encrypt" in s and any(x in s for x in ("pdf","zip","archive")))):
        return None
    is_zip=path.endswith("/zip/chunk") or "zip" in s or "archive" in s
    if "pdf" in s and path.endswith("/read"):
        kind="pdf"; field="member_password" if args.get("member_index") is not None else "password"
    elif is_zip:
        kind="zip";field="password"
    else:
        kind="pdf" if path.endswith("/read") and args.get("member_index") is None else "document";field="password"
    supplied=bool(args.get(field))
    wrong=any(x in s for x in ("invalid","incorrect","wrong","bad","not correct","decrypt"))
    state="password_invalid" if supplied and wrong else "password_required"
    return {"status":state,"password_type":kind,"password_field":field,"message":"Ask the user in chat for the password of this specific file. Do not guess or retry automatically. Retry only after the user supplies it."}

def retry_allowed(path,status,attempt):
    return path in ATTACHMENT_PATHS and status in RETRY_CODES and attempt==0

async def send_internal(app,method,path,args=None):
    if path not in ATTACHMENT_PATHS:return await send_internal.previous(app,method,path,args)
    if method!="POST":return {"status":"backend_error","http_status":405},False
    a=args or {}
    # Use the same context gate as the already deployed in-process REST bridge.
    # No external network URL is derived from tool arguments.
    flag=stable.INTERNAL.set(True)
    try:
        headers={"Authorization":"Bearer "+os.environ["WP_BRIDGE_TOKEN"]}
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app,raise_app_exceptions=False),base_url=auth.BASE,timeout=60) as client:
            for attempt in range(2):
                try:r=await client.post(path,json=a,headers=headers)
                except httpx.TransportError:
                    if attempt==0:await asyncio.sleep(.2);continue
                    return {"status":"backend_error","http_status":502},False
                if retry_allowed(path,r.status_code,attempt):
                    print("MAIL_ATTACHMENT transient_retry",flush=True)
                    await asyncio.sleep(.2);continue
                try:d=r.json()
                except ValueError:d=None
                if 200<=r.status_code<300 and d is not None:return d,True
                safe=classify(path,r.status_code,d,a)
                if safe:
                    LAST_ERROR.set(safe)
                    print("MAIL_ATTACHMENT "+safe["status"],flush=True)
                elif r.status_code==422:
                    print("MAIL_ATTACHMENT unclassified_validation_error",flush=True)
                return {"status":"backend_error","http_status":r.status_code},False
    finally:stable.INTERNAL.reset(flag)
    return {"status":"backend_error","http_status":502},False

def checks():
    p="/mail/attachment/read"; z="/mail/attachment/zip/chunk"
    def c(path,status,detail,args=None):return classify(path,status,{"detail":detail},args or {})
    return {
     "pdf_password_required":(c(p,422,"PDF password required") or {}).get("status")=="password_required",
     "pdf_wrong_password":(c(p,422,"PDF password invalid",{"password":"synthetic"}) or {}).get("status")=="password_invalid",
     "zip_password_required":(c(z,422,"ZIP password required") or {}).get("password_type")=="zip",
     "nested_pdf_password_field":(c(p,422,"PDF password required",{"member_index":0,"password":"synthetic"}) or {}).get("password_field")=="member_password",
     "structured_error":(c(p,422,{"code":"password_required"}) or {}).get("status")=="password_required",
     "generic_validation_not_password":c(p,422,"UID invalid") is None,
     "validation_input_not_inspected":c(p,422,[{"input":"password required"}]) is None,
     "wrong_endpoint_not_classified":c("/mail/status",422,"password required") is None,
     "server_error_not_password":c(p,502,"password required") is None,
     "office_not_misclassified":(c(p,422,"encrypted Office document") or {}).get("status")=="encrypted_office_unsupported",
     "read_retry_once":retry_allowed(p,502,0) and not retry_allowed(p,502,1),
     "no_retry_password":not retry_allowed(p,422,0),
     "no_retry_send":not retry_allowed("/mail/send",502,0),
     "no_retry_auth":not retry_allowed(p,401,0),
    }

def register(app,authorize):
    stable.VERSION=VERSION
    stable.register(app,authorize)
    send_internal.previous=mail.internal
    mail.internal=send_internal
    matches=[r for r in app.router.routes if getattr(r,"path",None)=="/mcp-mail"]
    if len(matches)!=1:raise RuntimeError("Unexpected MCP route")
    endpoint=matches[0].endpoint
    app.router.routes.remove(matches[0])
    async def mcp(request:Request):
        if request.method!="POST":return await endpoint(request)
        if not auth.check_token(request):return auth.auth_error()
        try:
            raw=await auth.bounded(request,250000)
            q=json.loads(raw)
        except (ValueError,UnicodeError):return mail.rpc_error(None,-32700,"Invalid JSON")
        sent=False
        async def receive():
            nonlocal sent
            if not sent:
                sent=True
                return {"type":"http.request","body":raw,"more_body":False}
            return {"type":"http.disconnect"}
        flag=LAST_ERROR.set(None)
        try:
            response=await endpoint(Request(request.scope,receive))
            safe=LAST_ERROR.get()
            if not isinstance(q,dict) or q.get("method")!="tools/call" or response.status_code!=200:return response
            p=q.get("params",{}); name=p.get("name") if isinstance(p,dict) else None
            try:
                envelope=json.loads(response.body)
                result=json.loads(envelope["result"]["content"][0]["text"])
            except (KeyError,IndexError,TypeError,ValueError,AttributeError):return response
            if safe and name in ("read_attachment","download_attachment","extract_archive") and isinstance(result,dict) and result.get("status")=="backend_error":
                return mail.rpc(q.get("id"),mail.text_result(safe))
            if name=="connection_test" and isinstance(result,dict) and result.get("status")=="VERCEL_MCP_MAIL_OK":
                c=checks()
                result["attachment_selftest"]=c
                result["attachment_selftest_passed"]=sum(c.values())
                result["attachment_selftest_total"]=len(c)
                return mail.rpc(q.get("id"),mail.text_result(result,not all(c.values()) or result.get("selftest_passed")!=result.get("selftest_total")))
            return response
        finally:LAST_ERROR.reset(flag)
    app.add_api_route("/mcp-mail",mcp,methods=["POST","GET","DELETE"],include_in_schema=False)
