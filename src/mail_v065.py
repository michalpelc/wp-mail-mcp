"""WP Mail v0.6.5: ChatGPT-uploaded file attachments."""
import json

from fastapi import HTTPException, Request
from fastapi.responses import JSONResponse
from starlette.concurrency import run_in_threadpool

import mail_oauth_v05 as auth
import mail_mcp_v05 as mail
import mail_v064 as stable
import owner_send_once as once
import owner_session as sessions
import chat_file_send as files


def register(app, authorize):
    once.VERSION = files.VERSION
    stable.register(app, authorize)
    prior_renewal = sessions.renewal_allowed

    def renewal_allowed(request, response):
        if request.url.path == files.PATH and request.method == "POST":
            return response.status_code == 200 and "set-cookie" not in response.headers and request.headers.get("origin") == auth.BASE and request.headers.get("sec-fetch-site") == "same-origin"
        return prior_renewal(request, response)

    sessions.renewal_allowed = renewal_allowed

    async def landing(request: Request):
        return await files.landing(request)

    async def redeem(request: Request):
        return await files.redeem(request)

    app.add_api_route(files.PATH, landing, methods=["GET"], include_in_schema=False)
    app.add_api_route(files.PATH, redeem, methods=["POST"], include_in_schema=False)
    routes = [r for r in app.router.routes if getattr(r,"path",None)=="/mcp-mail"]
    if len(routes)!=1:
        raise RuntimeError("Unexpected MCP route")
    endpoint=routes[0].endpoint
    app.router.routes.remove(routes[0])

    async def mcp(request: Request):
        if request.method!="POST":
            return await endpoint(request)
        if not auth.check_token(request):
            return auth.auth_error()
        try:
            raw=await auth.bounded(request,250000)
            query=json.loads(raw)
        except (ValueError,UnicodeError):
            return mail.rpc_error(None,-32700,"Invalid JSON")
        if isinstance(query,dict) and query.get("jsonrpc")=="2.0" and query.get("method")=="tools/call" and "id" in query:
            params=query.get("params",{})
            if isinstance(params,dict) and params.get("name") in ("prepare_send_with_files","file_send_status"):
                try:
                    fn=files.prepare if params["name"]=="prepare_send_with_files" else files.status
                    result=await run_in_threadpool(fn,params.get("arguments",{}))
                    return mail.rpc(query["id"],mail.text_result(result))
                except HTTPException as exc:
                    return mail.rpc(query["id"],mail.text_result({"status":"rejected","http_status":exc.status_code,"message":str(exc.detail)},True))
                except Exception:
                    return mail.rpc(query["id"],mail.text_result({"status":"unavailable","message":"Attachment service unavailable; no message sent by MCP."},True))
        received=False

        async def receive():
            nonlocal received
            if not received:
                received=True
                return {"type":"http.request","body":raw,"more_body":False}
            return {"type":"http.disconnect"}

        response=await endpoint(Request(request.scope,receive))
        if not isinstance(query,dict) or response.status_code!=200:
            return response
        params=query.get("params",{})
        if query.get("method")=="tools/list":
            try:
                envelope=json.loads(response.body)
                envelope["result"]["tools"].extend(files.tool_descriptions())
                return JSONResponse(envelope)
            except (KeyError,TypeError,ValueError,AttributeError):
                return response
        if query.get("method")!="tools/call" or not isinstance(params,dict) or params.get("name")!="connection_test":
            return response
        try:
            result=json.loads(json.loads(response.body)["result"]["content"][0]["text"])
            if result.get("status")!="VERCEL_MCP_MAIL_OK":
                return response
            checks=await files.selftest()
            result.update({
                "version":files.VERSION,
                "chat_file_inputs":True,
                "outgoing_attachment_max_bytes":files.MAX_BYTES,
                "outgoing_attachment_max_files":files.MAX_FILES,
                "chat_file_tests":{"checks":checks,"passed":sum(checks.values()),"total":len(checks)},
                "smtp_attachment_limit":await run_in_threadpool(files.smtp_limit),
            })
            return mail.rpc(query.get("id"),mail.text_result(result,not all(checks.values())))
        except Exception as exc:
            return mail.rpc(query.get("id"),mail.text_result({"status":"chat_file_test_failed","error_type":type(exc).__name__},True))

    app.add_api_route("/mcp-mail",mcp,methods=["POST","GET","DELETE"],include_in_schema=False)
