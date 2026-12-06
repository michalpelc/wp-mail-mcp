"""WP Mail v0.6.9 — bounded streaming and dynamic attachment size limits."""
import json
from fastapi import HTTPException, Request
from fastapi.responses import JSONResponse
from starlette.concurrency import run_in_threadpool
import mail_oauth_v05 as auth
import mail_mcp_v05 as mail
import mail_v068 as stable
import large_attachment_send as large
import owner_session as sessions

def register(app,authorize):
    large.install()
    stable.register(app,authorize)
    prior_renewal=sessions.renewal_allowed
    def renewal_allowed(request,response):
        if request.url.path==large.PATH and request.method=="POST":
            return response.status_code==200 and "set-cookie" not in response.headers and request.headers.get("origin")==auth.BASE and request.headers.get("sec-fetch-site")=="same-origin"
        return prior_renewal(request,response)
    sessions.renewal_allowed=renewal_allowed
    async def landing(request:Request):return await large.landing(request)
    async def redeem(request:Request):return await large.redeem(request)
    app.add_api_route(large.PATH,landing,methods=["GET"],include_in_schema=False)
    app.add_api_route(large.PATH,redeem,methods=["POST"],include_in_schema=False)
    routes=[r for r in app.router.routes if getattr(r,"path",None)=="/mcp-mail"]
    if len(routes)!=1:raise RuntimeError("Unexpected MCP route")
    endpoint=routes[0].endpoint;app.router.routes.remove(routes[0])

    async def mcp(request:Request):
        if request.method!="POST":return await endpoint(request)
        if not auth.check_token(request):return auth.auth_error()
        try:
            raw=await auth.bounded(request,250000);query=json.loads(raw)
        except (ValueError,UnicodeError):return mail.rpc_error(None,-32700,"Invalid JSON")
        if isinstance(query,dict) and query.get("jsonrpc")=="2.0" and query.get("method")=="tools/call" and "id" in query:
            params=query.get("params",{})
            if isinstance(params,dict) and params.get("name") in ("prepare_send_with_files","file_send_status"):
                try:
                    fn=large.prepare if params["name"]=="prepare_send_with_files" else large.status
                    result=await run_in_threadpool(fn,params.get("arguments",{}))
                    return mail.rpc(query["id"],mail.text_result(result))
                except HTTPException as exc:return mail.rpc(query["id"],mail.text_result({"status":"rejected","http_status":exc.status_code,"message":str(exc.detail)},True))
                except Exception:return mail.rpc(query["id"],mail.text_result({"status":"unavailable","message":"Attachment service unavailable; no message sent by MCP."},True))
        received=False
        async def receive():
            nonlocal received
            if not received:
                received=True
                return {"type":"http.request","body":raw,"more_body":False}
            return {"type":"http.disconnect"}
        params=query.get("params",{}) if isinstance(query,dict) else {}
        diagnostic=isinstance(params,dict) and isinstance(query,dict) and query.get("method")=="tools/call" and params.get("name")=="connection_test"
        scope=large.DIAGNOSTIC_SCOPE.set(auth.token()[:10]) if diagnostic else None
        try:
            response=await endpoint(Request(request.scope,receive))
            if not isinstance(query,dict) or response.status_code!=200:return response
            if query.get("method")=="tools/list":
                try:
                    envelope=json.loads(response.body)
                    new={t["name"]:t for t in large.tool_descriptions()}
                    envelope["result"]["tools"]=[new.get(t.get("name"),t) for t in envelope["result"]["tools"]]
                    return JSONResponse(envelope)
                except (KeyError,TypeError,ValueError,AttributeError):return response
            if not diagnostic:return response
            try:
                result=json.loads(json.loads(response.body)["result"]["content"][0]["text"])
                if result.get("status")!="VERCEL_MCP_MAIL_OK":return response
                checks=await large.selftest()
                result.update({"version":large.VERSION,"outgoing_attachment_max_files":large.MAX_FILES,"outgoing_attachment_raw_ceiling":large.MAX_RAW,"outgoing_attachment_mime_ceiling":large.configured_wire(),"outgoing_attachment_max_bytes":large.configured_wire()*73//100,"outgoing_body_max_bytes":large.MAX_BODY,"large_outgoing_attachment_tests":checks})
                return mail.rpc(query.get("id"),mail.text_result(result,checks["passed"]!=checks["total"]))
            except Exception as exc:return mail.rpc(query.get("id"),mail.text_result({"status":"large_attachment_test_failed","error_type":type(exc).__name__},True))
        finally:
            if scope is not None:large.DIAGNOSTIC_SCOPE.reset(scope)
    app.add_api_route("/mcp-mail",mcp,methods=["POST","GET","DELETE"],include_in_schema=False)
