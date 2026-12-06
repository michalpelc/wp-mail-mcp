"""WP Mail v0.6.6: opaque file ID compatibility."""
import json
from fastapi import Request
from starlette.concurrency import run_in_threadpool
import mail_oauth_v05 as auth
import mail_mcp_v05 as mail
import mail_v065 as stable
import file_input_compat as compat

def register(app, authorize):
    compat.install()
    stable.register(app, authorize)
    routes=[r for r in app.router.routes if getattr(r,"path",None)=="/mcp-mail"]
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
        if query.get("method")!="tools/call" or not isinstance(params,dict) or params.get("name")!="connection_test":
            return response
        try:
            result=json.loads(json.loads(response.body)["result"]["content"][0]["text"])
            if result.get("status")!="VERCEL_MCP_MAIL_OK":
                return response
            checks=await run_in_threadpool(compat.selftest)
            result.update({"version":compat.VERSION,"file_input_compatibility_tests":{"checks":checks,"passed":sum(checks.values()),"total":len(checks)}})
            return mail.rpc(query.get("id"),mail.text_result(result,not all(checks.values())))
        except Exception as exc:
            return mail.rpc(query.get("id"),mail.text_result({"status":"file_compatibility_test_failed","error_type":type(exc).__name__},True))
    app.add_api_route("/mcp-mail",mcp,methods=["POST","GET","DELETE"],include_in_schema=False)
