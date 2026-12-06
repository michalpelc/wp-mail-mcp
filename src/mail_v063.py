"""WP Mail v0.6.3: persistent sessions and explicit SMTP approval."""
import inspect
import json

import httpx
from fastapi import Request
from starlette.concurrency import run_in_threadpool

import english_ui as ui
import mail_oauth_v05 as auth
import mail_mcp_v05 as mail
import mail_v052 as browser
import mail_v061 as stable
import owner_send as sending
import owner_session as sessions


def replace_route(app, path, method, handler):
    matches = [
        route for route in app.router.routes
        if getattr(route, "path", None) == path
        and method in (getattr(route, "methods", None) or set())
    ]
    if len(matches) != 1:
        raise RuntimeError(f"Unexpected route configuration: {method} {path}")
    app.router.routes.remove(matches[0])
    app.add_api_route(path, handler, methods=[method], include_in_schema=False)
    return matches[0].endpoint


async def http_checks(app):
    checks = {}
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app, raise_app_exceptions=False),
        base_url=auth.BASE, follow_redirects=False, timeout=15,
    ) as client:
        response = await client.get("/panel")
        checks["dashboard_bounded_session_description"] = response.status_code == 200 and f"absolute limit: {sessions.ABSOLUTE_DAYS} days" in response.text
        response = await client.get("/passkey")
        checks["passkey_route_removed"] = response.status_code == 404
        draft = {"to":["fixture@example.invalid"],"subject":"Synthetic approval fixture","body":"PRIVATE_SYNTHETIC_DRAFT_MARKER"}
        created = await run_in_threadpool(sending.prepare, draft)
        try:
            sealed = created["approval_url"].split("#",1)[1]
            response = await client.post("/send-review",data={"sealed":sealed},headers={"Origin":auth.BASE})
            checks["approval_no_key_fields"] = response.status_code == 200 and "type=\"password\"" not in response.text and "type='password'" not in response.text
            checks["approval_requires_initial_login"] = "Open owner dashboard" in response.text and "PRIVATE_SYNTHETIC_DRAFT_MARKER" not in response.text
            checks["approval_continue_after_sign_in"] = "Continue after sign-in" in response.text
            response = await client.post("/send-review", data={"sealed":sealed,"owner_key":"invalid","bridge_token":"invalid"},headers={"Origin":auth.BASE})
            checks["approval_rejects_key_submission"] = response.status_code == 400
            response = await client.post("/send-confirm",data={"sealed":sealed,"proof":auth.token()},headers={"Origin":auth.BASE})
            checks["unauthenticated_send_rejected"] = response.status_code == 403
            # Synthetic valid owner session, no real login credentials and no send.
            from fastapi.responses import Response
            from http.cookies import SimpleCookie
            synthetic = sessions.create_session(Response())
            jar = SimpleCookie()
            jar.load(synthetic.headers["set-cookie"])
            sid = jar[browser.COOKIE].value
            try:
                client.cookies.set(browser.COOKIE,sid,domain=auth.HOST,path="/")
                response = await client.post("/send-review",data={"sealed":sealed},headers={"Origin":auth.BASE})
                checks["active_session_direct_review"] = response.status_code == 200 and "PRIVATE_SYNTHETIC_DRAFT_MARKER" in response.text and "Send message" in response.text
                checks["active_session_no_key_fields"] = "type=\"password\"" not in response.text and "type='password'" not in response.text
                # The same active session must receive 410 for an unknown
                # capability. No file record or mailbox UID is accessed.
                response = await client.post("/fetch-file", data={"capability": auth.token()}, headers={"Origin":auth.BASE})
                checks["unknown_redemption_with_session_rejected"] = response.status_code == 410
                state = await run_in_threadpool(sending.status,{"draft":draft,"confirmation_token":created["confirmation_token"]})
                checks["review_did_not_send"] = state.get("status") == "awaiting_owner_approval" and state.get("message_sent") is False
                response = await client.post("/logout",headers={"Origin":auth.BASE})
                checks["logout_revokes_session"] = response.status_code == 303 and auth.get("browser",auth.sha(sid)) is None
            finally:
                await run_in_threadpool(auth.redis,"DEL",sessions.session_key(sid))
        finally:
            await run_in_threadpool(auth.redis,"DEL",auth.storage(sending.PENDING,auth.sha(created["confirmation_token"])))
    return checks


def register(app, authorize):
    sending.VERSION = sessions.VERSION
    # Keep historical fixture constants intact; install the actual new
    # session writer before registering OAuth and panel handlers.
    browser.cookie_set = sessions.create_session
    stable.register(app, authorize)

    async def review(request: Request):
        return await sessions.review(request)

    replace_route(app, "/send-review", "POST", review)
    panel_routes = [r for r in app.router.routes if getattr(r,"path",None)=="/panel" and "GET" in (getattr(r,"methods",None) or set())]
    if len(panel_routes) != 1:
        raise RuntimeError("Unexpected dashboard route")
    panel = panel_routes[0].endpoint

    async def dashboard(request: Request):
        if not browser.session(request):
            return sessions.login_page()
        response = panel(request)
        return await response if inspect.isawaitable(response) else response

    replace_route(app, "/panel", "GET", dashboard)

    @app.middleware("http")
    async def renew_session(request, call_next):
        response = await call_next(request)
        return await sessions.renew_response(request, response)

    routes = [r for r in app.router.routes if getattr(r,"path",None)=="/mcp-mail"]
    if len(routes) != 1:
        raise RuntimeError("Unexpected MCP route")
    endpoint = routes[0].endpoint
    app.router.routes.remove(routes[0])

    async def mcp(request: Request):
        if request.method != "POST":
            return await endpoint(request)
        if not auth.check_token(request):
            return auth.auth_error()
        try:
            raw = await auth.bounded(request,250000)
            query = json.loads(raw)
        except (ValueError,UnicodeError):
            return mail.rpc_error(None,-32700,"Invalid JSON")
        received = False
        async def receive():
            nonlocal received
            if not received:
                received = True
                return {"type":"http.request","body":raw,"more_body":False}
            return {"type":"http.disconnect"}
        response = await endpoint(Request(request.scope,receive))
        if not isinstance(query,dict) or query.get("method")!="tools/call" or response.status_code!=200:
            return response
        params = query.get("params",{})
        if not isinstance(params,dict) or params.get("name")!="connection_test":
            return response
        try:
            result = json.loads(json.loads(response.body)["result"]["content"][0]["text"])
            if result.get("status") != "VERCEL_MCP_MAIL_OK":
                return response
            checks = await run_in_threadpool(sessions.selftest)
            checks.update(await http_checks(app))
            result.update({
                "version":sessions.VERSION,
                "browser_session_days":sessions.SESSION_DAYS,
                "browser_session_absolute_days":sessions.ABSOLUTE_DAYS,
                "browser_session_hours":sessions.SESSION_DAYS * 24,
                "browser_session_renewal_days":sessions.RENEW_AFTER // 86400,
                "approval_link_ttl_seconds":sending.TTL,
                "passkey_required":False,
                "persistent_session_tests":{"checks":checks,"passed":sum(checks.values()),"total":len(checks)},
            })
            return mail.rpc(query.get("id"),mail.text_result(result,not all(checks.values())))
        except Exception as exc:
            return mail.rpc(query.get("id"),mail.text_result({"status":"session_test_failed","error_type":type(exc).__name__},True))

    app.add_api_route("/mcp-mail",mcp,methods=["POST","GET","DELETE"],include_in_schema=False)
