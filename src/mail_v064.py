"""WP Mail release entry point: one-click SMTP delivery."""
from __future__ import annotations

import json

from fastapi import Request
from starlette.concurrency import run_in_threadpool

import mail_oauth_v05 as auth
import mail_mcp_v05 as mail
import mail_v063 as stable
import owner_send as sending
import owner_session as sessions
import owner_send_once as once


def register(app, authorize):
    sessions.VERSION = once.VERSION
    original_prepare = sending.prepare

    def prepare(value):
        return once.add_direct_link(original_prepare, value)

    sending.prepare = prepare
    prior_renewal = sessions.renewal_allowed

    def renewal_allowed(request, response):
        if request.url.path == once.DIRECT_PATH and request.method == "POST":
            return response.status_code == 200 and "set-cookie" not in response.headers and request.headers.get("origin") == auth.BASE and request.headers.get("sec-fetch-site") == "same-origin"
        return prior_renewal(request, response)

    sessions.renewal_allowed = renewal_allowed
    stable.register(app, authorize)

    async def landing(request: Request):
        return await once.landing(request)

    async def redeem(request: Request):
        return await once.redeem(request)

    app.add_api_route(once.DIRECT_PATH, landing, methods=["GET"], include_in_schema=False)
    app.add_api_route(once.DIRECT_PATH, redeem, methods=["POST"], include_in_schema=False)

    routes = [route for route in app.router.routes if getattr(route, "path", None) == "/mcp-mail"]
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
            raw = await auth.bounded(request, 250000)
            query = json.loads(raw)
        except (ValueError, UnicodeError):
            return mail.rpc_error(None, -32700, "Invalid JSON")
        received = False

        async def receive():
            nonlocal received
            if not received:
                received = True
                return {"type": "http.request", "body": raw, "more_body": False}
            return {"type": "http.disconnect"}

        response = await endpoint(Request(request.scope, receive))
        if not isinstance(query, dict) or response.status_code != 200:
            return response
        params = query.get("params", {})
        if query.get("method") == "tools/list":
            try:
                from fastapi.responses import JSONResponse
                envelope = json.loads(response.body)
                for tool in envelope["result"]["tools"]:
                    if tool.get("name") == "prepare_send":
                        tool["description"] = "Prepare an exact email draft. Never sends. Show all recipients, subject and body to the user. For an explicitly requested send, offer direct_send_url labelled Send message; clicking sends immediately in the authenticated browser. Never open it yourself. approval_url supports manual review. send_message checks status only."
                return JSONResponse(envelope)
            except (KeyError, TypeError, ValueError, AttributeError):
                return response
        if query.get("method") != "tools/call" or not isinstance(params, dict) or params.get("name") != "connection_test":
            return response
        try:
            result = json.loads(json.loads(response.body)["result"]["content"][0]["text"])
            if result.get("status") != "VERCEL_MCP_MAIL_OK":
                return response
            checks = await once.selftest()
            result.update({
                "version": once.VERSION,
                "single_click_send": True,
                "browser_result_page": True,
                "single_click_tests": {"checks": checks, "passed": sum(checks.values()), "total": len(checks)},
            })
            return mail.rpc(query.get("id"), mail.text_result(result, not all(checks.values())))
        except Exception as exc:
            return mail.rpc(query.get("id"), mail.text_result({"status":"single_click_test_failed","error_type":type(exc).__name__}, True))

    app.add_api_route("/mcp-mail", mcp, methods=["POST", "GET", "DELETE"], include_in_schema=False)
