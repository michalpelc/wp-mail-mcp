"""WP Mail v0.6.0, production-compatible release entry point."""
from __future__ import annotations
import json
from fastapi import Request
import mail_oauth_v05 as auth
import mail_mcp_v05 as mail
import mail_v056 as previous
import release_controls as release

def replace_route(app, path, method, handler):
    matches = [r for r in app.router.routes if getattr(r, "path", None) == path and method in (getattr(r, "methods", None) or set())]
    if len(matches) != 1:
        raise RuntimeError(f"Unexpected route: {method} {path}")
    app.router.routes.remove(matches[0])
    app.add_api_route(path, handler, methods=[method], include_in_schema=False)
    return matches[0].endpoint

def register(app, authorize):
    release.apply_limits()
    previous.VERSION = release.VERSION
    previous.register(app, authorize)
    async def dashboard(request: Request):
        return await release.dashboard(request, app)
    replace_route(app, "/panel", "GET", dashboard)
    replace_route(app, "/fetch-file", "POST", release.redeem)
    routes = [r for r in app.router.routes if getattr(r, "path", None) == "/mcp-mail"]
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
        sent = False
        async def receive():
            nonlocal sent
            if not sent:
                sent = True
                return {"type": "http.request", "body": raw, "more_body": False}
            return {"type": "http.disconnect"}
        response = await endpoint(Request(request.scope, receive))
        if not isinstance(query, dict) or query.get("method") != "tools/call" or response.status_code != 200:
            return response
        params = query.get("params", {})
        if not isinstance(params, dict) or params.get("name") != "connection_test":
            return response
        try:
            result = json.loads(json.loads(response.body)["result"]["content"][0]["text"])
        except (KeyError, IndexError, TypeError, ValueError, AttributeError):
            return response
        if not isinstance(result, dict) or result.get("status") != "VERCEL_MCP_MAIL_OK":
            return response
        checks = await release.selftest()
        result.update({
            "version": release.VERSION,
            "max_attachment_bytes": release.MAX_BYTES,
            "large_file_tests": checks,
            "large_file_tests_passed": sum(checks.values()),
            "large_file_tests_total": len(checks),
        })
        prior_ok = all(result.get(passed) == result.get(total) for passed, total in (
            ("selftest_passed", "selftest_total"),
            ("attachment_selftest_passed", "attachment_selftest_total"),
            ("download_selftest_passed", "download_selftest_total"),
            ("integration_passed", "integration_total"),
            ("image_selftest_passed", "image_selftest_total"),
        ))
        return mail.rpc(query.get("id"), mail.text_result(result, not prior_ok or not all(checks.values())))
    app.add_api_route("/mcp-mail", mcp, methods=["POST", "GET", "DELETE"], include_in_schema=False)
