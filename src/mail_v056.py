"""WP Mail release entry point, v0.5.6."""
from __future__ import annotations

import json

from fastapi import Request

import mail_mcp_v05 as mail
import mail_oauth_v05 as auth
import mail_v054 as previous
import english_ui as ui
import attachment_images as images

VERSION = "0.5.6"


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


def english_oauth_handler(endpoint):
    async def handler(request: Request):
        return ui.english_oauth_response(await ui.call_endpoint(endpoint, request))
    return handler


def register(app, authorize):
    ui.VERSION = VERSION
    previous.VERSION = VERSION
    previous.register(app, authorize)

    for path, method in (
        ("/oauth/mail/authorize", "GET"),
        ("/oauth/mail/approve", "POST"),
    ):
        original = next(
            route.endpoint for route in app.router.routes
            if getattr(route, "path", None) == path
            and method in (getattr(route, "methods", None) or set())
        )
        replace_route(app, path, method, english_oauth_handler(original))

    async def dashboard(request: Request):
        return await ui.panel(request, app)

    async def download(request: Request):
        async def loader(path, args):
            return await mail.internal(app, "POST", path, args)
        return await ui.redeem_download(request, loader)

    replace_route(app, "/panel", "GET", dashboard)
    replace_route(app, "/fetch-file", "GET", ui.download_landing)
    replace_route(app, "/fetch-file", "POST", download)

    routes = [r for r in app.router.routes if getattr(r, "path", None) == "/mcp-mail"]
    if len(routes) != 1:
        raise RuntimeError("Unexpected MCP route configuration")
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
        if not isinstance(params, dict) or params.get("name") not in ("connection_test", "read_attachment"):
            return response
        try:
            envelope = json.loads(response.body)
            result = json.loads(envelope["result"]["content"][0]["text"])
        except (KeyError, IndexError, TypeError, ValueError, AttributeError):
            return response
        if not isinstance(result, dict):
            return response
        if params["name"] == "read_attachment":
            args = params.get("arguments", {})
            if (
                result.get("status") == "download_only_or_ocr_required"
                and isinstance(args, dict)
                and not any(item.get("type") == "image" for item in envelope["result"]["content"] if isinstance(item, dict))
            ):
                image = await images.inline_image(app, query.get("id"), args, result)
                if image is not None:
                    return image
            return response
        if result.get("status") != "VERCEL_MCP_MAIL_OK":
            return response
        integration = await ui.integration_checks(app)
        image_checks = images.selftest()
        result.update({
            "version": VERSION,
            "ui_language": "en",
            "integration_tests": integration,
            "integration_passed": sum(integration.values()),
            "integration_total": len(integration),
            "image_selftest": image_checks,
            "image_selftest_passed": sum(image_checks.values()),
            "image_selftest_total": len(image_checks),
        })
        prior_ok = all(
            result.get(passed) == result.get(total)
            for passed, total in (
                ("selftest_passed", "selftest_total"),
                ("attachment_selftest_passed", "attachment_selftest_total"),
                ("download_selftest_passed", "download_selftest_total"),
            )
        )
        return mail.rpc(
            query.get("id"),
            mail.text_result(result, not prior_ok or not all(integration.values()) or not all(image_checks.values())),
        )

    app.add_api_route("/mcp-mail", mcp, methods=["POST", "GET", "DELETE"], include_in_schema=False)
