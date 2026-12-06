"""Production entry point for owner-approved SMTP, with boundary checks."""
import html
import json

import httpx
from fastapi import HTTPException, Request
from starlette.concurrency import run_in_threadpool

import english_ui as ui
import mail_oauth_v05 as auth
import mail_mcp_v05 as mail
import mail_v060 as stable
import owner_send as sending
import release_controls as release


def dashboard_html(counts, connected, redis_ok):
    def line(label, value):
        return "<p style='display:flex;justify-content:space-between;gap:12px;border-bottom:1px solid #dfe5ec;padding:8px 0'><span>" + html.escape(label) + "</span><strong>" + html.escape(value) + "</strong></p>"
    def count(key):
        value = counts.get(key)
        return f"{value:,}" if connected and type(value) is int and value >= 0 else "Unavailable"
    def tile(label, value):
        return "<section style='background:#f7f9fc;border:1px solid #dfe5ec;border-radius:12px;padding:18px'><div style='color:#53657d;font-size:13px;font-weight:600'>" + html.escape(label) + "</div><strong style='font-size:28px'>" + html.escape(value) + "</strong></section>"
    cards = tile("Inbox messages", count("messages")) + tile("Unread messages", count("unseen")) + tile("Attachment limit", f"{release.MAX_BYTES / 1_000_000:g} MB")
    body = "<p>Production · Version " + sending.VERSION + " · Owner session</p>"
    body += "<div style='display:grid;grid-template-columns:repeat(auto-fit,minmax(170px,1fr));gap:14px'>" + cards + "</div>"
    body += "<h2>System status</h2>"
    body += line("WP Mail (IMAP)", "Connected" if connected else "Unavailable")
    body += line("Upstash Redis", "Connected" if redis_ok else "Unavailable")
    body += line("MCP access", "Read-only")
    body += line("SMTP", "Enabled — owner approval required" if sending.enabled() else "Disabled")
    body += line("Outgoing attachments", "Not supported in this release")
    body += line("File downloads", "Single-use links · 5 minutes")
    body += "<h2>Send email</h2><p>Ask ChatGPT to prepare your email. Open the approval link, verify the recipients, subject and body, then select Send message. ChatGPT cannot send without your approval. Approval links expire in five minutes.</p>"
    body += "<h2>Connect ChatGPT</h2><p>Server URL: <code style='overflow-wrap:anywhere'>" + html.escape(auth.RESOURCE) + "</code></p><p>OAuth with Dynamic Client Registration · mail.read</p>"
    body += "<p>Downloads may require an active owner dashboard session, according to the configured download policy.</p><form method='get' action='/panel'><button>Refresh status</button></form><form method='post' action='/logout'><button>Sign out</button></form>"
    return ui.page("WP Mail dashboard", body)


async def boundary_checks(app):
    checks = {}
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app, raise_app_exceptions=False), base_url=auth.BASE, follow_redirects=False, timeout=15) as client:
        response = await client.get("/send-approval")
        checks["approval_landing"] = response.status_code == 200 and "No message has been sent" in response.text and "no-store" in response.headers.get("cache-control", "")
        response = await client.get("/send-confirm")
        checks["get_cannot_send"] = response.status_code == 405
        response = await client.post("/send-confirm", data={"sealed":"invalid","proof":"invalid"})
        checks["missing_origin_rejected"] = response.status_code == 403
        response = await client.post("/send-confirm", data={"sealed":"invalid","proof":"invalid"}, headers={"Origin":"https://example.invalid"})
        checks["cross_origin_rejected"] = response.status_code == 403
        response = await client.post("/send-confirm", data={"sealed":"invalid","proof":"invalid"}, headers={"Origin":auth.BASE})
        checks["owner_session_required"] = response.status_code == 403
        response = await client.post("/send-review", data={"sealed":"invalid"}, headers={"Origin":auth.BASE})
        checks["invalid_review_token_rejected"] = response.status_code == 410
        draft = {"to":["fixture@example.invalid"],"subject":"Synthetic approval fixture","body":"PRIVATE_SYNTHETIC_DRAFT_MARKER"}
        created = await run_in_threadpool(sending.prepare, draft)
        try:
            sealed = created["approval_url"].split("#",1)[1]
            response = await client.post("/send-review", data={"sealed":sealed}, headers={"Origin":auth.BASE})
            checks["unauthenticated_review_hides_draft"] = response.status_code == 200 and "Sign in to review" in response.text and "PRIVATE_SYNTHETIC_DRAFT_MARKER" not in response.text
            response = await client.post("/send-confirm", data={"sealed":sealed,"proof":auth.token()}, headers={"Origin":auth.BASE})
            checks["valid_draft_without_owner_session_rejected"] = response.status_code == 403
            state = await run_in_threadpool(sending.status, {"draft":draft,"confirmation_token":created["confirmation_token"]})
            checks["no_send_before_approval"] = state.get("status") == "awaiting_owner_approval" and state.get("message_sent") is False
        finally:
            await run_in_threadpool(auth.redis, "DEL", auth.storage(sending.PENDING,auth.sha(created["confirmation_token"])))
        checks["dashboard_smtp_status"] = ("Enabled — owner approval required" in dashboard_html({},True,True).body.decode()) == sending.enabled()
    return {"checks":checks,"passed":sum(checks.values()),"total":len(checks)}


def register(app, authorize):
    release.VERSION = sending.VERSION
    release.dashboard_html = dashboard_html
    stable.register(app, authorize)
    app.add_api_route("/send-approval", sending.landing, methods=["GET"], include_in_schema=False)
    app.add_api_route("/send-review", sending.review, methods=["POST"], include_in_schema=False)
    app.add_api_route("/send-confirm", sending.confirm, methods=["POST"], include_in_schema=False)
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
        if isinstance(query, dict) and query.get("jsonrpc") == "2.0" and query.get("method") == "tools/call" and "id" in query:
            params = query.get("params", {})
            if isinstance(params, dict) and params.get("name") in ("prepare_send", "send_message"):
                try:
                    fn = sending.prepare if params["name"] == "prepare_send" else sending.status
                    result = await run_in_threadpool(fn, params.get("arguments", {}))
                    return mail.rpc(query["id"], mail.text_result(result))
                except HTTPException as exc:
                    return mail.rpc(query["id"], mail.text_result({"status":"rejected","http_status":exc.status_code,"message":str(exc.detail)},True))
                except Exception:
                    return mail.rpc(query["id"], mail.text_result({"status":"unavailable","message":"Approval service unavailable; no message sent by MCP."},True))
        sent = False
        async def receive():
            nonlocal sent
            if not sent:
                sent = True
                return {"type":"http.request","body":raw,"more_body":False}
            return {"type":"http.disconnect"}
        response = await endpoint(Request(request.scope, receive))
        if not isinstance(query, dict) or response.status_code != 200:
            return response
        if query.get("method") == "tools/list":
            try:
                envelope = json.loads(response.body)
                for tool in envelope["result"]["tools"]:
                    if tool.get("name") == "prepare_send":
                        tool["description"] = "Create a short-lived encrypted draft and owner approval link. Never sends. The owner must open the link, review the exact recipients and content, and click Send message."
                    elif tool.get("name") == "send_message":
                        tool["description"] = "Check the status of an owner-approved SMTP message using its exact draft and confirmation reference. This tool cannot send email."
                from fastapi.responses import JSONResponse
                return JSONResponse(envelope)
            except (KeyError, TypeError, ValueError, AttributeError):
                return response
        params = query.get("params", {})
        if query.get("method") != "tools/call" or not isinstance(params, dict) or params.get("name") != "connection_test":
            return response
        try:
            result = json.loads(json.loads(response.body)["result"]["content"][0]["text"])
            if result.get("status") != "VERCEL_MCP_MAIL_OK":
                return response
            tests = await run_in_threadpool(sending.selftest)
            boundary = await boundary_checks(app)
            result.update({"version":sending.VERSION,"send_enabled":sending.enabled(),"send_requires_browser_owner_approval":True,"mcp_can_send_directly":False,"owner_send_tests":tests,"owner_send_boundary_tests":boundary})
            return mail.rpc(query.get("id"), mail.text_result(result))
        except Exception:
            return response
    app.add_api_route("/mcp-mail",mcp,methods=["POST","GET","DELETE"],include_in_schema=False)
