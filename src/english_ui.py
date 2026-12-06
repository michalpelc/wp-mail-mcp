"""English UI and verified download service for WP Mail.

This module deliberately preserves the deployed OAuth and mailbox contracts.
Only application-owned templates are rendered in English; email content and
attachment filenames are never translated or modified.
"""
from __future__ import annotations

import hashlib
import hmac
import html
import inspect
import json
import logging
import re
import time
from html.parser import HTMLParser
from typing import Any, Awaitable, Callable
from urllib.parse import parse_qs, urlencode, urlsplit

import httpx
from fastapi import Request
from fastapi.responses import HTMLResponse, RedirectResponse, Response

import mail_oauth_v05 as auth
import mail_mcp_v05 as mail
import mail_v052 as browser
import mail_v054 as direct

VERSION = "0.5.5"
LOGGER = logging.getLogger("wp_mail")
BASE_HEADERS = {
    **direct.NO,
    "Content-Language": "en",
    "Referrer-Policy": "strict-origin",
    "X-Frame-Options": "DENY",
}
PAGE_CSP = (
    "default-src 'none'; style-src 'unsafe-inline'; form-action 'self' "
    + auth.CALLBACK
    + "; frame-ancestors 'none'; base-uri 'none'"
)
ESC = html.escape

# Shared result handling for explicit browser-approved one-click sends.
# Never close on partial/uncertain delivery, errors, or unconfirmed Sent copy.
# Browser policy may deny closing a tab that was not opened by script.
DELIVERY_RESULT_HANDLER = """
    function finishDelivery(response, result) {
        status.textContent = result.message || 'Check delivery status in ChatGPT.';
        if (response.ok && result.status === 'accepted_by_smtp' &&
            (result.sent_copy_status === 'saved_to_sent' || result.sent_copy_status === 'already_saved')) {
            status.textContent = 'Message accepted by WP SMTP. Copy saved in WP Sent. Check confirmation in ChatGPT. You can close this tab.';
            try { window.close(); } catch (_) { /* Keep success text visible if blocked. */ }
        }
    }
"""


def page(title: str, body: str, *, status: int = 200, csp: str = PAGE_CSP) -> HTMLResponse:
    return HTMLResponse(
        "<!doctype html><html lang='en'><head><meta charset='utf-8'>"
        "<meta name='viewport' content='width=device-width, initial-scale=1'>"
        f"<title>{ESC(title)}</title></head>"
        "<body style='font-family:system-ui;max-width:760px;margin:10vh auto;padding:24px;"
        "line-height:1.55;color:#17212b;background:#fff'>"
        f"<main><h1>{ESC(title)}</h1>{body}</main></body></html>",
        status_code=status,
        headers={**BASE_HEADERS, "Content-Security-Policy": csp},
    )


def hidden_field(name: str, value: str) -> str:
    return (
        f'<input type="hidden" name="{ESC(name, quote=True)}" '
        f'value="{ESC(value, quote=True)}">'
    )


def password_field(name: str, label: str) -> str:
    return (
        f'<p><label for="{ESC(name)}">{ESC(label)}</label><br>'
        f'<input id="{ESC(name)}" name="{ESC(name)}" type="password" '
        'autocomplete="off" required maxlength="1024" '
        'style="box-sizing:border-box;width:100%;padding:10px;border:1px solid #718096;'
        'border-radius:5px"></p>'
    )


def credential_form(action: str, hidden: list[tuple[str, str]], button: str) -> str:
    if action not in ("/panel", "/oauth/mail/approve"):
        raise ValueError("Unexpected form action")
    fields = "".join(hidden_field(name, value) for name, value in hidden)
    fields += password_field("owner_key", "OAuth owner key")
    fields += password_field("bridge_token", "Existing backend key (WP_BRIDGE_TOKEN)")
    return (
        f'<form method="post" action="{action}">{fields}'
        f'<button type="submit" style="padding:10px 18px">{ESC(button)}</button></form>'
    )


class ConsentFormParser(HTMLParser):
    """Read only the server-generated OAuth form structure, not mailbox HTML."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.action: str | None = None
        self.hidden: list[tuple[str, str]] = []
        self.password_names: set[str] = set()
        self.in_form = False
        self.forms = 0

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        fields = dict(attrs)
        if tag == "form":
            self.forms += 1
            self.in_form = True
            if (fields.get("method") or "").lower() == "post":
                self.action = fields.get("action")
        elif tag == "input" and self.in_form:
            name = fields.get("name")
            if not name:
                return
            field_type = (fields.get("type") or "").lower()
            if field_type == "hidden":
                self.hidden.append((name, fields.get("value") or ""))
            elif field_type == "password":
                self.password_names.add(name)

    def handle_endtag(self, tag: str) -> None:
        if tag == "form":
            self.in_form = False


def english_oauth_response(response: Response) -> Response:
    """Preserve OAuth redirects, JSON, cookies and status codes unchanged."""
    if "text/html" not in response.headers.get("content-type", ""):
        return response
    body = getattr(response, "body", b"")
    if not isinstance(body, bytes):
        return response
    parser = ConsentFormParser()
    parser.feed(body.decode("utf-8", errors="replace"))
    if parser.forms == 1 and parser.action in (
        "/oauth/mail/approve",
        auth.BASE + "/oauth/mail/approve",
    ) and parser.password_names == {"owner_key", "bridge_token"} and parser.hidden:
        description = (
            "<p>Authorize ChatGPT to read your private WP Mail inbox, including messages "
            "and attachments. Sending and deleting messages are disabled.</p>"
        )
        if response.status_code >= 400:
            description += "<p>Authorization failed. Check your credentials and try again.</p>"
        result = page(
            "WP Mail — Vercel authorization",
            description
            + credential_form("/oauth/mail/approve", parser.hidden, "Authorize read-only access")
            + f"<p>Vercel / mail.read / {VERSION}</p>",
            status=response.status_code,
        )
    else:
        # Non-form HTML is an informational OAuth completion or error page.
        # Fail closed if a form structure changes; never invent hidden fields.
        result = page(
            "WP Mail — authorization status",
            "<p>This authorization request is no longer active or could not be completed. "
            "Return to ChatGPT and reconnect the plugin if necessary.</p>",
            status=response.status_code if not parser.forms else 503,
        )
    for name in ("set-cookie", "www-authenticate", "retry-after"):
        for value in response.headers.getlist(name):
            result.headers.append(name, value)
    return result


async def call_endpoint(endpoint: Callable, request: Request) -> Response:
    result = endpoint(request)
    return await result if inspect.isawaitable(result) else result


def download_landing() -> HTMLResponse:
    nonce = auth.token()
    script = """<script nonce="NONCE">
(() => {
    const status = document.getElementById('download-status');
    let started = false;
    function start() {
        if (started || document.visibilityState === 'hidden') return;
        const capability = location.hash.slice(1);
        if (!/^[A-Za-z0-9_-]{43}$/.test(capability)) {
            status.textContent = 'This download link is invalid or has already been used. Request a new link in ChatGPT.';
            return;
        }
        started = true;
        history.replaceState(null, '', location.pathname);
        status.textContent = 'Downloading your file. If the download does not start, request a new link in ChatGPT.';
        const form = document.createElement('form');
        form.method = 'POST';
        form.action = '/fetch-file';
        const field = document.createElement('input');
        field.type = 'hidden';
        field.name = 'capability';
        field.value = capability;
        form.appendChild(field);
        document.body.appendChild(form);
        form.submit();
        field.remove();
        form.remove();
    }
    document.addEventListener('visibilitychange', start);
    start();
})();
</script>""".replace("NONCE", nonce)
    return page(
        "File download",
        '<p id="download-status">Starting your download...</p>'
        "<noscript>Enable JavaScript and open a new download link from ChatGPT.</noscript>"
        + script,
        csp=(
            "default-src 'none'; script-src 'nonce-" + nonce
            + "'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'"
        ),
    )


ERROR_MESSAGES = {
    "invalid_origin": "This request is not allowed.",
    "session_required": "Sign in to the owner dashboard (/panel), then reopen the original link from ChatGPT. No file was released or link consumed.",
    "invalid": "This download link is invalid.",
    "expired": "This download link has expired or has already been used. Request a new link in ChatGPT.",
    "unavailable": "The file could not be retrieved. Request a new link in ChatGPT.",
    "integrity": "File integrity verification failed. Request a new link in ChatGPT.",
}


def download_error(code: str, status: int) -> Response:
    return Response(
        ERROR_MESSAGES.get(code, "This download link is invalid."),
        status_code=status,
        media_type="text/plain",
        headers=BASE_HEADERS,
    )


ChunkLoader = Callable[[str, dict[str, Any]], Awaitable[tuple[Any, bool]]]


async def retrieve_verified_file(record: dict[str, Any], capability: str, loader: ChunkLoader) -> Response:
    """Load bounded chunks in memory; release no bytes until SHA-256 matches."""
    args = dict(record["args"])
    try:
        if record.get("sealed_password"):
            args["password"] = browser.unseal_password(capability, record["sealed_password"])
        if record.get("sealed_member_password"):
            args["member_password"] = browser.unseal_password(capability, record["sealed_member_password"])
    except Exception:
        return download_error("unavailable", 400)
    total = record["size"]
    expected_hash = record["sha256"]
    offset = 0
    parts: list[bytes] = []
    digest = hashlib.sha256()
    for _ in range(direct.MAX_BYTES // direct.CHUNK + 2):
        chunk, ok = await loader(record["path"], {**args, "offset": offset, "length": direct.CHUNK})
        if not ok or not isinstance(chunk, dict):
            return download_error("unavailable", 502)
        data = mail.byte_data(chunk)
        if not direct.payload_ok(data, chunk.get("size_bytes"), offset, total, chunk.get("sha256"), expected_hash):
            return download_error("integrity", 502)
        parts.append(data)
        digest.update(data)
        offset += len(data)
        if offset == total:
            break
    if offset != total or not hmac.compare_digest(digest.hexdigest(), expected_hash):
        return download_error("integrity", 502)
    LOGGER.info("Verified download completed")
    # Keep the existing streamed response contract for files over the
    # non-streamed response size limit of the serverless platform.
    from fastapi.responses import StreamingResponse
    return StreamingResponse(
        iter(parts),
        media_type="application/octet-stream",
        headers={
            **BASE_HEADERS,
            "Content-Disposition": direct.disposition(record["filename"]),
            "Content-Length": str(total),
            "Content-Security-Policy": "default-src 'none'; sandbox",
        },
    )


async def redeem_download(request: Request, loader: ChunkLoader) -> Response:
    if request.headers.get("origin") != auth.BASE:
        return download_error("invalid_origin", 403)
    if request.headers.get("sec-fetch-site", "same-origin") != "same-origin":
        return download_error("invalid_origin", 403)
    if request.headers.get("content-type", "").split(";")[0] != "application/x-www-form-urlencoded":
        return download_error("invalid", 400)
    try:
        raw = await auth.bounded(request, 1024)
        params = parse_qs(raw.decode("ascii"), strict_parsing=True, max_num_fields=1)
        if set(params) != {"capability"} or len(params["capability"]) != 1:
            return download_error("invalid", 400)
        capability = params["capability"][0]
    except (ValueError, UnicodeError):
        return download_error("invalid", 400)
    if not direct.valid_cap(capability):
        return download_error("invalid", 404)
    record = auth.get(direct.KIND, auth.sha(capability), True)
    if not direct.valid_record(record):
        return download_error("expired", 410)
    return await retrieve_verified_file(record, capability, loader)


async def panel(request: Request, app) -> Response:
    next_path = browser.safe_next(request.query_params.get("next", "/panel"))
    if browser.session(request):
        if next_path != "/panel":
            # The old session-based download route was retired in v0.5.4.
            return RedirectResponse("/panel", status_code=303, headers=BASE_HEADERS)
        mailbox, mailbox_ok = await mail.internal(app, "GET", "/mail/status")
        diagnostics, diagnostics_ok = await mail.internal(app, "POST", "/mail/send/diagnostics", {})
        payload = {
            "version": VERSION,
            "environment": "production",
            "mcp_endpoint": auth.RESOURCE,
            "sites_dependency": False,
            "work_dependency": False,
            "mail_status": mail.clean(mailbox),
            "mail_status_ok": mailbox_ok,
            "diagnostics": mail.clean(diagnostics),
            "diagnostics_ok": diagnostics_ok,
            "sending_enabled": False,
            "direct_download": True,
        }
        return page(
            "WP Mail — Vercel dashboard",
            "<p>Your owner session is active. File downloads may require an active owner session.</p>"
            "<pre style='white-space:pre-wrap;background:#f1f5f9;padding:16px'>"
            + ESC(json.dumps(payload, indent=2, ensure_ascii=False))
            + "</pre><form method='post' action='/logout'><button>Sign out</button></form>",
        )
    proof = auth.token()
    auth.put("panel", auth.sha(proof), {"next": "/panel"}, 600)
    return page(
        "WP Mail — Vercel dashboard",
        "<p>Sign in to view diagnostics. Your keys are not stored in the browser. Downloads may require an active session.</p>"
        + credential_form("/panel", [("proof", proof)], "Sign in"),
    )


async def integration_checks(app) -> dict[str, bool]:
    """Exercise HTTP boundaries and the real redemption pipeline with synthetic bytes."""
    import base64

    checks: dict[str, bool] = {}
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app, raise_app_exceptions=False),
        base_url=auth.BASE,
        follow_redirects=False,
        timeout=30,
    ) as client:
        for path, code in (
            ("/mcp", 404),
            ("/mcp-probe", 404),
            ("/mail/status", 404),
            ("/mcp-mail", 401),
            ("/download/" + "a" * 43, 404),
        ):
            response = await client.get(path)
            checks[f"http_{path.split('/')[1]}_{code}"] = response.status_code == code
        response = await client.get("/fetch-file")
        checks["download_landing_english"] = response.status_code == 200 and '<html lang=' in response.text and "Starting your download" in response.text
        checks["download_landing_security_headers"] = "no-store" in response.headers.get("cache-control", "") and "nonce-" in response.headers.get("content-security-policy", "")
        response = await client.get("/panel")
        checks["dashboard_english"] = response.status_code == 200 and "OAuth owner key" in response.text and "Sign in" in response.text
        response = await client.post("/fetch-file", data={"capability": "a" * 43}, headers={"Origin": "https://example.invalid"})
        checks["cross_origin_redemption_rejected"] = response.status_code == 403
        response = await client.post("/fetch-file", data={"capability": "bad"}, headers={"Origin": auth.BASE})
        checks["malformed_redemption_rejected"] = response.status_code == 404
        response = await client.post("/fetch-file", data={"capability": auth.token()}, headers={"Origin": auth.BASE})
        # Session-required redemption intentionally hides capability existence
        # from unauthenticated callers. A bearer-only installation instead
        # returns 410 for an unknown capability. Do not weaken the route to
        # satisfy a diagnostic written for the former bearer-only policy.
        expected_unknown = 403 if direct.requires_owner_session() else 410
        checks["unknown_redemption_rejected"] = response.status_code == expected_unknown
        response = await client.post("/panel", data={"proof": "invalid"})
        checks["dashboard_cross_origin_rejected"] = response.status_code == 403
        metadata = await client.get("/.well-known/oauth-authorization-server/oauth/mail")
        checks["oauth_metadata_stable_callback"] = metadata.status_code == 200 and metadata.json().get("authorization_response_iss_parameter_supported") is True
        # A real DCR + authorization form check, without owner credentials.
        registered = await client.post(auth.ISSUER + "/register", json={
            "redirect_uris": [auth.CALLBACK],
            "token_endpoint_auth_method": "none",
            "grant_types": ["authorization_code", "refresh_token"],
            "response_types": ["code"],
        })
        checks["dynamic_client_registration"] = registered.status_code == 201
        if registered.status_code == 201:
            client_id = registered.json()["client_id"]
            try:
                verifier = auth.token()
                challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).decode().rstrip("=")
                consent = await client.get(auth.ISSUER + "/authorize", params={
                    "response_type": "code",
                    "client_id": client_id,
                    "redirect_uri": auth.CALLBACK,
                    "resource": auth.RESOURCE,
                    "scope": auth.SCOPE,
                    "code_challenge": challenge,
                    "code_challenge_method": "S256",
                    "state": auth.token(),
                })
                parsed = ConsentFormParser()
                parsed.feed(consent.text)
                checks["oauth_english_consent"] = consent.status_code == 200 and "Authorize read-only access" in consent.text
                checks["oauth_form_contract_preserved"] = parsed.action == "/oauth/mail/approve" and parsed.password_names == {"owner_key", "bridge_token"} and bool(parsed.hidden)
            finally:
                auth.redis("DEL", auth.storage("client", auth.sha(client_id)))
        else:
            checks["oauth_english_consent"] = False
            checks["oauth_form_contract_preserved"] = False

    # Synthetic payloads never access mailbox data or persist file content.
    data = b"WP Mail synthetic download fixture\n" * 20
    expected = hashlib.sha256(data).hexdigest()

    async def fixture_loader(path: str, args: dict[str, Any]) -> tuple[dict[str, Any], bool]:
        offset = args["offset"]
        return {
            "data_base64": base64.b64encode(data[offset:offset + 137]).decode(),
            "base64": base64.b64encode(data[offset:offset + 137]).decode(),
            "data": base64.b64encode(data[offset:offset + 137]).decode(),
            "size_bytes": len(data),
            "sha256": expected,
        }, True

    async def request_for(cap: str) -> Request:
        content = urlencode({"capability": cap}).encode()
        sent = False
        async def receive():
            nonlocal sent
            if not sent:
                sent = True
                return {"type": "http.request", "body": content, "more_body": False}
            return {"type": "http.disconnect"}
        return Request({
            "type": "http", "method": "POST", "path": "/fetch-file",
            "headers": [
                (b"origin", auth.BASE.encode()),
                (b"sec-fetch-site", b"same-origin"),
                (b"content-type", b"application/x-www-form-urlencoded"),
            ],
        }, receive)

    cap = auth.token()
    record = direct.make_record(
        "download_attachment",
        {"folder": "INBOX", "uid": "1", "expected_uidvalidity": "1", "index": 0},
        {"filename": "synthetic.txt", "size_bytes": len(data), "sha256": expected},
        cap,
    )
    auth.put(direct.KIND, auth.sha(cap), record, 60)
    try:
        downloaded = await redeem_download(await request_for(cap), fixture_loader)
        if downloaded.status_code == 200:
            chunks = [chunk async for chunk in downloaded.body_iterator]
            output = b"".join(chunks)
        else:
            output = b""
        checks["synthetic_file_download_bytes"] = output == data
        checks["synthetic_file_download_sha256"] = bool(output) and hashlib.sha256(output).hexdigest() == expected
        checks["synthetic_download_disposition"] = downloaded.headers.get("content-disposition", "").startswith("attachment;")
        replay = await redeem_download(await request_for(cap), fixture_loader)
        checks["synthetic_download_replay_rejected"] = replay.status_code == 410
    finally:
        auth.redis("DEL", auth.storage(direct.KIND, auth.sha(cap)))

    async def corrupt_loader(path, args):
        value, ok = await fixture_loader(path, args)
        value["sha256"] = "0" * 64
        return value, ok

    corrupted = await retrieve_verified_file(record, cap, corrupt_loader)
    checks["corrupted_download_rejected"] = corrupted.status_code == 502
    return checks
