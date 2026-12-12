"""Single-click owner-approved delivery from an explicitly labelled chat link.

The browser must have an active owner session and must report a user-activated
top-level navigation. GET only creates a short-lived navigation proof; delivery
is a same-origin POST. The existing review flow remains available as fallback.
"""
from __future__ import annotations

import hashlib
import hmac
import html
import os
import re
from typing import Callable

from fastapi import HTTPException, Request
from fastapi.responses import JSONResponse, Response
from starlette.concurrency import run_in_threadpool

import english_ui as ui
import mail_oauth_v05 as auth
import mail_v052 as browser
import owner_send as sending
import owner_session as sessions

VERSION = "0.6.4"
PROOF_KIND = "send_click_v1"
PROOF_TTL = 90
DIRECT_PATH = "/send-once"
TOKEN_PATTERN = r"[A-Za-z0-9_=-]{1,8192}\.[a-f0-9]{64}"


def signature(sealed: str) -> str:
    return hmac.new(
        os.environ["WP_SEND_SIGNING_KEY"].encode(),
        b"wp-mail:direct-send:v1:" + sealed.encode("ascii"),
        hashlib.sha256,
    ).hexdigest()


def direct_token(sealed: str) -> str:
    return sealed + "." + signature(sealed)


def unpack(value: str) -> str:
    if not isinstance(value, str) or not re.fullmatch(TOKEN_PATTERN, value):
        raise HTTPException(400, "Invalid single-click link")
    sealed, supplied = value.rsplit(".", 1)
    if not hmac.compare_digest(supplied, signature(sealed)):
        raise HTTPException(403, "Invalid single-click authorization")
    return sealed


def session_id(request: Request) -> str:
    token = request.cookies.get(browser.COOKIE, "")
    if not re.fullmatch(auth.TOKEN_RE, token) or not browser.session(request):
        raise HTTPException(403, "Owner session required")
    return auth.sha(token)


def user_navigation(request: Request) -> bool:
    headers = request.headers
    return (
        request.method == "GET"
        and headers.get("sec-fetch-user") == "?1"
        and headers.get("sec-fetch-mode") == "navigate"
        and headers.get("sec-fetch-dest") == "document"
        and headers.get("purpose", "").lower() not in ("prefetch", "preview", "prerender")
        and not any(word in headers.get("sec-purpose", "").lower() for word in ("prefetch", "preview", "prerender"))
    )


def issue_proof(sid: str) -> str:
    proof = auth.token()
    auth.put(PROOF_KIND, auth.sha(proof), {
        "owner": auth.owner_version(), "session": sid, "purpose": "single-click-send",
    }, PROOF_TTL)
    return proof


def consume_proof(proof: str, sid: str) -> None:
    if not isinstance(proof, str) or not re.fullmatch(auth.TOKEN_RE, proof):
        raise HTTPException(400, "Invalid navigation proof")
    record = auth.get(PROOF_KIND, auth.sha(proof))
    if (
        not isinstance(record, dict)
        or record.get("purpose") != "single-click-send"
        or not auth.same(record.get("owner", ""), auth.owner_version())
        or not auth.same(record.get("session", ""), sid)
    ):
        raise HTTPException(403, "Navigation proof is invalid or expired")
    if auth.get(PROOF_KIND, auth.sha(proof), True) != record:
        raise HTTPException(410, "Navigation proof already used")


def page_with_script(proof: str = "", reason: str = "") -> Response:
    nonce = auth.token()
    script = """<script nonce="NONCE">
(() => {
    const proof = 'PROOF';
    const status = document.getElementById('status');
    const fallback = document.getElementById('fallback');
    const token = location.hash.slice(1);
    let started = false;
    function showFallback() {
        const sealed = token.split('.')[0];
        if (/^[A-Za-z0-9_=-]{1,8192}$/.test(sealed)) {
            fallback.href = '/send-approval#' + sealed;
            fallback.hidden = false;
        }
    }
    function start() {
        if (started || document.visibilityState !== 'visible' || window.top !== window.self) return;
        if (!/^[A-Za-z0-9_=-]{1,8192}\\.[a-f0-9]{64}$/.test(token)) {
            status.textContent = 'This link is invalid or has already been opened. Check the message status in ChatGPT.';
            return;
        }
        if (!proof) { showFallback(); return; }
        started = true;
        history.replaceState(null, '', location.pathname);
        status.textContent = 'Sending message...';
        const form = new URLSearchParams({sealed:token,proof});
        fetch('/send-once', {
            method:'POST', credentials:'same-origin', cache:'no-store',
            headers:{'Content-Type':'application/x-www-form-urlencoded'}, body:form
        }).then(async response => {
            const result = await response.json();
            finishDelivery(response, result);
        }).catch(() => {
            status.textContent = 'Delivery status is uncertain. Check the mailbox before trying again.';
        });
    }
DELIVERY_RESULT_HANDLER
    document.addEventListener('visibilitychange', start);
    start();
})();
</script>""".replace("NONCE", nonce).replace("PROOF", proof).replace("DELIVERY_RESULT_HANDLER", ui.DELIVERY_RESULT_HANDLER)
    csp = (
        "default-src 'none'; script-src 'nonce-" + nonce
        + "'; connect-src 'self'; style-src 'unsafe-inline'; frame-ancestors 'none'; base-uri 'none'"
    )
    return ui.page(
        "WP Mail — delivery status",
        "<p id='status' role='status'>" + html.escape(reason or "Preparing delivery...") + "</p>"
        "<p><a id='fallback' hidden>Review and send manually</a></p>"
        "<p><a href='/panel'>Owner dashboard</a></p>"
        "<noscript>JavaScript is required for single-click delivery.</noscript>"
        + script,
        csp=csp,
    )


async def landing(request: Request) -> Response:
    import send_policy
    if not send_policy.one_click():
        return page_with_script(reason="Owner-approved SMTP is disabled.")
    if not user_navigation(request):
        return page_with_script(reason="Automatic delivery was blocked because the browser did not report an explicit click. No message was sent.")
    try:
        sid = session_id(request)
        if not auth.rate("single-click-navigation", 30, 300):
            raise HTTPException(429, "Too many send requests")
        proof = await run_in_threadpool(issue_proof, sid)
        return page_with_script(proof=proof)
    except HTTPException as exc:
        return page_with_script(reason=str(exc.detail) + ". No message was sent.")
    except Exception:
        return page_with_script(reason="Could not start delivery. No message was sent.")


def result(state: str, message: str, status: int = 200) -> JSONResponse:
    return JSONResponse({"status": state, "message": message}, status_code=status, headers=ui.BASE_HEADERS)


async def redeem(request: Request, deliver: Callable = sending.send_once) -> JSONResponse:
    """Only this POST can deliver; the default transport is never used by tests."""
    try:
        import send_policy
        if not send_policy.one_click():
            raise HTTPException(403, "Single-click SMTP is disabled")
        data = await sending.fields(request)
        if set(data) != {"sealed", "proof"}:
            raise HTTPException(400, "Invalid send request")
        # Require actual Fetch Metadata for this route, not a missing-header fallback.
        if request.headers.get("sec-fetch-site") != "same-origin":
            raise HTTPException(403, "Same-origin browser request required")
        sid = session_id(request)
        sealed = unpack(data["sealed"])
        record = sending.unseal(sealed)
        sending.pending_record(record)
        consume_proof(data["proof"], sid)
        if not auth.rate("single-click-confirm", 10, 300):
            raise HTTPException(429, "Too many send requests")
        state = await run_in_threadpool(deliver, record)
        if state == "accepted_by_smtp":
            return result(state, "Message accepted by WP SMTP. You can close this tab.")
        return result(state, "Delivery was partial or uncertain. Check your mailbox before trying again.", 502)
    except HTTPException as exc:
        return result("rejected", str(exc.detail) + ". Check the delivery status before retrying.", exc.status_code)
    except Exception:
        return result("delivery_status_unknown", "Delivery status is uncertain. Check the mailbox before trying again.", 503)


def add_direct_link(original: Callable, value: dict) -> dict:
    response = original(value)
    sealed = response["approval_url"].split("#", 1)[1]
    response["direct_send_url"] = auth.BASE + DIRECT_PATH + "#" + direct_token(sealed)
    response["message"] = (
        "Show the complete exact recipients, subject and body in ChatGPT. "
        "Only for a user-requested send, offer the direct_send_url as a button "
        "labelled Send message. Clicking it sends immediately if the browser "
        "has an active owner session and reports explicit user activation. "
        "Never open the link yourself. The separate approval_url is the manual review fallback. "
        "No email has been sent yet."
    )
    return response


def check_request(path: str, method: str, token: str = "", data=None, headers=None) -> Request:
    from urllib.parse import urlencode

    raw = urlencode(data or {}).encode()
    sent = False

    async def receive():
        nonlocal sent
        if not sent:
            sent = True
            return {"type": "http.request", "body": raw, "more_body": False}
        return {"type": "http.disconnect"}

    values = {"content-type": "application/x-www-form-urlencoded"}
    if token:
        values["cookie"] = browser.COOKIE + "=" + token
    values.update(headers or {})
    return Request({
        "type": "http", "method": method, "path": path,
        "headers": [(k.encode(), v.encode()) for k, v in values.items()],
        "query_string": b"", "scheme": "https", "server": (auth.HOST, 443),
    }, receive)


async def selftest() -> dict[str, bool]:
    """Synthetic drafts, sessions and mock SMTP only; no real delivery."""
    from http.cookies import SimpleCookie
    from time import time

    checks = {}
    fixtures = []

    def fixture(kind, token, value, ttl):
        auth.put(kind, auth.sha(token), value, ttl)
        fixtures.append((kind, token))

    def make_session():
        response = sessions.create_session(Response())
        cookie = SimpleCookie()
        cookie.load(response.headers["set-cookie"])
        token = cookie[browser.COOKIE].value
        fixtures.append(("browser", token))
        return token

    def proof_for(token):
        proof = issue_proof(auth.sha(token))
        fixtures.append((PROOF_KIND, proof))
        return proof

    sid = make_session()
    other_sid = make_session()
    draft = sending.normalize({
        "to": ["fixture@example.invalid"], "subject": "Synthetic direct-send test",
        "body": "Synthetic message only",
    })
    nonce = auth.token()
    sealed = sending.seal(draft, nonce)
    signed = direct_token(sealed)
    fixtures.append((sending.RESULT, nonce))
    fixture(sending.PENDING, nonce, {
        "owner": auth.owner_version(), "digest": sending.fingerprint(draft),
        "exp": int(time()) + sending.TTL,
    }, sending.TTL)
    calls = []

    def mock_delivery(record):
        return sending.send_once(record, lambda value: calls.append(value["nonce"]) or 0)

    headers = {"origin": auth.BASE, "sec-fetch-site": "same-origin"}
    nav_headers = {"sec-fetch-user": "?1", "sec-fetch-mode": "navigate", "sec-fetch-dest": "document"}
    proof = proof_for(sid)

    async def attempt(token, capability, click_proof, override=None):
        req = check_request(DIRECT_PATH, "POST", token, {"sealed": capability, "proof": click_proof}, override if override is not None else headers)
        return await redeem(req, mock_delivery)

    try:
        checks["user_navigation_required"] = user_navigation(check_request(DIRECT_PATH, "GET", headers=nav_headers))
        checks["non_user_navigation_rejected"] = not user_navigation(check_request(DIRECT_PATH, "GET", headers={"sec-fetch-mode": "navigate", "sec-fetch-dest": "document"}))
        checks["iframe_navigation_rejected"] = not user_navigation(check_request(DIRECT_PATH, "GET", headers={**nav_headers, "sec-fetch-dest": "iframe"}))
        checks["prefetch_rejected"] = not user_navigation(check_request(DIRECT_PATH, "GET", headers={**nav_headers, "sec-purpose": "prefetch;prerender"}))
        checks["signed_exact_draft"] = unpack(signed) == sealed
        response = await attempt(sid, sealed, proof)
        checks["review_link_cannot_be_used_as_direct_link"] = response.status_code == 400
        altered = signed[:-1] + ("0" if signed[-1] != "0" else "1")
        response = await attempt(sid, altered, proof)
        checks["tampered_direct_link_rejected"] = response.status_code == 403
        response = await attempt("", signed, proof)
        checks["owner_session_required"] = response.status_code == 403
        response = await attempt(other_sid, signed, proof)
        checks["proof_bound_to_browser_session"] = response.status_code == 403
        response = await attempt(sid, signed, auth.token())
        checks["unknown_proof_rejected"] = response.status_code == 403
        response = await attempt(sid, signed, proof, {"origin":"https://example.invalid","sec-fetch-site":"cross-site"})
        checks["cross_origin_post_rejected"] = response.status_code == 403
        response = await attempt(sid, signed, proof, {"origin":auth.BASE})
        checks["missing_fetch_metadata_rejected"] = response.status_code == 403
        checks["no_send_before_valid_click"] = len(calls) == 0
        response = await attempt(sid, signed, proof)
        checks["valid_click_sends_exactly_once"] = response.status_code == 200 and calls == [nonce]
        checks["status_reports_smtp_acceptance"] = sending.status({"draft":draft,"confirmation_token":nonce})["status"] == "accepted_by_smtp"
        response = await attempt(sid, signed, proof_for(sid))
        checks["second_click_cannot_resend"] = response.status_code == 410 and calls == [nonce]
        checks["proof_consumed"] = auth.get(PROOF_KIND, auth.sha(proof)) is None
        checks["no_second_confirmation_button"] = b"Send message</button>" not in page_with_script(proof).body
        checks["landing_no_cache"] = "no-store" in page_with_script(proof).headers.get("cache-control", "")
        return checks
    finally:
        for kind, token in fixtures:
            auth.redis("DEL", auth.storage(kind, auth.sha(token)))
