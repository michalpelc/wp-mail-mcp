"""Bounded owner browser sessions; simple, explicit email approval."""
from __future__ import annotations

import json
import hmac
import hashlib
import os
import re
import time
from urllib.parse import urlencode

from fastapi import HTTPException, Request
from fastapi.responses import Response
from starlette.concurrency import run_in_threadpool

import english_ui as ui
import mail_oauth_v05 as auth
import mail_v052 as browser
import owner_send as sending

VERSION = "0.6.3"
def configured_days(name: str, default: int, maximum: int) -> int:
    raw = os.getenv(name, str(default))
    if not re.fullmatch(r"[1-9][0-9]?", raw) or not 1 <= int(raw) <= maximum:
        raise ValueError(f"Invalid {name}")
    return int(raw)


ABSOLUTE_DAYS = configured_days("WP_OWNER_SESSION_MAX_DAYS", 30, 30)
SESSION_DAYS = configured_days("WP_OWNER_SESSION_IDLE_DAYS", 7, ABSOLUTE_DAYS)
SESSION_TTL = SESSION_DAYS * 86400
ABSOLUTE_TTL = ABSOLUTE_DAYS * 86400
RENEW_AFTER = min(86400, SESSION_TTL // 2)


def valid_browser_record(record, now=None) -> bool:
    """Legacy records have no trusted issuance date: require fresh sign-in."""
    now = int(time.time()) if now is None else now
    return (auth.valid_owner_record(record, auth.owner_version())
            and type(record.get("issued")) is int
            and 0 < record["issued"] <= now < record["exp"]
            and record["exp"] <= record["issued"] + ABSOLUTE_TTL
            and record["exp"] <= now + SESSION_TTL)


def session_key(token: str) -> str:
    return auth.storage("browser", auth.sha(token))


def write_cookie(response: Response, token: str, ttl: int = SESSION_TTL) -> Response:
    response.set_cookie(
        browser.COOKIE, token, max_age=ttl, secure=True,
        httponly=True, samesite="lax", path="/",
    )
    return response


def create_session(response: Response) -> Response:
    owner = auth.owner_version()
    if not owner:
        raise HTTPException(503, "Owner configuration unavailable")
    token = auth.token()
    now = int(time.time())
    record = {"owner": owner, "issued": now, "exp": now + SESSION_TTL}
    auth.put("browser", auth.sha(token), record, SESSION_TTL)
    return write_cookie(response, token)


def renew_if_due(token: str, response: Response) -> bool:
    """Extend a valid session atomically, never resurrect a signed-out session."""
    if not re.fullmatch(auth.TOKEN_RE, token):
        return False
    key = session_key(token)
    raw = auth.redis("GET", key)
    if not raw:
        return False
    try:
        record = json.loads(raw)
    except (ValueError, TypeError):
        return False
    now = int(time.time())
    if not valid_browser_record(record, now):
        return False
    if record["exp"] - now > SESSION_TTL - RENEW_AFTER:
        return False
    exp = min(now + SESSION_TTL, record["issued"] + ABSOLUTE_TTL)
    if exp <= record["exp"]:
        return False
    ttl = exp - now
    updated = {"owner": record["owner"], "issued": record["issued"], "exp": exp}
    # Compare against the exact record to avoid a logout/renewal race.
    script = (
        "if redis.call('GET',KEYS[1])~=ARGV[1] then return 0 end; "
        "redis.call('SET',KEYS[1],ARGV[2],'XX','EX',ARGV[3]); return 1"
    )
    if auth.redis("EVAL", script, 1, key, raw, json.dumps(updated, separators=(",", ":")), ttl) != 1:
        return False
    write_cookie(response, token, ttl)
    return True


def renewal_allowed(request: Request, response: Response) -> bool:
    if response.status_code not in (200, 303) or "set-cookie" in response.headers:
        return False
    path = request.url.path
    if request.method == "GET" and path == "/panel":
        return request.headers.get("sec-fetch-site", "none") in ("same-origin", "none")
    return (
        request.method == "POST"
        and path in ("/send-review", "/send-confirm")
        and request.headers.get("origin") == auth.BASE
        and request.headers.get("sec-fetch-site", "same-origin") == "same-origin"
    )


async def renew_response(request: Request, response: Response) -> Response:
    if renewal_allowed(request, response):
        token = request.cookies.get(browser.COOKIE, "")
        if token:
            # Renewal is best-effort: a Redis problem must not alter a
            # completed SMTP delivery response or create a new session.
            try:
                await run_in_threadpool(renew_if_due, token, response)
            except Exception:
                pass
    return response


PANEL_PROOF_TTL = 600


def _panel_signature(payload: str) -> str:
    owner = auth.owner_version()
    bridge = os.getenv("WP_BRIDGE_TOKEN", "")
    if not owner or len(bridge)<32:
        raise HTTPException(503, "Owner configuration unavailable")
    return hmac.new(bridge.encode(), ("wp-panel-proof-v2:"+auth.BASE+":"+owner+":"+payload).encode(), hashlib.sha256).hexdigest()


def new_panel_proof() -> str:
    payload = str(int(time.time())+PANEL_PROOF_TTL)+"."+auth.token()
    return payload+"."+_panel_signature(payload)


def panel_proof_ttl(proof: str) -> int:
    if not isinstance(proof,str) or not re.fullmatch(r"[0-9]{1,12}\.[A-Za-z0-9_-]{43}\.[a-f0-9]{64}",proof):
        return 0
    expiry,nonce,signature=proof.split(".")
    ttl=int(expiry)-int(time.time())
    if not 0<ttl<=PANEL_PROOF_TTL or not hmac.compare_digest(signature,_panel_signature(expiry+"."+nonce)):
        return 0
    return ttl


def claim_panel_proof(proof: str) -> bool:
    ttl=panel_proof_ttl(proof)
    return bool(ttl and auth.redis("SET",auth.storage("panel-used",auth.sha(proof)),"1","NX","EX",ttl)=="OK")


def login_page() -> Response:
    # No Redis write or secret storage on anonymous GET; only successful login
    # consumes a signed, short-lived, single-use challenge.
    proof = new_panel_proof()
    return ui.page(
        "WP Mail — owner sign-in",
        f"<p>Sign in on this trusted browser. Session idle limit: {SESSION_DAYS} days; "
        f"absolute limit: {ABSOLUTE_DAYS} days. Sign out on shared devices.</p>"
        "<p>After signing in, reopen your email approval link from ChatGPT. "
        "Request a fresh link if it has expired.</p>"
        + ui.credential_form("/panel", [("proof", proof)], "Sign in"),
    )


async def review(request: Request) -> Response:
    """No credentials or passkey prompts in the email approval flow."""
    try:
        if not sending.enabled():
            raise HTTPException(403, "Owner-approved SMTP is disabled")
        data = await sending.fields(request)
        if set(data) != {"sealed"}:
            raise HTTPException(400, "Invalid approval request")
        sealed = data["sealed"]
        record = sending.unseal(sealed)
        sending.pending_record(record)
        if not browser.session(request):
            return ui.page(
                "Sign in to review",
                "<p>This browser does not have an active owner session. "
                "Sign in once in the dashboard, then reopen this approval link. "
                f"Session idle limit: {SESSION_DAYS} days; absolute limit: {ABSOLUTE_DAYS} days.</p>"
                "<p>No message has been sent.</p>"
                "<p><a href='/panel' target='_blank' rel='noopener noreferrer'>Open owner dashboard</a></p>"
                "<form method='post' action='/send-review'>"
                + ui.hidden_field("sealed", sealed)
                + "<button type='submit'>Continue after sign-in</button></form>"
                "<p>If the approval link has expired, request a new link in ChatGPT.</p>",
            )
        raw = urlencode({"sealed": sealed}).encode()
        received = False

        async def receive():
            nonlocal received
            if not received:
                received = True
                return {"type": "http.request", "body": raw, "more_body": False}
            return {"type": "http.disconnect"}

        return await sending.review(Request(request.scope, receive))
    except HTTPException as exc:
        return sending.html_error(str(exc.detail), exc.status_code)
    except Exception:
        return sending.html_error("Could not open the approval. No message was sent.", 503)


def selftest() -> dict[str, bool]:
    """Use isolated synthetic sessions and remove every temporary record."""
    from starlette.datastructures import Headers
    from http.cookies import SimpleCookie

    checks = {}
    created = create_session(Response())
    cookie = SimpleCookie()
    cookie.load(created.headers["set-cookie"])
    token = cookie[browser.COOKIE].value
    legacy, expired, wrong, renewable = auth.token(), auth.token(), auth.token(), auth.token()
    fixtures = [token, legacy, expired, wrong, renewable]
    owner = auth.owner_version()
    try:
        checks["cookie_lifetime_bounded"] = cookie[browser.COOKIE]["max-age"] == str(SESSION_TTL)
        checks["cookie_security_flags"] = bool(cookie[browser.COOKIE]["secure"] and cookie[browser.COOKIE]["httponly"] and cookie[browser.COOKIE]["samesite"].lower() == "lax" and cookie[browser.COOKIE]["path"] == "/" and not cookie[browser.COOKIE]["domain"])
        stored = auth.get("browser", auth.sha(token))
        checks["new_session_valid"] = valid_browser_record(stored)
        checks["redis_ttl_bounded"] = SESSION_TTL - 60 <= int(auth.redis("TTL", session_key(token))) <= SESSION_TTL
        checks["raw_cookie_not_stored_in_record"] = token not in json.dumps(stored) and token not in session_key(token)
        checks["recent_session_not_rewritten"] = not renew_if_due(token, Response())
        auth.put("browser", auth.sha(legacy), {"owner": owner, "exp": int(time.time()) + 600}, 600)
        updated = Response()
        checks["legacy_session_requires_fresh_login"] = not renew_if_due(legacy, updated)
        now = int(time.time())
        issued = now - RENEW_AFTER
        auth.put("browser", auth.sha(renewable), {"owner": owner, "issued": issued, "exp": now + SESSION_TTL - RENEW_AFTER}, SESSION_TTL - RENEW_AFTER)
        renewed = renew_if_due(renewable, updated)
        checks["renewal_preserves_cookie_identity"] = ((renewed and renewable in updated.headers.get("set-cookie", "")) if ABSOLUTE_TTL > SESSION_TTL else not renewed)
        stored_renewal = auth.get("browser", auth.sha(renewable))
        checks["renewal_respects_absolute_expiry"] = stored_renewal["issued"] == issued and stored_renewal["exp"] <= issued + ABSOLUTE_TTL
        auth.put("browser", auth.sha(expired), {"owner": owner, "exp": 0}, 60)
        checks["expired_session_not_resurrected"] = not renew_if_due(expired, Response())
        auth.put("browser", auth.sha(wrong), {"owner": "wrong", "exp": int(time.time()) + 600}, 600)
        checks["wrong_owner_session_rejected"] = not renew_if_due(wrong, Response())
        auth.redis("DEL", session_key(renewable))
        checks["signed_out_session_not_resurrected"] = not renew_if_due(renewable, Response())
        checks["unknown_session_rejected"] = not renew_if_due(auth.token(), Response())
        checks["invalid_cookie_rejected"] = not renew_if_due("../invalid", Response())
        checks["approval_link_ttl_unchanged"] = sending.TTL == 300
        def request(path, method, headers=None):
            return Request({"type":"http","method":method,"path":path,"headers":list((headers or Headers()).raw),"query_string":b"","scheme":"https","server":(auth.HOST,443)})
        checks["same_origin_review_renews"] = renewal_allowed(request("/send-review","POST",Headers({"origin":auth.BASE,"sec-fetch-site":"same-origin"})), Response())
        checks["cross_origin_review_not_renewed"] = not renewal_allowed(request("/send-review","POST",Headers({"origin":"https://example.invalid","sec-fetch-site":"cross-site"})), Response())
        checks["logout_not_renewed"] = not renewal_allowed(request("/logout","POST",Headers({"origin":auth.BASE})), Response())
        checks["unauthorized_response_not_renewed"] = not renewal_allowed(request("/send-review","POST",Headers({"origin":auth.BASE})), Response(status_code=403))
        checks["new_cookie_not_overwritten"] = not renewal_allowed(request("/panel","GET"), created)
    finally:
        for value in fixtures:
            auth.redis("DEL", session_key(value))
    return checks
