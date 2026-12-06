"""Owner-confirmed SMTP delivery. MCP read tokens cannot initiate SMTP delivery."""
from __future__ import annotations

import base64
import hashlib
import hmac
import html
import json
import os
import re
import smtplib
import time
from email import policy
from email.message import EmailMessage
from email.utils import formatdate
from urllib.parse import parse_qs

from cryptography.fernet import Fernet, InvalidToken
from fastapi import HTTPException, Request
from pydantic import ValidationError
from starlette.concurrency import run_in_threadpool

import english_ui as ui
import mail_oauth_v05 as auth
import mail_v052 as browser
import mail_v04_core as core

VERSION = "0.6.1"
TTL = 300
MAX_DRAFT_BYTES = 4000
PENDING = "send_pending_v1"
RESULT = "send_result_v1"
PROOF = "send_review_v1"


def enabled():
    return os.getenv("WP_OWNER_APPROVED_SEND_ENABLED") == "true" and len(os.getenv("WP_SEND_SIGNING_KEY", "")) >= 32


def canonical(value):
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode()


def cipher():
    key = hmac.new(os.environ["WP_SEND_SIGNING_KEY"].encode(), b"wp-owner-approved-send:v1:encryption", hashlib.sha256).digest()
    return Fernet(base64.urlsafe_b64encode(key))


def fingerprint(draft):
    key = os.environ["WP_SEND_SIGNING_KEY"].encode()
    return hmac.new(key, b"wp-owner-approved-send:v1:draft:" + canonical(draft), hashlib.sha256).hexdigest()


def normalize(value):
    try:
        draft = core.Draft.model_validate(value)
        core.validate_draft(draft)
    except (ValidationError, HTTPException, TypeError, ValueError):
        raise HTTPException(422, "Invalid recipients, subject, or draft") from None
    if draft.attachments:
        raise HTTPException(422, "Outgoing attachments are not supported in this release")
    d = draft.model_dump(mode="json")
    if len(canonical(d)) > MAX_DRAFT_BYTES:
        raise HTTPException(413, "Draft exceeds the 4000-byte approval limit")
    if "\x00" in d["body"]:
        raise HTTPException(422, "Invalid message body")
    return d


def seal(draft, nonce):
    return cipher().encrypt(canonical({
        "draft": draft, "nonce": nonce, "owner": auth.owner_version(),
        "exp": int(time.time()) + TTL, "purpose": "owner-smtp-v1",
    })).decode()


def unseal(token):
    if not isinstance(token, str) or not re.fullmatch(r"[A-Za-z0-9_=-]{1,8192}", token):
        raise HTTPException(400, "Invalid approval request")
    try:
        record = json.loads(cipher().decrypt(token.encode(), ttl=TTL))
        if record.get("purpose") != "owner-smtp-v1" or not auth.same(record.get("owner", ""), auth.owner_version()) or record["exp"] <= time.time() or not re.fullmatch(auth.TOKEN_RE, record["nonce"]):
            raise ValueError
        record["draft"] = normalize(record["draft"])
        return record
    except (InvalidToken, ValueError, TypeError, KeyError, HTTPException):
        raise HTTPException(410, "Approval expired or invalid") from None


def pending_record(record):
    nonce = record["nonce"]
    current = auth.get(PENDING, auth.sha(nonce))
    if not auth.valid_owner_record(current, auth.owner_version()) or not auth.same(current.get("digest", ""), fingerprint(record["draft"])):
        raise HTTPException(410, "Approval expired or already used")
    return current


def prepare(value):
    if not enabled():
        raise HTTPException(403, "Owner-approved SMTP is disabled")
    draft = normalize(value)
    if not auth.rate("owner-smtp-prepare", 15, 300):
        raise HTTPException(429, "Too many approval requests")
    nonce = auth.token()
    token = seal(draft, nonce)
    record = {"owner": auth.owner_version(), "digest": fingerprint(draft), "exp": int(time.time()) + TTL}
    auth.put(PENDING, auth.sha(nonce), record, TTL)
    return {
        "status": "awaiting_owner_approval", "message_sent": False,
        "approval_url": auth.BASE + "/send-approval#" + token,
        "confirmation_token": nonce, "expires_in_seconds": TTL,
        "preview": draft,
        "message": "Open the approval link and personally confirm the exact recipients, subject and body. A chat confirmation alone cannot send. send_message checks delivery status; it cannot send.",
    }


def status(value):
    if not enabled():
        raise HTTPException(403, "Owner-approved SMTP is disabled")
    if not isinstance(value, dict) or set(value) != {"draft", "confirmation_token"}:
        raise HTTPException(422, "Invalid status request")
    draft = normalize(value["draft"])
    nonce = value["confirmation_token"]
    if not isinstance(nonce, str) or not re.fullmatch(auth.TOKEN_RE, nonce):
        raise HTTPException(403, "Invalid confirmation reference")
    key = auth.sha(nonce)
    current = auth.get(RESULT, key) or auth.get(PENDING, key)
    if not isinstance(current, dict) or not auth.same(current.get("owner", ""), auth.owner_version()) or not auth.same(current.get("digest", ""), fingerprint(draft)):
        raise HTTPException(410, "Approval expired or unknown")
    state = current.get("status", "awaiting_owner_approval")
    return {"status": state, "message_sent": True if state == "accepted_by_smtp" else False if state == "awaiting_owner_approval" else None,
            "refused_recipient_count": current.get("refused_recipient_count"),
            "note": "SMTP acceptance does not prove inbox delivery. Never automatically retry uncertain or partial delivery."}


def set_result(record, state, refused=None):
    value = {"owner": auth.owner_version(), "digest": fingerprint(record["draft"]), "status": state, "refused_recipient_count": refused}
    if auth.redis("SET", auth.storage(RESULT, auth.sha(record["nonce"])), json.dumps(value, separators=(",", ":")), "EX", 900) != "OK":
        raise HTTPException(503, "Delivery status unavailable; do not retry")


def make_message(draft, nonce, sender):
    message = EmailMessage(policy=policy.SMTP)
    message["From"] = sender
    message["To"] = ", ".join(draft["to"])
    if draft["cc"]:
        message["Cc"] = ", ".join(draft["cc"])
    message["Subject"] = draft["subject"]
    message["Date"] = formatdate(localtime=False)
    message["Message-ID"] = f"<{nonce}@{sender.split('@')[-1]}>"
    message.set_content(draft["body"])
    return message, draft["to"] + draft["cc"] + draft["bcc"]


def deliver(record):
    """Call only after owner-session, origin, proof and atomic claim checks."""
    from app import credentials, TLS
    user, password = credentials()
    message, recipients = make_message(record["draft"], record["nonce"], user)
    with smtplib.SMTP_SSL("smtp.wp.pl", 465, context=TLS, timeout=15) as smtp:
        smtp.login(user, password)
        refused = smtp.send_message(message, from_addr=user, to_addrs=recipients)
    return len(refused)


def claim(record):
    expected = pending_record(record)
    if auth.get(PENDING, auth.sha(record["nonce"]), True) != expected:
        raise HTTPException(410, "Approval already used")
    set_result(record, "delivery_in_progress")


def send_once(record, transport=deliver):
    claim(record)
    try:
        refused = transport(record)
    except Exception:
        set_result(record, "delivery_uncertain")
        return "delivery_uncertain"
    state = "partially_accepted_by_smtp" if refused else "accepted_by_smtp"
    set_result(record, state, refused)
    return state


def html_error(message, status_code):
    return ui.page("WP Mail — send approval", "<p>" + html.escape(message) + "</p>", status=status_code)


def landing():
    nonce = auth.token()
    script = """<script nonce='NONCE'>
(() => {
    const token = location.hash.slice(1);
    if (!/^[A-Za-z0-9_=-]{1,8192}$/.test(token)) {
        document.getElementById('status').textContent = 'Invalid or missing approval link. Request a new one in ChatGPT.';
        return;
    }
    history.replaceState(null, '', location.pathname);
    const form = document.createElement('form');
    form.method = 'POST'; form.action = '/send-review';
    const field = document.createElement('input');
    field.type = 'hidden'; field.name = 'sealed'; field.value = token;
    form.appendChild(field); document.body.appendChild(form); form.submit();
})();
</script>""".replace("NONCE", nonce)
    csp = "default-src 'none'; script-src 'nonce-" + nonce + "'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'"
    return ui.page("WP Mail — send approval", "<p id='status'>Opening the review page. No message has been sent.</p><noscript>JavaScript is required.</noscript>" + script, csp=csp)


async def fields(request):
    if request.headers.get("origin") != auth.BASE or request.headers.get("sec-fetch-site", "same-origin") != "same-origin":
        raise HTTPException(403, "Cross-origin request rejected")
    if request.headers.get("content-type", "").split(";")[0] != "application/x-www-form-urlencoded":
        raise HTTPException(400, "Invalid form")
    try:
        raw = await auth.bounded(request, 16384)
        parsed = parse_qs(raw.decode(), strict_parsing=True, keep_blank_values=True, max_num_fields=5)
        if any(len(v) != 1 for v in parsed.values()):
            raise ValueError
        return {k: v[0] for k, v in parsed.items()}
    except (UnicodeError, ValueError):
        raise HTTPException(400, "Invalid form") from None


async def review(request: Request):
    try:
        if not enabled():
            raise HTTPException(403, "Owner-approved SMTP is disabled")
        data = await fields(request)
        if set(data) not in ({"sealed"}, {"sealed", "owner_key", "bridge_token"}):
            raise HTTPException(400, "Invalid form")
        token = data["sealed"]
        record = unseal(token)
        pending_record(record)
        session = browser.session(request)
        needs_cookie = False
        if not session:
            if "owner_key" not in data:
                form = '<form method="post" action="/send-review">' + ui.hidden_field("sealed", token) + ui.password_field("owner_key", "OAuth owner key") + ui.password_field("bridge_token", "Existing backend key") + '<button type="submit">Sign in to review</button></form>'
                return ui.page("WP Mail — owner sign-in", "<p>Sign in to review this message. No message has been sent.</p>" + form)
            if not auth.rate("owner-smtp-login", 10, 300) or not auth.verify_owner(data["owner_key"], data["bridge_token"]):
                raise HTTPException(403, "Invalid owner credentials")
            needs_cookie = True
        proof = auth.token()
        auth.put(PROOF, auth.sha(proof), {"owner": auth.owner_version(), "nonce": record["nonce"]}, TTL)
        draft = record["draft"]
        from app import credentials
        sender, _ = credentials()
        def field(label, value):
            return "<p><strong>" + label + "</strong><br><span style='overflow-wrap:anywhere;white-space:pre-wrap'>" + html.escape(value) + "</span></p>"
        body = "<p>Review every field. Selecting Send message will submit this exact email to WP SMTP. This action cannot be undone.</p>"
        body += field("From", sender) + field("To", ", ".join(draft["to"])) + field("Cc", ", ".join(draft["cc"]) or "(none)") + field("Bcc", ", ".join(draft["bcc"]) or "(none)") + field("Subject", draft["subject"]) + field("Body", draft["body"])
        body += '<form method="post" action="/send-confirm">' + ui.hidden_field("sealed", token) + ui.hidden_field("proof", proof) + '<button type="submit">Send message</button></form><p>Close this page to cancel. No message has been sent yet.</p>'
        response = ui.page("WP Mail — review and send", body)
        return browser.cookie_set(response) if needs_cookie else response
    except HTTPException as exc:
        return html_error(str(exc.detail), exc.status_code)
    except Exception:
        return html_error("Could not open the approval. No message was sent.", 503)


async def confirm(request: Request):
    try:
        if not enabled():
            raise HTTPException(403, "Owner-approved SMTP is disabled")
        data = await fields(request)
        if not browser.session(request):
            raise HTTPException(403, "Owner session required")
        if set(data) != {"sealed", "proof"} or not re.fullmatch(auth.TOKEN_RE, data["proof"]):
            raise HTTPException(400, "Invalid approval form")
        record = unseal(data["sealed"])
        proof = auth.get(PROOF, auth.sha(data["proof"]), True)
        if not isinstance(proof, dict) or not auth.same(proof.get("owner", ""), auth.owner_version()) or not auth.same(proof.get("nonce", ""), record["nonce"]):
            raise HTTPException(403, "Approval proof invalid or used")
        if not auth.rate("owner-smtp-confirm", 10, 300):
            raise HTTPException(429, "Too many send requests")
        state = await run_in_threadpool(send_once, record)
        if state == "accepted_by_smtp":
            return ui.page("Message accepted", "<p>WP SMTP accepted the message. Inbox delivery is not guaranteed.</p>")
        return html_error("Delivery was partial or uncertain. Check your mailbox before attempting another send. Do not retry automatically.", 502)
    except HTTPException as exc:
        return html_error(str(exc.detail), exc.status_code)
    except Exception:
        return html_error("Delivery status unavailable. Do not retry automatically.", 503)


def smtp_probe():
    from app import credentials, TLS
    try:
        user, password = credentials()
        with smtplib.SMTP_SSL("smtp.wp.pl", 465, context=TLS, timeout=10) as smtp:
            smtp.login(user, password)
            code, _ = smtp.noop()
        return {"authenticated": True, "noop_ok": code == 250, "message_sent": False}
    except Exception as exc:
        return {"authenticated": False, "noop_ok": False, "error_type": type(exc).__name__, "message_sent": False}


def selftest():
    draft = normalize({"to": ["fixture@example.invalid"], "cc": [], "bcc": ["blind@example.invalid"], "subject": "Synthetic test", "body": "Synthetic message"})
    nonce = auth.token()
    token = seal(draft, nonce)
    record = unseal(token)
    message, recipients = make_message(draft, nonce, "sender@example.invalid")
    results = {
        "feature_enabled": enabled(),
        "legacy_smtp_disabled": os.getenv("WP_SEND_ENABLED") != "true",
        "encrypted_draft": "Synthetic message" not in token,
        "encrypted_roundtrip": record["draft"] == draft,
        "bcc_envelope_only": "Bcc" not in message and "blind@example.invalid" in recipients,
        "subject_preserved": str(message["Subject"]) == draft["subject"],
        "body_preserved": message.get_content().strip() == draft["body"],
        "changed_draft_fingerprint": fingerprint({**draft, "subject": "Changed"}) != fingerprint(draft),
    }
    for label, bad in (
        ("header_injection_rejected", {**draft, "subject": "bad\r\nBcc: other@example.invalid"}),
        ("duplicate_recipients_rejected", {**draft, "cc": draft["to"]}),
        ("oversize_draft_rejected", {**draft, "body": "x" * 5000}),
        ("invalid_recipient_rejected", {**draft, "to": ["not-an-address"]}),
    ):
        try:
            normalize(bad)
            results[label] = False
        except HTTPException:
            results[label] = True
    try:
        unseal(token[:20] + ("A" if token[20] != "A" else "B") + token[21:])
        results["tamper_rejected"] = False
    except HTTPException:
        results["tamper_rejected"] = True
    pending = {"owner": auth.owner_version(), "digest": fingerprint(draft), "exp": int(time.time()) + TTL}
    auth.put(PENDING, auth.sha(nonce), pending, TTL)
    calls = []
    def simulated_transport(value):
        calls.append(value["nonce"])
        return 0
    try:
        results["pending_status"] = status({"draft": draft, "confirmation_token": nonce})["status"] == "awaiting_owner_approval"
        results["mock_send_once"] = send_once(record, simulated_transport) == "accepted_by_smtp" and len(calls) == 1
        results["accepted_status"] = status({"draft": draft, "confirmation_token": nonce})["status"] == "accepted_by_smtp"
        try:
            send_once(record, simulated_transport)
            results["replay_rejected"] = False
        except HTTPException:
            results["replay_rejected"] = len(calls) == 1
        try:
            status({"draft": {**draft, "subject": "Changed"}, "confirmation_token": nonce})
            results["changed_status_draft_rejected"] = False
        except HTTPException:
            results["changed_status_draft_rejected"] = True
    finally:
        auth.redis("DEL", auth.storage(PENDING, auth.sha(nonce)))
        auth.redis("DEL", auth.storage(RESULT, auth.sha(nonce)))
    return {"checks": results, "passed": sum(results.values()), "total": len(results), "smtp": smtp_probe(), "message_sent": False}
