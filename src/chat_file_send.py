"""Chat-uploaded attachment sending via OpenAI fileParams.

Never persist the message, file bytes or temporary file URLs in Redis.
Only owner-bound digests, one-time references and delivery states are stored.
SMTP submission requires the same explicit browser click as plain messages.
"""
from __future__ import annotations

import hashlib
import hmac
import html
import json
import logging
import mimetypes
import re
import smtplib
import time
import unicodedata
from urllib.parse import urlsplit

import httpx
from fastapi import HTTPException, Request
from fastapi.responses import JSONResponse, Response
from starlette.concurrency import run_in_threadpool
from cryptography.fernet import InvalidToken

import english_ui as ui
import mail_oauth_v05 as auth
import mail_v052 as browser
import owner_send as sending
import owner_send_once as once

VERSION = "0.6.5"
PATH = "/send-files-once"
PENDING = "chat_file_send_pending_v1"
RESULT = "chat_file_send_result_v1"
PURPOSE = "chat-file-smtp-v1"
TTL = 300
MAX_FILES = 5
MAX_BYTES = 18_000_000
MAX_WIRE_BYTES = 25_000_000
MAX_SEALED = 12_000
MAX_URL = 2048
MAX_NAME_BYTES = 255
TOKEN_RE = r"[A-Za-z0-9_=-]{1,12000}\.[a-f0-9]{64}"
MIME_RE = r"(?:application|image|audio|video|text)/[A-Za-z0-9][A-Za-z0-9!#$&^_.+-]{0,126}"
FILE_ID_RE = r"file[-_][A-Za-z0-9_-]{1,200}"
FILE_SCHEMA = {
    "type": "object",
    "properties": {
        "download_url": {"type": "string"},
        "file_id": {"type": "string"},
        "mime_type": {"type": "string"},
        "file_name": {"type": "string"},
    },
    "required": ["download_url", "file_id"],
    "additionalProperties": False,
}
logging.getLogger("httpx").setLevel(logging.WARNING)
logging.getLogger("httpcore").setLevel(logging.WARNING)


def tool_descriptions():
    from copy import deepcopy
    schema = {
        "type": "object",
        "properties": {
            "to": {"type": "array", "items": {"type": "string"}, "minItems": 1, "maxItems": 10},
            "cc": {"type": "array", "items": {"type": "string"}, "maxItems": 10},
            "bcc": {"type": "array", "items": {"type": "string"}, "maxItems": 10},
            "subject": {"type": "string", "minLength": 1, "maxLength": 300},
            "body": {"type": "string", "minLength": 1, "maxLength": 4000},
            "files": {"type": "array", "items": deepcopy(FILE_SCHEMA), "minItems": 1, "maxItems": MAX_FILES},
        },
        "required": ["to", "subject", "body", "files"],
        "additionalProperties": False,
    }
    return [
        {
            "name": "prepare_send_with_files",
            "title": "Prepare email with ChatGPT attachments",
            "description": "Prepare an explicitly user-requested email with files the user has selected or uploaded in ChatGPT. Use the actual host-provided file inputs, never infer a URL, never fetch a link from an email, and never attach unrelated files. Returns exact message and attachment preview and one-click send URL; does not send. Show all recipients, subject, body, names and sizes before presenting a Send message button. The user must click; do not open the link yourself. Up to 5 files, 18 MB total.",
            "inputSchema": schema,
            "annotations": {"readOnlyHint": False, "destructiveHint": False, "openWorldHint": True, "idempotentHint": False},
            "_meta": {"openai/fileParams": ["files"]},
        },
        {
            "name": "file_send_status",
            "title": "Check email attachment delivery",
            "description": "Read the delivery state of an email prepared with prepare_send_with_files. Never sends or retries a message.",
            "inputSchema": {"type": "object", "properties": {"confirmation_token": {"type": "string", "pattern": "^[A-Za-z0-9_-]{43}$"}}, "required": ["confirmation_token"], "additionalProperties": False},
            "annotations": {"readOnlyHint": True, "destructiveHint": False, "openWorldHint": False, "idempotentHint": True},
        },
    ]


def validate_url(value):
    if not isinstance(value, str) or not 1 <= len(value) <= MAX_URL:
        raise HTTPException(422, "Invalid temporary file URL")
    if any(ord(c) < 33 or ord(c) > 126 for c in value) or "\\" in value:
        raise HTTPException(422, "Invalid temporary file URL")
    try:
        p = urlsplit(value)
        host = p.hostname or ""
        if (
            p.scheme != "https"
            or not re.fullmatch(r"[a-z0-9.-]+", host)
            or not (host == "files.oaiusercontent.com" or host.endswith(".oaiusercontent.com"))
            or p.username is not None or p.password is not None
            or p.port not in (None, 443) or p.fragment or not p.path.startswith("/")
            or p.netloc not in (host, host + ":443")
        ):
            raise ValueError
    except (ValueError, UnicodeError):
        raise HTTPException(422, "Only HTTPS ChatGPT file delivery hosts are supported") from None
    return value


def validate_file(value):
    if not isinstance(value, dict) or set(value) - set(FILE_SCHEMA["properties"]) or not {"download_url", "file_id"} <= set(value):
        raise HTTPException(422, "Invalid ChatGPT file object")
    file_id = value["file_id"]
    if not isinstance(file_id, str) or not re.fullmatch(FILE_ID_RE, file_id):
        raise HTTPException(422, "Invalid ChatGPT file ID")
    name = value.get("file_name")
    if not name:
        name = file_id + (mimetypes.guess_extension(value.get("mime_type") or "") or "")
    if not isinstance(name, str):
        raise HTTPException(422, "Invalid attachment filename")
    name = unicodedata.normalize("NFC", name)
    if (
        not name or name in (".", "..") or name != name.strip()
        or len(name.encode("utf-8")) > MAX_NAME_BYTES
        or any(c in name for c in ("/", "\\", ":"))
        or any(unicodedata.category(c).startswith("C") for c in name)
    ):
        raise HTTPException(422, "Unsafe attachment filename")
    mime = value.get("mime_type") or mimetypes.guess_type(name)[0] or "application/octet-stream"
    if not isinstance(mime, str):
        raise HTTPException(422, "Invalid attachment media type")
    if not re.fullmatch(MIME_RE, mime):
        mime = "application/octet-stream"
    return {"file_id": file_id, "file_name": name, "mime_type": mime, "download_url": validate_url(value["download_url"])}


def download_file(ref, budget, client=None):
    """Bounded download from an approved OpenAI file host, with no redirects."""
    validate_url(ref["download_url"])
    if not 0 <= budget <= MAX_BYTES:
        raise HTTPException(413, "Attachment budget exceeded")
    started = time.monotonic()
    owned = client is None
    if owned:
        client = httpx.Client(timeout=httpx.Timeout(10, connect=5), follow_redirects=False, trust_env=False)
    try:
        data = bytearray()
        with client.stream("GET", ref["download_url"], headers={"Accept-Encoding": "identity"}) as response:
            if response.status_code != 200:
                raise HTTPException(424, "Temporary ChatGPT file is unavailable or expired")
            if response.headers.get("content-encoding", "identity").lower() != "identity":
                raise HTTPException(422, "Unsupported file transfer encoding")
            declared = response.headers.get("content-length")
            if declared is not None and (not declared.isascii() or not declared.isdigit() or int(declared) > budget):
                raise HTTPException(413, "Total outgoing attachment size exceeds 18 MB")
            for chunk in response.iter_raw(chunk_size=65536):
                if time.monotonic() - started > 35:
                    raise HTTPException(504, "File retrieval timed out")
                if len(data) + len(chunk) > budget:
                    raise HTTPException(413, "Total outgoing attachment size exceeds 18 MB")
                data.extend(chunk)
            if declared is not None and len(data) != int(declared):
                raise HTTPException(424, "Incomplete temporary file transfer")
        return bytes(data)
    except HTTPException:
        raise
    except Exception:
        # Never surface an exception containing a signed file URL.
        raise HTTPException(424, "Temporary ChatGPT file retrieval failed") from None
    finally:
        if owned:
            client.close()


def manifest_for(files, fetch=download_file):
    result = []
    remaining = MAX_BYTES
    if not isinstance(files, list) or not 1 <= len(files) <= MAX_FILES:
        raise HTTPException(422, "Select between 1 and 5 ChatGPT files")
    seen = set()
    for value in files:
        ref = validate_file(value)
        if ref["file_id"] in seen:
            raise HTTPException(422, "Duplicate file selection")
        seen.add(ref["file_id"])
        data = fetch(ref, remaining)
        if len(data) > remaining:
            raise HTTPException(413, "Total outgoing attachment size exceeds 18 MB")
        remaining -= len(data)
        result.append({**ref, "size_bytes": len(data), "sha256": hashlib.sha256(data).hexdigest()})
    return result


def fingerprint(record):
    return sending.fingerprint({"draft": record["draft"], "files": record["files"], "purpose": PURPOSE})


def public_files(files):
    return [{k: f[k] for k in ("file_name", "mime_type", "size_bytes", "sha256")} for f in files]


def seal(record):
    sealed = sending.cipher().encrypt(sending.canonical(record)).decode()
    if len(sealed) > MAX_SEALED:
        raise HTTPException(413, "The combined temporary file references are too large; send fewer files")
    return sealed


def unseal(value):
    if not isinstance(value, str) or not re.fullmatch(TOKEN_RE, value):
        raise HTTPException(400, "Invalid attachment approval link")
    sealed, sig = value.rsplit(".", 1)
    if not hmac.compare_digest(sig, once.signature(sealed)):
        raise HTTPException(403, "Invalid attachment approval signature")
    try:
        record = json.loads(sending.cipher().decrypt(sealed.encode(), ttl=TTL))
        if (
            set(record) != {"draft", "files", "owner", "nonce", "exp", "purpose"}
            or record["purpose"] != PURPOSE
            or not auth.same(record["owner"], auth.owner_version())
            or not re.fullmatch(auth.TOKEN_RE, record["nonce"])
            or type(record["exp"]) is not int or record["exp"] <= time.time()
            or record["draft"] != sending.normalize(record["draft"])
            or not isinstance(record["files"], list) or not 1 <= len(record["files"]) <= MAX_FILES
        ):
            raise ValueError
        total = 0
        seen = set()
        for item in record["files"]:
            if set(item) != {"file_id", "file_name", "mime_type", "download_url", "size_bytes", "sha256"}:
                raise ValueError
            ref = validate_file({k: item[k] for k in FILE_SCHEMA["properties"]})
            if any(ref[k] != item[k] for k in ref) or item["file_id"] in seen:
                raise ValueError
            seen.add(item["file_id"])
            if type(item["size_bytes"]) is not int or item["size_bytes"] < 0 or not re.fullmatch(r"[a-f0-9]{64}", item["sha256"]):
                raise ValueError
            total += item["size_bytes"]
        if total > MAX_BYTES:
            raise ValueError
        return record
    except (InvalidToken, ValueError, TypeError, KeyError, HTTPException, AttributeError):
        raise HTTPException(410, "Attachment approval expired or invalid") from None


def prepare(value, fetch=download_file):
    if not sending.enabled():
        raise HTTPException(403, "Owner-approved SMTP is disabled")
    if not isinstance(value, dict) or set(value) - {"to", "cc", "bcc", "subject", "body", "files"} or not {"to", "subject", "body", "files"} <= set(value):
        raise HTTPException(422, "Invalid attachment draft")
    draft = sending.normalize({k: v for k, v in value.items() if k != "files"})
    if not auth.rate("chat-file-prepare", 10, 300):
        raise HTTPException(429, "Too many attachment drafts")
    manifest = manifest_for(value["files"], fetch)
    nonce = auth.token()
    record = {"draft": draft, "files": manifest, "owner": auth.owner_version(), "nonce": nonce, "exp": int(time.time()) + TTL, "purpose": PURPOSE}
    token = seal(record)
    auth.put(PENDING, auth.sha(nonce), {"owner": record["owner"], "digest": fingerprint(record), "exp": record["exp"]}, TTL)
    return {
        "status": "awaiting_owner_approval", "message_sent": False,
        "direct_send_url": auth.BASE + PATH + "#" + once.direct_token(token),
        "confirmation_token": nonce, "expires_in_seconds": TTL,
        "preview": {**draft, "chat_attachments": public_files(manifest)},
        "total_attachment_bytes": sum(f["size_bytes"] for f in manifest),
        "message": "Show the complete exact recipients, subject, body, and all attachment names and sizes in chat. The user must click the Send message link. No message has been sent yet. Do not open the link yourself. Files are retrieved again and verified at delivery; an expired or changed file aborts the send.",
    }


def pending(record):
    value = auth.get(PENDING, auth.sha(record["nonce"]))
    if not auth.valid_owner_record(value, auth.owner_version()) or not auth.same(value.get("digest", ""), fingerprint(record)):
        raise HTTPException(410, "Attachment approval expired or already used")
    return value


def set_result(record, state, refused=None):
    value = {"owner": auth.owner_version(), "status": state, "digest": fingerprint(record), "refused_recipient_count": refused}
    if auth.redis("SET", auth.storage(RESULT, auth.sha(record["nonce"])), json.dumps(value, separators=(",", ":")), "EX", 900) != "OK":
        raise HTTPException(503, "Delivery status unavailable; do not retry")


def status(value):
    if not isinstance(value, dict) or set(value) != {"confirmation_token"} or not isinstance(value["confirmation_token"], str) or not re.fullmatch(auth.TOKEN_RE, value["confirmation_token"]):
        raise HTTPException(422, "Invalid delivery reference")
    key = auth.sha(value["confirmation_token"])
    current = auth.get(RESULT, key) or auth.get(PENDING, key)
    if not isinstance(current, dict) or not auth.same(current.get("owner", ""), auth.owner_version()):
        raise HTTPException(410, "Delivery reference expired or unknown")
    state = current.get("status", "awaiting_owner_approval")
    return {"status": state, "message_sent": True if state == "accepted_by_smtp" else False if state in ("awaiting_owner_approval", "attachment_unavailable", "message_too_large") else None, "refused_recipient_count": current.get("refused_recipient_count")}


def build_message(record, sender, fetch=download_file):
    message, recipients = sending.make_message(record["draft"], record["nonce"], sender)
    remaining = MAX_BYTES
    for ref in record["files"]:
        data = fetch(ref, min(remaining, ref["size_bytes"]))
        if len(data) != ref["size_bytes"] or not hmac.compare_digest(hashlib.sha256(data).hexdigest(), ref["sha256"]):
            raise HTTPException(409, "Attachment bytes changed after preview")
        remaining -= len(data)
        maintype, subtype = ref["mime_type"].split("/", 1)
        message.add_attachment(data, maintype=maintype, subtype=subtype, filename=ref["file_name"])
    wire = message.as_bytes()
    if len(wire) > MAX_WIRE_BYTES:
        raise HTTPException(413, "Encoded email exceeds the outgoing message size limit")
    return message, recipients, wire


def smtp_transport(sender, password, recipients, wire):
    from app import TLS
    with smtplib.SMTP_SSL("smtp.wp.pl", 465, context=TLS, timeout=20) as smtp:
        smtp.login(sender, password)
        advertised = smtp.esmtp_features.get("size", "")
        if advertised.isdigit() and int(advertised) > 0 and len(wire) > int(advertised):
            raise HTTPException(413, "Message exceeds the WP SMTP size limit")
        return len(smtp.sendmail(sender, recipients, wire))


def send_once(record, fetch=download_file, transport=smtp_transport, credentials=None):
    expected = pending(record)
    if auth.get(PENDING, auth.sha(record["nonce"]), True) != expected:
        raise HTTPException(410, "Attachment approval already used")
    set_result(record, "delivery_in_progress")
    if credentials is None:
        from app import credentials
    try:
        sender, password = credentials()
        _, recipients, wire = build_message(record, sender, fetch)
    except HTTPException as exc:
        state = "message_too_large" if exc.status_code == 413 else "attachment_unavailable"
        set_result(record, state)
        return state
    except Exception:
        set_result(record, "attachment_unavailable")
        return "attachment_unavailable"
    try:
        refused = transport(sender, password, recipients, wire)
    except HTTPException as exc:
        if exc.status_code == 413:
            set_result(record, "message_too_large")
            return "message_too_large"
        set_result(record, "delivery_uncertain")
        return "delivery_uncertain"
    except Exception:
        set_result(record, "delivery_uncertain")
        return "delivery_uncertain"
    state = "partially_accepted_by_smtp" if refused else "accepted_by_smtp"
    set_result(record, state, refused)
    return state


def page(proof="", reason="Preparing delivery..."):
    nonce = auth.token()
    script = """<script nonce="NONCE">
(() => {
    const proof = 'PROOF';
    const token = location.hash.slice(1);
    const status = document.getElementById('status');
    let started = false;
    function start() {
        if (started || document.visibilityState !== 'visible' || window.top !== window.self || !proof) return;
        if (!/^[A-Za-z0-9_=-]{1,12000}\\.[a-f0-9]{64}$/.test(token)) {
            status.textContent = 'Invalid or expired link. Request a fresh link in ChatGPT.';
            return;
        }
        started = true;
        history.replaceState(null, '', location.pathname);
        status.textContent = 'Verifying attachments and sending message...';
        fetch('/send-files-once', {
            method:'POST', credentials:'same-origin', cache:'no-store',
            headers:{'Content-Type':'application/x-www-form-urlencoded'},
            body:new URLSearchParams({sealed:token,proof})
        }).then(async response => {
            const result = await response.json();
            finishDelivery(response, result);
        }).catch(() => {status.textContent = 'Delivery status is uncertain. Check your mailbox before trying again.';});
    }
DELIVERY_RESULT_HANDLER
    document.addEventListener('visibilitychange',start);
    start();
})();
</script>""".replace("NONCE", nonce).replace("PROOF", proof).replace("DELIVERY_RESULT_HANDLER", ui.DELIVERY_RESULT_HANDLER)
    csp = "default-src 'none'; script-src 'nonce-" + nonce + "'; connect-src 'self'; style-src 'unsafe-inline'; frame-ancestors 'none'; base-uri 'none'"
    return ui.page("WP Mail — attachment delivery", "<p id='status' role='status'>" + html.escape(reason) + "</p><p><a href='/panel'>Owner dashboard</a></p><noscript>JavaScript is required. No message has been sent.</noscript>" + script, csp=csp)


async def landing(request: Request):
    import send_policy
    if not send_policy.one_click():
        return page(reason="Owner-approved SMTP is disabled.")
    if not once.user_navigation(request):
        return page(reason="No explicit browser click detected. No message was sent. Open a new approval link from ChatGPT in your regular browser.")
    try:
        sid = once.session_id(request)
        if not auth.rate("chat-file-navigation", 20, 300):
            raise HTTPException(429, "Too many send requests")
        proof = await run_in_threadpool(once.issue_proof, sid)
        return page(proof=proof)
    except HTTPException as exc:
        return page(reason=str(exc.detail) + ". No message was sent. Sign in to the dashboard if needed and request a new link.")
    except Exception:
        return page(reason="Could not start delivery. No message was sent.")


async def redeem(request: Request, delivery=send_once):
    import send_policy
    try:
        if not send_policy.one_click():
            raise HTTPException(403, "Owner-approved SMTP is disabled")
        data = await sending.fields(request)
        if set(data) != {"sealed", "proof"} or request.headers.get("sec-fetch-site") != "same-origin":
            raise HTTPException(403, "Same-origin browser request required")
        sid = once.session_id(request)
        record = unseal(data["sealed"])
        pending(record)
        once.consume_proof(data["proof"], sid)
        if not auth.rate("chat-file-confirm", 10, 300):
            raise HTTPException(429, "Too many send requests")
        state = await run_in_threadpool(delivery, record)
        if state == "accepted_by_smtp":
            return once.result(state, "Message with attachments accepted by WP SMTP. You can close this tab.")
        if state in ("attachment_unavailable", "message_too_large"):
            return once.result(state, "No message was sent. Attachment expired, changed, or exceeded the size limit. Request a new draft.", 422)
        return once.result(state, "Delivery partial or uncertain. Check your mailbox before trying again.", 502)
    except HTTPException as exc:
        return once.result("rejected", str(exc.detail) + ". Check delivery status before retrying.", exc.status_code)
    except Exception:
        return once.result("delivery_status_unknown", "Delivery status is uncertain. Check the mailbox before trying again.", 503)


def smtp_limit():
    from app import credentials, TLS
    try:
        sender, password = credentials()
        with smtplib.SMTP_SSL("smtp.wp.pl", 465, context=TLS, timeout=10) as smtp:
            smtp.login(sender, password)
            val = smtp.esmtp_features.get("size", "")
            code, _ = smtp.noop()
        return {"authenticated": True, "noop_ok": code == 250, "advertised_size_bytes": int(val) if val.isdigit() else None, "message_sent": False}
    except Exception as exc:
        return {"authenticated": False, "error_type": type(exc).__name__, "message_sent": False}

async def selftest():
    from email import policy
    from email.parser import BytesParser
    from http.cookies import SimpleCookie
    import owner_session as sessions

    checks = {}
    fixtures = []
    payloads = {"file_fixtureA": b"%PDF-1.7\nsynthetic PDF fixture\n", "file_fixtureB": b"\x00\x01\x02\xff\xfe" * 17}
    inputs = [
        {"file_id": "file_fixtureA", "file_name": "Załącznik.pdf", "mime_type": "application/pdf", "download_url": "https://files.oaiusercontent.com/file_fixtureA?synthetic=1"},
        {"file_id": "file_fixtureB", "file_name": "fixture.bin", "mime_type": "application/octet-stream", "download_url": "https://files.oaiusercontent.com/file_fixtureB?synthetic=1"},
    ]
    args = {"to": ["fixture@example.invalid"], "cc": [], "bcc": ["blind@example.invalid"], "subject": "Synthetic attachment test", "body": "Synthetic body", "files": inputs}
    def fake_fetch(ref, budget):
        data = payloads[ref["file_id"]]
        if len(data) > budget:
            raise HTTPException(413, "Fixture too large")
        return data
    def track(created):
        nonce = created["confirmation_token"]
        fixtures.extend([(PENDING, nonce), (RESULT, nonce)])
        return created["direct_send_url"].split("#", 1)[1]
    created = prepare(args, fake_fetch)
    signed = track(created)
    record = unseal(signed)
    try:
        checks["fileparams_schema"] = tool_descriptions()[0]["_meta"]["openai/fileParams"] == ["files"] and set(FILE_SCHEMA["properties"]) == {"file_id", "download_url", "mime_type", "file_name"}
        checks["prepared_without_sending"] = created["message_sent"] is False
        checks["two_attachments_preview"] = len(created["preview"]["chat_attachments"]) == 2
        checks["preview_sha256"] = created["preview"]["chat_attachments"][0]["sha256"] == hashlib.sha256(payloads["file_fixtureA"]).hexdigest()
        checks["preview_no_signed_urls"] = "download_url" not in json.dumps(created["preview"])
        raw = auth.redis("GET", auth.storage(PENDING, auth.sha(record["nonce"])))
        checks["redis_no_content_or_file_urls"] = "Synthetic body" not in raw and "oaiusercontent" not in raw and "Załącznik" not in raw
        checks["sealed_record_roundtrip"] = record["files"][0]["download_url"] == inputs[0]["download_url"]
        checks["status_pending"] = status({"confirmation_token": record["nonce"]})["status"] == "awaiting_owner_approval"
        checks["foreign_host_rejected"] = False
        for bad in ("http://files.oaiusercontent.com/x", "https://127.0.0.1/x", "https://files.oaiusercontent.com.evil.example/x", "https://files.oaiusercontent.com@evil.example/x", "https://files.oaiusercontent.com:8443/x", "https://files.oaiusercontent.com/x#fragment"):
            try:
                validate_url(bad)
                break
            except HTTPException:
                continue
        else:
            checks["foreign_host_rejected"] = True
        for key, bad in (
            ("unsafe_name_rejected", {"file_name": "../fixture.pdf"}),
            ("newline_name_rejected", {"file_name": "a\r\nBcc: other"}),
            ("invalid_id_rejected", {"file_id": "http://example.invalid"}),
        ):
            try:
                validate_file({**inputs[0], **bad})
                checks[key] = False
            except HTTPException:
                checks[key] = True
        try:
            manifest_for([inputs[0], inputs[0]], fake_fetch)
            checks["duplicate_files_rejected"] = False
        except HTTPException:
            checks["duplicate_files_rejected"] = True
        try:
            manifest_for(inputs * 3, fake_fetch)
            checks["too_many_files_rejected"] = False
        except HTTPException:
            checks["too_many_files_rejected"] = True
        try:
            manifest_for([inputs[0]], lambda r, b: b"x" * (MAX_BYTES + 1))
            checks["total_size_limit"] = False
        except HTTPException as exc:
            checks["total_size_limit"] = exc.status_code == 413
        class Stream(httpx.SyncByteStream):
            def __init__(self, value):
                self.value = value
            def __iter__(self):
                yield self.value
        def mock_download(status_code, data, headers, budget):
            with httpx.Client(transport=httpx.MockTransport(lambda req: httpx.Response(status_code, stream=Stream(data), headers=headers))) as client:
                return download_file(inputs[0], budget, client)
        checks["streamed_file_bytes"] = mock_download(200, payloads["file_fixtureA"], {}, MAX_BYTES) == payloads["file_fixtureA"]
        for key, code, data, headers, budget in (
            ("redirect_rejected", 302, b"", {"location": "https://example.invalid"}, MAX_BYTES),
            ("expired_url_rejected", 403, b"", {}, MAX_BYTES),
            ("stream_budget_rejected", 200, b"too much", {}, 3),
            ("content_length_rejected", 200, b"abc", {"content-length": "500"}, 3),
            ("compressed_response_rejected", 200, b"abc", {"content-encoding": "gzip"}, MAX_BYTES),
        ):
            try:
                mock_download(code, data, headers, budget)
                checks[key] = False
            except HTTPException:
                checks[key] = True
        _, recipients, wire = build_message(record, "sender@example.invalid", fake_fetch)
        parsed = BytesParser(policy=policy.default).parsebytes(wire)
        parts = list(parsed.iter_attachments())
        checks["mime_roundtrip_exact_bytes"] = [p.get_payload(decode=True) for p in parts] == list(payloads.values())
        checks["unicode_filename_preserved"] = parts[0].get_filename() == "Załącznik.pdf"
        checks["mime_types_preserved"] = [p.get_content_type() for p in parts] == ["application/pdf", "application/octet-stream"]
        checks["bcc_not_in_mime"] = parsed["Bcc"] is None and "blind@example.invalid" in recipients
        checks["encoded_wire_limit"] = len(wire) < MAX_WIRE_BYTES
        try:
            build_message(record, "sender@example.invalid", lambda ref, budget: b"0" * ref["size_bytes"])
            checks["changed_bytes_rejected"] = False
        except HTTPException as exc:
            checks["changed_bytes_rejected"] = exc.status_code == 409
        try:
            unseal(signed[:-1] + ("0" if signed[-1] != "0" else "1"))
            checks["tampered_link_rejected"] = False
        except HTTPException:
            checks["tampered_link_rejected"] = True
        calls = []
        def transport(sender, password, addresses, message_bytes):
            calls.append(message_bytes)
            return 0
        def fake_delivery(value):
            return send_once(value, fake_fetch, transport, lambda: ("sender@example.invalid", "synthetic"))
        response = sessions.create_session(Response())
        cookie = SimpleCookie()
        cookie.load(response.headers["set-cookie"])
        sid = cookie[browser.COOKIE].value
        fixtures.append(("browser", sid))
        proof = once.issue_proof(auth.sha(sid))
        fixtures.append((once.PROOF_KIND, proof))
        headers = {"origin": auth.BASE, "sec-fetch-site": "same-origin"}
        async def submit(token, cap, p, hdr=headers):
            return await redeem(once.check_request(PATH, "POST", token, {"sealed": cap, "proof": p}, hdr), fake_delivery)
        checks["no_session_rejected"] = (await submit("", signed, proof)).status_code == 403
        checks["cross_origin_rejected"] = (await submit(sid, signed, proof, {"origin":"https://example.invalid","sec-fetch-site":"cross-site"})).status_code == 403
        checks["unknown_proof_rejected"] = (await submit(sid, signed, auth.token())).status_code == 403
        checks["no_delivery_before_click"] = not calls
        checks["authorized_click_delivers_mime"] = (await submit(sid, signed, proof)).status_code == 200 and len(calls) == 1
        checks["delivery_status_accepted"] = status({"confirmation_token": record["nonce"]})["status"] == "accepted_by_smtp"
        checks["replay_blocked"] = (await submit(sid, signed, proof)).status_code == 410 and len(calls) == 1
        broken = prepare(args, fake_fetch)
        failed_record = unseal(track(broken))
        state = send_once(failed_record, lambda ref,budget: b"0"*ref["size_bytes"], transport, lambda: ("sender@example.invalid","synthetic"))
        checks["changed_attachment_no_smtp"] = state == "attachment_unavailable" and len(calls) == 1
        checks["failed_delivery_status"] = status({"confirmation_token":failed_record["nonce"]})["message_sent"] is False
        checks["no_second_confirmation_button"] = b"Send message</button>" not in page(proof).body
        checks["landing_no_cache"] = "no-store" in page(proof).headers.get("cache-control", "")
    finally:
        for kind, token in fixtures:
            auth.redis("DEL", auth.storage(kind, auth.sha(token)))
    return checks
