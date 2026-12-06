"""Production-compatible attachment limits and owner dashboard."""
from __future__ import annotations

import hashlib
import hmac
import html
import os
import re
from typing import Any

from fastapi import HTTPException, Request
from fastapi.responses import StreamingResponse
from pydantic import SecretStr
from starlette.concurrency import run_in_threadpool

import english_ui as ui
import mail_oauth_v05 as auth
import mail_v04_core as core
import mail_v052 as browser
import mail_v054 as direct
import mail_mcp_v05 as mail

VERSION = "0.6.0"
HARD_MAX = 100_000_000
MAX_BYTES = int(os.getenv("WP_MAX_ATTACHMENT_BYTES", str(HARD_MAX)))
if not 1 <= MAX_BYTES <= HARD_MAX:
    raise ValueError("WP_MAX_ATTACHMENT_BYTES must be between 1 and 100000000")
RAW_LIMIT = 150_000_000
STREAM_CHUNK = 1_000_000


def size_allowed(size: int) -> bool:
    return type(size) is int and 0 <= size <= MAX_BYTES


def read_attachment(ref):
    """Fetch the MIME message once, validate folder identity and decoded size."""
    import app as bridge
    from email import policy

    bridge.validate_uid(ref.uid)
    with bridge.mailbox(ref.folder) as connection:
        bridge.verify_uidvalidity(connection, ref.expected_uidvalidity)
        message = bridge.read_raw(connection, ref.uid, max_size=RAW_LIMIT)
    parts = bridge.attachment_parts(message)
    if ref.index >= len(parts):
        raise HTTPException(404, "Attachment not found")
    part = parts[ref.index]
    data = part.get_payload(decode=True)
    if data is None and part.get_content_type() == "message/rfc822":
        data = part.get_payload()[0].as_bytes(policy=policy.default)
    if not isinstance(data, bytes):
        raise HTTPException(415, "Unsupported MIME attachment encoding")
    if not size_allowed(len(data)):
        raise HTTPException(413, "Attachment exceeds the configured size limit")
    return core.name_safe(part.get_filename()), part.get_content_type(), data


def apply_limits():
    import app as bridge
    original_read_raw = bridge.read_raw
    def read_raw(connection, uid, max_size=RAW_LIMIT):
        return original_read_raw(connection, uid, max_size=max_size)
    bridge.read_raw = read_raw
    core.MAX_ATTACHMENT = MAX_BYTES
    core.MAX_EXPANDED = MAX_BYTES * 2
    core.read_attachment_bytes = read_attachment
    direct.MAX_BYTES = MAX_BYTES


def verify_file(data: bytes, size: int, digest: str) -> bool:
    return (
        isinstance(data, bytes)
        and size_allowed(size)
        and len(data) == size
        and isinstance(digest, str)
        and re.fullmatch(r"[a-f0-9]{64}", digest) is not None
        and hmac.compare_digest(hashlib.sha256(data).hexdigest(), digest)
    )


def load_file(record: dict[str, Any], capability: str) -> bytes:
    raw = record["args"]
    ref = core.AttachmentRef.model_validate({
        name: raw[name]
        for name in core.AttachmentRef.model_fields
        if name in raw
    })
    _, _, data = read_attachment(ref)
    if record["path"] == "/mail/attachment/zip/chunk":
        password = SecretStr(browser.unseal_password(
            capability, record["sealed_password"]
        )) if record.get("sealed_password") else None
        _, _, data = core.zip_member(data, raw["member_index"], password)
    if not verify_file(data, record["size"], record["sha256"]):
        raise HTTPException(409, "File integrity verification failed")
    return data


def stream_file(data: bytes, filename: str):
    """Stream verified bytes without repeated IMAP fetches."""
    view = memoryview(data)
    def chunks():
        for offset in range(0, len(view), STREAM_CHUNK):
            yield bytes(view[offset:offset + STREAM_CHUNK])
    return StreamingResponse(
        chunks(),
        media_type="application/octet-stream",
        headers={
            **ui.BASE_HEADERS,
            "Content-Disposition": direct.disposition(filename),
            "Content-Length": str(len(data)),
            "Content-Security-Policy": "default-src 'none'; sandbox",
        },
    )


async def redeem(request: Request):
    # Reuse the proven bounded form parser and token checks, retaining atomic
    # consumption and the capability-in-fragment design.
    from urllib.parse import parse_qs

    if request.headers.get("origin") != auth.BASE:
        return ui.download_error("invalid_origin", 403)
    if request.headers.get("sec-fetch-site", "same-origin") != "same-origin":
        return ui.download_error("invalid_origin", 403)
    if request.headers.get("content-type", "").split(";")[0] != "application/x-www-form-urlencoded":
        return ui.download_error("invalid", 400)
    try:
        raw = await auth.bounded(request, 1024)
        values = parse_qs(raw.decode("ascii"), strict_parsing=True, max_num_fields=1)
        if set(values) != {"capability"} or len(values["capability"]) != 1:
            return ui.download_error("invalid", 400)
        cap = values["capability"][0]
    except (ValueError, UnicodeError):
        return ui.download_error("invalid", 400)
    if not direct.valid_cap(cap):
        return ui.download_error("invalid", 404)
    # Do not consume a capability on a failed session check or rate limit.
    if direct.requires_owner_session() and not browser.session(request):
        return ui.download_error("session_required", 403)
    record = auth.get(direct.KIND, auth.sha(cap))
    if not direct.valid_record(record):
        return ui.download_error("expired", 410)
    if not auth.rate("direct-redeem-v06", 40, 300):
        return ui.download_error("unavailable", 429)
    record = auth.get(direct.KIND, auth.sha(cap), True)
    if not direct.valid_record(record):
        return ui.download_error("expired", 410)
    try:
        data = await run_in_threadpool(load_file, record, cap)
    except HTTPException as exc:
        return ui.download_error("integrity" if exc.status_code == 409 else "unavailable", exc.status_code)
    except Exception:
        return ui.download_error("unavailable", 502)
    return stream_file(data, record["filename"])


def dashboard_html(counts: dict, connected: bool, redis_ok: bool):
    css = """<style>
    .overview{display:grid;grid-template-columns:repeat(auto-fit,minmax(170px,1fr));gap:14px}
    .tile,.section{background:#f7f9fc;border:1px solid #dfe5ec;border-radius:12px;padding:18px;margin:12px 0}
    .label{color:#53657d;font-size:13px;font-weight:600}.metric{font-size:30px;font-weight:650;margin-top:8px}
    .ok{color:#17643e}.warn{color:#9a520a}code{overflow-wrap:anywhere}
    button{background:#2452b6;color:#fff;border:0;border-radius:6px;padding:10px 18px;font-weight:600;cursor:pointer}
    .line{display:flex;justify-content:space-between;gap:14px;border-bottom:1px solid #dfe5ec;padding:10px 0}
    </style>"""
    def tile(label, value):
        return f'<div class="tile"><div class="label">{html.escape(label)}</div><div class="metric">{html.escape(str(value))}</div></div>'
    def line(label, value, good=True):
        return f'<div class="line"><span>{html.escape(label)}</span><strong class="{"ok" if good else "warn"}">{html.escape(value)}</strong></div>'
    def count(key):
        value = counts.get(key)
        return f"{value:,}" if connected and type(value) is int and value >= 0 else "Unavailable"
    cards = tile("Inbox messages", count("messages")) + tile("Unread messages", count("unseen")) + tile("Attachment limit", f"{MAX_BYTES / 1_000_000:g} MB")
    system = line("WP Mail (IMAP)", "Connected" if connected else "Unavailable", connected) + line("Upstash Redis", "Connected" if redis_ok else "Unavailable", redis_ok) + line("Mail access", "Read-only") + line("SMTP", "Disabled") + line("File downloads", "Single-use links · 5 minutes") + line("Sites / Work dependencies", "None")
    endpoint = html.escape(auth.RESOURCE)
    return ui.page("WP Mail dashboard",
        css + f'<p class="label">Production · Version {VERSION} · Owner session</p>'
        + '<div class="overview">' + cards + '</div>'
        + '<div class="section"><h2>System status</h2>' + system + '</div>'
        + '<div class="section"><h2>Connect ChatGPT</h2><p>Server URL:</p><p><code>' + endpoint
        + '</code></p><p>Authentication: OAuth with Dynamic Client Registration.</p><p>Required scope: <code>mail.read</code>.</p>'
        + '<p>' + html.escape(direct.delivery_message()) + '</p>'
        + '<form method="get" action="/panel"><button>Refresh status</button></form></div>'
        + '<form method="post" action="/logout"><button>Sign out</button></form>'
    )


async def dashboard(request: Request, app):
    if not browser.session(request):
        return await ui.panel(request, app)
    status, ok = await mail.internal(app, "GET", "/mail/status")
    try:
        redis_ok = auth.redis("PING") == "PONG"
    except Exception:
        redis_ok = False
    return dashboard_html(status if isinstance(status, dict) else {}, bool(ok), redis_ok)


async def selftest():
    synthetic = b"WP Mail release test"
    digest = hashlib.sha256(synthetic).hexdigest()
    filename = "report.pdf"
    tests = {
        "configured_limit_valid": 1 <= MAX_BYTES <= HARD_MAX,
        "max_size_accepted": size_allowed(MAX_BYTES),
        "oversize_rejected": not size_allowed(MAX_BYTES + 1),
        "negative_size_rejected": not size_allowed(-1),
        "bool_size_rejected": not size_allowed(True),
        "raw_mime_limit_sufficient": RAW_LIMIT >= MAX_BYTES * 1.4,
        "integrity_valid": verify_file(synthetic, len(synthetic), digest),
        "integrity_wrong_length_rejected": not verify_file(synthetic, len(synthetic) + 1, digest),
        "integrity_wrong_hash_rejected": not verify_file(synthetic, len(synthetic), "0" * 64),
        "dashboard_english": b"WP Mail dashboard" in dashboard_html({"messages": 3, "unseen": 2}, True, True).body,
        "dashboard_readonly": b"Read-only" in dashboard_html({}, False, False).body,
    }
    # Test the actual response iterator at the configured maximum, without
    # accessing a private mailbox or copying the complete response to JSON.
    data = b"x" * MAX_BYTES
    response = stream_file(data, filename)
    streamed = hashlib.sha256()
    total = 0
    async for chunk in response.body_iterator:
        streamed.update(chunk)
        total += len(chunk)
    tests["maximum_stream_length"] = total == MAX_BYTES
    tests["maximum_stream_sha256"] = streamed.hexdigest() == hashlib.sha256(data).hexdigest()
    tests["maximum_stream_content_disposition"] = response.headers.get("content-disposition", "").startswith("attachment;")
    tests["maximum_stream_content_length"] = response.headers.get("content-length") == str(MAX_BYTES)
    return tests
