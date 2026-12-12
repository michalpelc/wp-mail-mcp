"""Manual attachment review: GET/preview never submits SMTP.
Reuse the existing sealed draft, pending digest, session and final atomic claim.
A distinct, draft-bound review proof cannot be exchanged for a click proof.
"""
import html
import re
from urllib.parse import parse_qs

from fastapi import HTTPException, Request
import english_ui as ui
import mail_oauth_v05 as auth
import owner_send_once as once
import send_policy as policy

PATH = "/send-files-review"
KIND = "file_review_v1"
TTL = 90


def landing():
    if not policy.manual_review():
        return ui.page("WP Mail — review unavailable", "<p>Manual attachment review is disabled.</p>", status=403)
    nonce = auth.token()
    script = r"""<script nonce="NONCE">
(() => {
  if (window.top !== window.self || document.visibilityState !== 'visible') return;
  const token = location.hash.slice(1);
  if (!/^[A-Za-z0-9_=-]{1,48000}\.[a-f0-9]{64}$/.test(token)) return;
  history.replaceState(null, '', location.pathname);
  const form = document.createElement('form');
  form.method = 'POST'; form.action = '/send-files-review';
  const field = document.createElement('input'); field.type='hidden'; field.name='sealed'; field.value=token;
  form.appendChild(field); document.body.appendChild(form); form.submit();
})();
</script>""".replace("NONCE", nonce)
    return ui.page("WP Mail — review attachment draft", "<p>No message has been sent.</p>" + script,
        csp="default-src 'none'; script-src 'nonce-" + nonce + "'; form-action 'self'; style-src 'unsafe-inline'; frame-ancestors 'none'; base-uri 'none'")


def issue(sid, record):
    proof = auth.token()
    auth.put(KIND, auth.sha(proof), {"owner": auth.owner_version(), "session": sid,
        "nonce": record["nonce"], "purpose": "manual-file-review"}, TTL)
    return proof


def consume(proof, sid, record):
    if not isinstance(proof, str) or not re.fullmatch(auth.TOKEN_RE, proof):
        raise HTTPException(400, "Invalid review proof")
    expected = {"owner": auth.owner_version(), "session": sid,
        "nonce": record["nonce"], "purpose": "manual-file-review"}
    if auth.get(KIND, auth.sha(proof)) != expected:
        raise HTTPException(403, "Manual review proof invalid or expired")
    if auth.get(KIND, auth.sha(proof), True) != expected:
        raise HTTPException(410, "Review proof already used")


async def show(request: Request):
    import large_attachment_send as large
    try:
        if not policy.manual_review():
            raise HTTPException(403, "Manual attachment review disabled")
        if request.headers.get("origin") != auth.BASE or request.headers.get("sec-fetch-site") != "same-origin":
            raise HTTPException(403, "Same-origin browser request required")
        if request.headers.get("content-type", "").split(";", 1)[0] != "application/x-www-form-urlencoded":
            raise HTTPException(400, "Invalid review form")
        raw = await auth.bounded(request, 60_000)
        try:
            values = parse_qs(raw.decode("ascii"), strict_parsing=True, max_num_fields=1)
            if set(values) != {"sealed"} or len(values["sealed"]) != 1:
                raise ValueError
            sealed = values["sealed"][0]
        except (ValueError, UnicodeError):
            raise HTTPException(400, "Invalid review form") from None
        sid = once.session_id(request)
        if not auth.rate("manual-file-review", 20, 300):
            raise HTTPException(429, "Too many review requests")
        record = large.unseal(sealed)
        large.pending(record)
        proof = issue(sid, record)
        draft = record["draft"]
        def field(label, value):
            return "<p><strong>" + label + "</strong><br><span style='white-space:pre-wrap;overflow-wrap:anywhere'>" + html.escape(str(value)) + "</span></p>"
        body = "<p>Review every field. Selecting Send message submits this exact email. No message has been sent.</p>"
        from app import credentials
        sender, _ = credentials()
        body += field("From", sender)
        for key in ("to", "cc", "bcc", "subject", "body"):
            value = draft.get(key, "")
            body += field(key.capitalize(), ", ".join(value) if isinstance(value, list) else value)
        for index, file in enumerate(record["files"], 1):
            body += field("Attachment " + str(index), str(file["file_name"]) + "\n" + str(file["mime_type"]) + "\n" + str(file["size_bytes"]) + " bytes\nSHA-256: " + file["sha256"])
        body += '<form method="post" action="/send-files-v2">' + ui.hidden_field("sealed", sealed) + ui.hidden_field("proof", proof) + '<button type="submit">Send message</button></form><p>Close this page to cancel.</p>'
        return ui.page("WP Mail — review and send attachments", body)
    except HTTPException as exc:
        return ui.page("WP Mail — review rejected", "<p>" + html.escape(str(exc.detail)) + "</p>", status=exc.status_code)
    except Exception:
        return ui.page("WP Mail — review unavailable", "<p>No message has been sent. Open the owner dashboard and request a new draft if necessary.</p>", status=503)


def adapt(result):
    if not policy.manual_review() or result.get("status") != "awaiting_owner_approval":
        return result
    link = result.pop("direct_send_url", None)
    if link and not result.get("approval_url"):
        result["approval_url"] = auth.BASE + PATH + "#" + link.split("#", 1)[1]
    result["message"] = "Show the complete exact draft. Offer approval_url for manual browser review. The owner must select Send message on the review page. Never open the link yourself. No email has been sent."
    return result
