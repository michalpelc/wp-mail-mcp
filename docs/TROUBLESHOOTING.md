# Troubleshooting / Rozwiązywanie problemów

Never post a signed URL, raw token, file contents, credentials or message body to an issue. Record the version, operation, status code, time relative to expiry, and non-sensitive result fields only.

| Symptom | Safe next step |
|---|---|
| Custom MCP option missing | Check account eligibility and supported client UI. Stop if unavailable; preserve existing working connection. No Sites/upgrade workaround. |
| Build cannot resolve pins | Verify Python 3.12 and package index; do not downgrade silently. Record `pip check` and `check_runtime.py`. |
| 401 from unauthenticated MCP | Expected. If authenticated call fails, verify configured origin, authorization and current grant; reconnect only when necessary. |
| Redis unauthorized/unavailable | Check dedicated REST endpoint/token privately; verify quota and database state. Do not print token or flush database. |
| IMAP failure | Check WP external-client access, app credentials, TLS and provider availability. |
| SMTP 535 | Check WP credentials and permission to send; do not retry an uncertain submission. |
| `fixture_missing` | Seed a new synthetic RFC-linked pair; verify diagnostic date and folder. Not a passing thread test. |
| 17 versus 19 tools | Use documented [compatibility adapter](CHATGPT_COMPAT.md) when applicable. Never invent unsupported arguments. |
| UIDVALIDITY mismatch / 409 | Refresh folder listing and exact references. Never reuse a stale UID. |
| Download 403 or 410 | Sign in to your own panel; request a fresh download capability if expired/consumed. Compare downloaded bytes locally. |
| File host rejected / 422 | Verify legitimate host-provided delivery origin, then review only its exact hostname. Keep strict allowlist enabled. Never add a wildcard or paste a signed URL. |
| `Invalid attachment approval signature` | Stop. Do not edit the token, HMAC, fragment or security settings. Check the original exact link was preserved; verify owner/session/origin and key configuration privately. Read status and search Sent/recipient before any fresh preparation. RC7-002 root cause is not confirmed. |
| `Attachment approval expired or invalid` / 410 | Approval lifetime is 300 seconds; expired/unknown reference is not proof of delivery or non-delivery. Search exact subject in Sent and receiving mailbox, then prepare a fresh draft only if non-delivery is established and owner approves. |
| Browser tab does not close | Browser policy may prevent automatic close; check explicit result and status separately, close manually if appropriate. |
| SMTP accepted but Sent failed | Delivery may have happened. Do not resend. Inspect status and recipient; handle Sent reconciliation separately. |
| Read deadline / MCP 504 | The allowlisted read exceeded its response/retry budget. Request a smaller page or retry the same cursor manually; preserve scan coverage and errors. Inspect fixed-category reliability events, without message content or raw exceptions. See [RELIABILITY.md](RELIABILITY.md). |
| Timeout/502/503 during sending | Treat outcome as uncertain; read delivery status and recipient/Sent evidence before considering any new draft. No automatic retry. |
| 429 or provider quota | Reduce workload; respect provider limits and terms. Do not bypass rate limits or automatically upgrade. |
| Password required/invalid, no text layer | Use only the known correct password for your own document. A scanned PDF may need separate approved OCR; no password guessing. |

## Report an issue safely

Use a synthetic minimal reproduction and the exact installed version; include Python/runtime pin check, client catalog size, expected versus actual behavior, status and elapsed time. Remove provider IDs, IPs, real email addresses, paths, secrets, signed links and actual mail. Vulnerabilities go through a private channel; see [SECURITY.md](../SECURITY.md).
