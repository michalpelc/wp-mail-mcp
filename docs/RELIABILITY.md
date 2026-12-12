# Read reliability and diagnostics

Published stable runtime `1.0.0` retains the read execution budgets and redacted diagnostic logging introduced in `0.9.0-rc.5.2.4`. The previously accepted `.3` prerelease and historical evidence are retained. The change does not add a new MCP tool, hosting provider, mailbox privilege or approval mechanism.

## Deadline policy

- The existing allowlist of idempotent mail reads gets an execution/response budget of 30 seconds from the first backend invocation. Authentication and request parsing occur before this budget. A first successful read may use the full budget.
- Only the existing explicitly retryable backend failures can trigger one additional attempt, and that attempt must finish within 12 seconds of the original invocation. The 0.5-second backoff is included. An expired deadline never triggers another automatic attempt. Partial results are not blindly retried.
- The same request-local budget reaches the synchronous IMAP workers. Initial connection and individual low-level IMAP I/O timeouts are clamped to the remaining budget. After expiration, the guard rejects subsequent IMAP and Redis operations and closes an expired IMAP connection instead of issuing LOGOUT. Nested search retries stop when the shared budget is exhausted.
- A timed-out MCP read returns a structured `isError` result with `status: unavailable` and `http_status: 504` when the application can respond. The client should retry the same cursor manually or request a smaller page. It must not interpret the deadline as a complete search. There is no automatic SMTP, approval, preparation, or capability issuance retry.
- This is a bounded response/retry policy, not a hard real-time limit. A synchronous DNS lookup, buffered read, CPU operation or worker cleanup may still outlive the response; a serverless platform may terminate a request earlier. The 30-second limit can cause a previously slow read to return an explicit deadline error. Use smaller pages rather than silently skipping data.

## Privacy-preserving events

The `wp_mail.reliability` logger emits fixed component, reason and operation categories, bounded HTTP status/attempt numbers and elapsed milliseconds where available. Categories distinguish read retries/deadlines, IMAP connect/login/command problems, Redis transport timeout/storage failure and attachment approval format/signature/cipher/record/pending mismatches. Fernet decryption errors cannot prove whether a token is expired or invalid. No mail text, message identifiers, headers, addresses, tokens, signed URLs, raw exception messages or stack traces are added by these events. Platform logging/retention is separate; review it in your own project.

These diagnostics assist investigation of future failures. They do not prove the cause of previous HTTP 502 or signature/expiry incidents. The approval TTL and all cryptographic/owner checks remain unchanged. Do not retry an uncertain delivery; check the status and the mailbox first.

The stable pinned regression passed 547/547 cases and production diagnostics passed 14/14 groups. This does not establish a hard real-time limit or identify the root causes of historical incidents. See [acceptance report](../TEST_REPORT.md) for the distinction between local, historical live, and current production evidence.


## Candidate request correlation (not yet released)

The security candidate generates an opaque random request identifier inside the application middleware. Nested internal ASGI calls and worker contexts share the identifier. Existing redacted event categories include it, and responses that pass through this middleware carry the `X-WP-Request-ID` header. Caller-provided identifiers are ignored. IDs are diagnostic only, never authentication or mailbox identifiers; they contain no mail data or secrets. No retry or timeout policy changes. Platform-generated errors before application execution may have no application identifier; this instrumentation does not by itself establish the cause of earlier 502 incidents.
