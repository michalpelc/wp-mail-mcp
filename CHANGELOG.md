# Changelog

## 1.0.0 — stable release (2026-12-06)

- Promote the accepted .4 implementation without changing mail transport, authorization or retry behavior.
- Update runtime version and release-stage metadata, installation instructions and acceptance evidence.
- Retain the 19-tool contract and all owner approval boundaries. The maintainer accepts the documented residual risks; independent penetration testing and independent user installation are not claimed.
- Published [v1.0.0](https://github.com/michalpelc/wp-mail-mcp/releases/tag/v1.0.0) after 547/547 pinned tests, OSV 34/34 with no matches, archive verification 91/91 and production diagnostics 19/19 + 14/14. Plain-message SMTP/Sent acceptance was on .4; no fresh recipient-side or attachment delivery claim for 1.0.0.

## 0.9.0-rc.5.2.4 — read reliability and redacted diagnostics

- Add a 30-second execution/response budget for allowlisted reads; a second attempt must finish within the original 12-second retry budget. No new automatic retries after the deadline. The authenticated request parsing and other non-allowlisted tools retain their existing behavior.
- Share read deadlines with worker threads; clamp IMAP socket and Redis timeouts, stop subsequent I/O when the budget is exhausted, and return a structured MCP deadline error without treating incomplete reads as complete. This is not a hard kill of synchronous I/O.
- Add redacted fixed-category read, IMAP, Redis and attachment-approval diagnostics. Preserve owner approval, signatures, session, TTL, proof, SMTP and Sent behavior.
- Integrate the additional audit tests and deadline regressions. Historical HTTP 502 and approval incident causes remain unconfirmed. See [reliability notes](docs/RELIABILITY.md).

## RC10 — documentation and source review (same runtime `.3`)

- Consolidate current scoped acceptance and known limitations; Polish and English setup, platform eligibility, troubleshooting, upgrade/rollback and manual publication.
- Retain existing MIT notice and dependency inventory; remove historical private-review artifacts from the distribution while preserving the original private backup.
- No runtime change, deploy, SMTP submission, GitHub push or stable release.

## 0.9.0-rc.5.2.3 — RC7/RC9 offline hardening (later published as prerelease)

- Permanently disable historical direct REST SMTP, including when its old enable flag is set incorrectly. The external legacy REST boundary was already closed; this adds defense in depth.
- Use the actual ASGI router path for the legacy external boundary rather than a URL reconstructed from Host data.
- Reject oversized attachment approval forms as invalid (HTTP 400) before provider I/O instead of reporting an uncertain delivery.
- Add integrated synthetic WP-only, ChatGPT-only and mixed attachment acceptance, including browser route checks, signed-link integrity, replay, expiry, SMTP/Sent simulation and hostile request tests. Do not equate these with live owner approval.
- RC7-002 live root cause remains unconfirmed. Keep the 300-second expiry, HMAC, owner session, click proof, atomic claim and existing browser tab. No Sites or new services; this hardening step itself did not publish the later prerelease.

## 0.9.0-rc.5.2.2 — RC7 read-only connection diagnostics (not released)

- Fix RC7-001: disabled owner-approved SMTP intentionally rejects draft preparation, so read-only `connection_test` now validates the authenticated connection and isolated session/OAuth diagnostics without creating a send draft or running delivery-enabled checks.
- Distinguish read-only diagnostic scope from the full delivery suite; never silently mark skipped delivery checks as passed. Retain the full diagnostic path when owner-approved sending is configured and enabled.
- Preserve MCP catalog, OAuth grant validation, IMAP read-only access and SMTP owner approval boundaries.

## RC6 live encrypted attachment acceptance — 2026-12-05 (same runtime)

- Verified live host-file delivery, SMTP/Sent/Gmail, byte-for-byte MIME integrity and six production password cases.
- Documented strict regional host configuration and added nine exact-host/native mixed-route/replay regression tests: 428 passed, 3 skipped. No source runtime change.
- Public/stable release remains HOLD for the remaining scope/independent-account acceptance and publication approval; see TEST_REPORT.md.

## 0.9.0-rc.5.2.1 — diagnostic integrity and read acceptance (not released)

## RC6 publication preparation — same RC5.2.1 runtime
- Verify fresh owner-approved SMTP/Sent/Gmail delivery with two synthetic WP attachments and matching original SHA-256; owner reports browser download success.
- Add offline runtime pin verifier and six unit tests (407 passed, 3 skipped). Update release gates and manual publication instructions without changing runtime files.
- Public release remains HOLD until the remaining technical and owner-approval gates are satisfied.

- Correct the expected unauthenticated download response for the secure default (403 before capability lookup) and verify authenticated unknown-capability rejection (410). Keep the owner session requirement unchanged.
- Aggregate all 14 required diagnostic groups at the outer MCP boundary, rejecting missing, invalid or failed counters and preserving upstream errors.
- Delay the one existing retry for an allowlisted transient read by 0.5 seconds, within the existing elapsed retry budget. No extra retry attempt and no SMTP retry.
- Add 28 local acceptance scenarios, including active ASGI download/session/replay fixtures and diagnostic error propagation; 10 completed local runs and 10 selected live read runs passed within documented scope. See TEST_REPORT.md. The public release gate remains HOLD.

## 0.9.0-rc.5.2 — integrated review candidate (not released)

- Merge RC5.1.2 single-session selected-folder Smart Search/Thread optimization with security remediation.
- Bound owner browser session and protect downloads with owner authentication by default.
- Signed short-lived login challenges, scoped rate budgets, exact file-host allowlist by default, bounded document inspection.
- Pin reviewed runtime dependency versions; candidate integration with the updated runtime still requires remote verification.
- Add isolated OAuth rotation diagnostics and optional bounded fixture date configuration.
- No new service, no CI/CD, no public release.


## 0.9.0-rc.5.1 — OAuth lifecycle candidate
- Renew the client registration TTL atomically only on a successful grant exchange. Reject expired, deleted or modified client records before issuing new credentials. Preserve 1-hour access and 7-day refresh lifetimes and single-use refresh grants.
- Add 10 local lifecycle scenarios, including 42 simulated days, replay, concurrent exchanges and registration expiry races. No real account or Redis credentials used.

## 0.9.0-rc.5 — candidate
- Harden release diagnostic catalog and page validation, including malformed entries, duplicate tools, contradictory cursor completion and invalid message identity.
- Add an offline standard-library release archive verifier and regression tests. Retain the existing browser approval flow; no Sites integration or CI/CD.
- Attempt to close the explicit owner-approval tab after HTTP success, complete SMTP acceptance and confirmed Sent persistence; leave it open on failures, uncertainty or browser refusal. No change to approval boundaries.
- Make the deployment's stable public HTTPS origin explicitly configurable using `WP_PUBLIC_BASE_URL`; remove the developer's fixed hostname from runtime checks and test fixtures.
- Fail closed on missing/malformed origin, derive OAuth metadata and browser checks from trusted config instead of request host, and correct public health version/mode.
- Add isolated-installation tests and manual installation, architecture, safety, and acceptance guides in Polish/English.

## 0.9.0-rc.4
- Cache validated access records within a single MCP request only. Maintain owner/version/expiry checks and isolate concurrent requests.
- Local measurement: 18 to 1 access-record lookups for `initialize` and `tools/list`; not an end-to-end production latency measurement.

## 0.9.0-rc.3
- Tighten token/session record validation and ZIP ambiguity handling.
- Harden DNS/IP and TLS handling, OAuth grant rotation, Redis transport, and concurrent send claims. Full live acceptance of every changed path remains pending.

## 0.9.0-rc.2
- Extend bounded transient read retry coverage to search/thread operations; never retry owner-approved send or capability issuance.
- Extend diagnostic thread search across midnight and paginate boundedly with explicit incomplete status.

## 0.9.0-rc.1
- Candidate baseline: authenticated read/search/attachment tools, optional owner-approved SMTP and Sent synchronization; stable 19-tool server contract.

### RC5.2 WIP – RC6 tool discovery compatibility

- Added explicit read-only Smart Search and RFC Thread compatibility modes to existing `search_messages` without altering its input schema or removing native MCP definitions. See `docs/CHATGPT_COMPAT.md`.
- 29 additional local tests pass; full local suite: 352 passed, 3 skipped. Real installed-plugin E2E remains pending.

### Publication preparation (runtime unchanged)
- Owner selected MIT and accepted the 17/19 tool compatibility mode.
- Added 12 offline final-path checks (419 PASS, 3 SKIP total).
- Clean alternate-origin Vercel Preview: Python 3.12.16, 34 exact pins, pip check PASS, 22/22 synthetic integration checks.
- No production code change; public release remains gated on remaining live acceptance and separate publication approval.

### Acceptance evidence (2026-12-05)

- Actual owner-approved mixed attachment delivery on `.3` passed; Sent and INBOX copies matched both source SHA-256 values. Transient read HTTP 502 recovered. See TEST_REPORT.md for unresolved release gates. No runtime changes.

## Final functional acceptance — 2026-12-06 (runtime unchanged)

- Record exact Python 3.12.16 regression: 493/493, all 34 pins matched, no skips/errors.
- Record real ChatGPT-only attachment delivery, matching Sent and INBOX digests, and matching downloaded-byte SHA-256 on owner workstation. All three attachment modes now have live evidence in the stated versions.
- Record 12/12 repeated reads without 502; previous incidents remain unexplained. No security controls or runtime code changed. Public prerelease is subject to explicit approval; stable v1.0.0 remains gated.
