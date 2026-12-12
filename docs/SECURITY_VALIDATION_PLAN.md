# Security characterization (candidate only)

This change adds full MCP input schema and annotation comparison, competing approval tests, synthetic untrusted content tests and real-engine Playwright browser-boundary tests. Browser requests use an ephemeral loopback HTTPS ASGI server and fixture-only self-signed certificate; there is no request interception, external provider, real session or mailbox. It is not a real ChatGPT client or TLS acceptance. Explicit browser activation metadata is produced by each engine, not forged; unsupported engines must fail closed, and Chromium and Firefox must complete an explicitly authorized fixture. The separate browser workflow installs its own test-only requirements. Do not equate test coverage with independent audit or client prompt-injection immunity.

## Remaining gates

- Inspect CI outcomes and resolve discrepancies before considering merge.
- Capture route maps, error contracts, coverage by critical module and existing authorization state formats.
- Extend fault injection to uncertain SMTP and provider failures; review diagnostics and correlation design.
- Review approval modes and migration before changing runtime behavior.
- Independently review security findings and run separate real provider acceptance only with owner authorization.

## Explicit send policy candidate

New installs remain read-only by default. Existing opt-in deployments with the legacy enable flag and a valid signing key retain one-click behavior when WP_SEND_MODE is unset. An explicit READ_ONLY or invalid value disables sending even if the old flag is true. REVIEW_AND_SEND requires a separate browser confirmation for plain or attachment messages, while ONE_CLICK_SEND preserves existing behavior. Both sending modes also require the original enable flag and signing key. The attachment review page displays escaped draft data and attachment hashes, requires an active owner session, issues a separate one-use session/draft-bound proof, and reuses the established final claim, verification, SMTP and Sent-copy path. No new MCP tool or mailbox permission. REVIEW_AND_SEND reports scoped configuration/session/OAuth diagnostics and explicitly marks full direct-delivery diagnostics not run. Candidate browser and provider-fixture regressions validate manual confirmation and cancellation; deployed compatibility still requires owner-approved acceptance. No production compatibility claim is made.
