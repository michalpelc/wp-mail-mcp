# Security characterization (candidate only)

This change adds full MCP input schema and annotation comparison, competing approval tests, synthetic untrusted content tests and real-engine Playwright browser-boundary tests. Browser requests use an ephemeral loopback HTTPS ASGI server and fixture-only self-signed certificate; there is no request interception, external provider, real session or mailbox. It is not a real ChatGPT client or TLS acceptance. Explicit browser activation metadata is produced by each engine, not forged; unsupported engines must fail closed, and Chromium and Firefox must complete an explicitly authorized fixture. The separate browser workflow installs its own test-only requirements. Do not equate test coverage with independent audit or client prompt-injection immunity.

## Remaining gates

- Inspect CI outcomes and resolve discrepancies before considering merge.
- Capture route maps, error contracts, coverage by critical module and existing authorization state formats.
- Extend fault injection to uncertain SMTP and provider failures; review diagnostics and correlation design.
- Review approval modes and migration before changing runtime behavior.
- Independently review security findings and run separate real provider acceptance only with owner authorization.
