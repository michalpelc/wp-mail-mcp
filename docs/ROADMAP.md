# Quality roadmap

The published v1.0.0 remains the stable runtime. The following milestones are proposed, not released. Progress is based on evidence, not a target score.

## 1.0.1 — Quality and transparency (in progress)

- [x] Separate branch and draft PR; do not merge automatically.
- [x] Public synthetic CI baseline: 547/547, exact 34 runtime pins, zero skips/errors/failures.
- [x] Record in-process statement coverage and current OSV outcome: see [baseline](CI_BASELINE.md).
- [x] Pin Actions to commit SHAs; use read-only repository permissions and no production credentials.
- [x] Avoid duplicate CodeQL configurations; preserve existing default setup.
- [x] Maintainer confirmed secret scanning, push protection and default CodeQL setup enabled (2026-12-12).
- [x] Reviewed maintainer-provided open alert results: Secret Scanning zero; CodeQL one test-only TLS finding. Explicit TLS 1.2 minimum added; see [baseline](CI_BASELINE.md).
- [ ] Verify fresh CodeQL result and disposition of the outstanding test finding; no scanner suppression.
- [x] Private vulnerability reporting enabled by maintainer; documented channel and verified oauth2 topic.
- [x] Verified active main ruleset 29380340 requires regression and advisories, strict up-to-date policy, no bypass actors; pre-existing deletion and force-push protection retained.
- [x] Inspected Vercel environment target metadata without decrypting secrets: only public origin configuration also targeted Preview, no production credential targets identified there. No live preview acceptance claimed.
- [ ] Verify final commit checks, diff, and manual review. Update manifest for a new release, not the existing archive.
- [ ] Decide whether to publish a maintenance release or merge documentation/CI only (no runtime version change). Any new release requires explicit approval and coordinated version, manifest, archive and checksum.

## 1.1.0 — Security and reliability

### 1.1A — Characterization and coverage
- Inventory all exposed routes, OAuth scopes, 19 MCP tools and inputs/outputs from the accepted runtime; compare against documented catalog.
- Record module-level coverage, separate in-process from subprocess coverage, prioritize uncovered security decisions. Proposed floor: maintain at least the observed baseline; aim for 70% overall and 85% of critical modules over subsequent milestones, subject to review.
- Use deterministic fixtures and record test IDs by feature, not just historical RC names.

### 1.1B — Security boundaries
- Add negative tests for OAuth expiry, replay, revocation, session isolation, owner approval, recipient/attachment tampering, CSRF, SSRF, archive limits, and concurrent/repeated claims.
- Add synthetic malicious mail and document scenarios: untrusted content must not trigger fetches, change authorization or cause SMTP. Client instruction-following cannot be proven solely by server tests.
- Run real-browser approval tests (Chromium, Firefox, WebKit) against local synthetic ASGI fixtures; verify prefetch, cross-origin, cancellation, repeat and unknown delivery cases.
- Propose explicit read-only / review-and-send / one-click policies with backwards-compatible migration. Default new deployments to read-only; require conscious opt-in to one-click. Do not silently change existing owner behavior.

### 1.1C — Reliability
- Add privacy-preserving correlation IDs, bounded timing and failure categories; no email addresses, bodies, capabilities, credentials or raw exception data.
- Exercise IMAP and Redis timeouts, 502/503/504, partial search, rate limits, concurrency and worker cleanup; preserve bounded retries for reads only.
- Exercise SMTP uncertain outcome and Sent synchronization with synthetic transport. At most one SMTP attempt per approval; never retry uncertain delivery automatically.
- Reproduce historical issues only in isolated environment; distinguish confirmed causes from hypotheses.

Exit gate: all baseline and new tests pass, security findings triaged, unchanged 19-tool contracts and a documented isolated acceptance/rollback plan.

## 1.2.0 — Architecture refactoring

- Capture route maps, schema snapshots, status/error semantics and initialization dependencies before restructuring.
- Move config/auth/storage, read/search, attachment handling and send/approval into explicit components incrementally; eliminate route replacement and monkey-patching only after characterization.
- Preserve browser behavior and signed capability compatibility, or document reviewed migration. Preserve existing Redis state formats unless an explicit safe migration is approved.
- Split into small PRs, run baseline and targeted regression on every change; compare catalog and routes at each step.
- Update architecture diagram, contributor docs and tests to reflect feature responsibilities.

Exit gate: no unintended public contract or permission changes; full regression and security review, isolated acceptance and rollback verified.

## 1.3.0 — Independent validation and adoption

- Reproduce clean installation with separate mailbox, Redis and project; do not require a paid upgrade or claim universal Plus compatibility.
- Seek 3–5 independent installations with consent and sanitized results; record failed attempts, not only successes.
- Obtain external code/security review and triage findings privately. AI review and CodeQL do not qualify as independent penetration testing.
- Improve setup and troubleshooting based on actual tester feedback; add verifiable release provenance/signing after the release procedure is reviewed.

Exit gate: documented independent results, addressed critical/high findings or explicitly reviewed residual risks, verified release assets and accurate platform limitations.

## Guardrails

No production credentials, mailbox content or signed URLs in CI. No automated deployment from Actions. Existing Vercel Git integration is separate and may create previews; verify isolation before testing them. Do not merge until required checks and a manual review pass. No changes to the published tag/archive. New release metadata and manifest must be generated and verified only for a separately approved release. CI is not a pentest or live mailbox acceptance.
