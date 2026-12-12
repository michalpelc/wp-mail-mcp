# Security and privacy

## Reporting a vulnerability

Use [GitHub private vulnerability reporting](https://github.com/michalpelc/wp-mail-mcp/security/advisories/new), enabled by the maintainer on 2026-12-12. Provide the affected version, a synthetic reproduction, impact and suggested remediation. Never include real mailbox content, credentials, signed capabilities or private deployment information. Do not post vulnerability details in public issues. This is a maintainer reporting channel, not a bug bounty or a guaranteed response SLA.

## Intended deployment

One owner and one WP mailbox per deployment, with isolated Redis and distinct secrets. Do not expose or share credentials or download/approval capabilities. Keep Vercel deployment protection enabled as appropriate and restrict project/team access. Use HTTPS at a stable configured public origin. Do not enable the historical direct SMTP flag.

## Controls

- OAuth authorization-code flow + S256 PKCE, explicit callback and audience, token expiry, single-use grant rotation, owner-version checks. OAuth access is scoped to `mail.read`.
- Authenticated request-local cache, no reuse across requests, with expiry and owner identity rechecked; server-side revocation during an in-flight request may be observed at the next request.
- Explicit browser-owner approval before SMTP; short-lived proof, exact-draft binding, idempotency claims, and no automatic retry of uncertain send outcomes. SMTP acceptance does not guarantee delivery. Sent copy is reported separately.
- Read-only IMAP for normal access; no mailbox delete/expunge capability exposed. UID and UIDVALIDITY checked for identity-sensitive operations.
- URL allowlists, HTTPS-only controlled fetching, DNS/IP validation and pinned connection address for eligible file fetching, TLS hostname verification, bounded stream/ZIP processing, hash checks. Never fetch an arbitrary URL supplied by email content.
- No application-intended storage of mail bodies/attachment bytes in Redis or logs. Temporary encrypted password artifacts may exist as part of a short-lived protected download. Hosting, client and provider systems have their own retention policies; this is not a claim that no data is ever stored by any third party.

## Operational safety

Keep owner key and bridge token in a password manager; only the hash of the raw owner key is configured on the backend. Rotate compromised credentials, sign out of browser sessions, invalidate old grants by rotating the owner/bridge credentials when necessary, and reconnect. Avoid logging in on shared devices: the owner cookie has a seven-day idle limit and an absolute maximum age of 30 days by default; legacy cookies require fresh sign-in. Sign out after use if necessary. Review Vercel logs without exposing message content, request bodies, tokens, signed URLs or passwords.

Access grants last one hour and refresh grants seven days. Dynamic client registration has a rolling 30-day TTL renewed only by a successful authorization-code exchange or refresh transaction. The transaction verifies the exact current registration before issuing credentials; expired or removed clients cannot be resurrected. Refresh grants remain valid for seven days, and existing access grants for one hour. Reconnect/re-register if needed. This is separate from the owner browser cookie.

Use synthetic messages and controlled recipient addresses for acceptance tests. Report vulnerabilities through the private reporting channel above, without including real secrets, mailbox content or signed file links. Do not run destructive tests against real mailboxes or third-party systems.

## Known validation limits and stable release

See [TEST_REPORT.md](TEST_REPORT.md) for scoped results and accepted residual risks. No independent penetration test is claimed. The 1.0.0 pinned regression passed 547/547 tests; a complete OSV scan of 34 exact runtime pins returned no advisory IDs on 2026-12-06. Document parsers are bounded (10 MB input, 40 MB expanded Office ZIP inspection and instance-local concurrency guard, plus format-specific limits); these are not hard process isolation. Exact runtime pins are not wheel hashes. Advisory snapshots are point-in-time evidence, not a guarantee of current safety. An owner-approved mixed attachment delivery on `.3` passed SMTP, Sent and received digest checks. The root cause of earlier RC7-002 failures is not established; no auth weakening or blanket reliability claim is justified. Transient full-message/attachment HTTP 502 errors recovered during live verification.

- `mail.read` covers reads and preparation, not SMTP submission; separate browser owner action is mandatory. The historical direct REST send path is permanently denied in `.3`, even with an erroneous flag. External legacy routes were already blocked; the additional check uses the ASGI path.
- Downloads require active owner session by default and a short-lived single-use capability. Keep `WP_DOWNLOAD_REQUIRE_OWNER_SESSION=true` and `WP_CHAT_FILE_STRICT_HOSTS=true`. Only reviewed exact legitimate file-delivery hosts are allowed; never add wildcard storage accounts. This is not cryptographic proof of file origin.
- Owner approvals expire after 300 seconds. Never share, reconstruct, edit or replay a signed URL. Check exact draft and all recipients/attachments before owner approval. Do not automatically retry SMTP on uncertain outcomes. Oversized approval forms are rejected before SMTP by `.3`.
- No separate user data should be included in source archives, public issues or logs. Review platform retention and terms separately. Use the private reporting channel above for vulnerability disclosure.

The authenticated direct-send link itself is the approval action and may immediately submit mail; never open it merely for preview.

## Final functional acceptance update (2026-12-06)

Exact Python 3.12.16 regression passed 493/493 with all 34 runtime pins and no skips. Live owner-approved host-only and mixed deliveries on `.3` and owner-device download all matched expected digests. Twelve repeated reads passed without a new HTTP 502 in the tested sample. Previous approval/read failures remain unexplained; successful retests are not evidence of a root-cause fix. Independent installation and independent penetration testing remain unverified. Stable 1.0.0 was subsequently published after fresh pinned regression, production diagnostics and explicit owner acceptance of the residual risks. See [final acceptance](TEST_REPORT.md#final-functional-acceptance--2026-12-06-supersedes-earlier-gate-status).

## Stable-release maintenance

The [published v1.0.0](https://github.com/michalpelc/wp-mail-mcp/releases/tag/v1.0.0) preserves browser-owner approval and the read reliability policy described in [docs/RELIABILITY.md](docs/RELIABILITY.md). Never open a direct-send URL merely to inspect it. The maintainer's default branch blocks deletion and force pushes and requires the regression and advisories GitHub Actions checks (strict up-to-date branch policy). Changes to the production branch can trigger a Vercel deployment. Review dependency alerts, verify exact pins and scan again for each release. Report suspected vulnerabilities via the private reporting channel above. Review default CodeQL findings before merge; the existence of an enabled scanner does not establish that there are no findings. Do not interpret the accepted residual risks as proof of absence of vulnerabilities.
