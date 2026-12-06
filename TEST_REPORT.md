# Acceptance report — final functional review (historical records below)

**Current disposition: stable v1.0.0 published and production verified on 2026-12-06.** See the final section for exact current evidence. Earlier candidate reports and HOLD decisions are retained below as historical records, not current release gates. Historical private records remain outside this source-only distribution.

| Evidence | Version and scope | Result |
|---|---|---|
| Independent clean technical installation | `.2`, separate test project, Redis, mailbox and plugin under same owner | PASS; not independent third-party account acceptance |
| Full pinned local regression | `.2`, Python 3.12.16, 34/34 runtime pins | 448 passed, 0 failed, 0 skipped |
| Live diagnostics | `.2`, 14 groups / 417 checks; MCP 19 definitions | PASS; SMTP auth/NOOP, no send by diagnostics |
| Synthetic thread and WP attachments | `.2`, real test mailbox | PASS; two related fixtures, five hashes |
| Real WP attachment SMTP | `.2` | PASS; five attachments matched Sent and recipient Spam folder; not Inbox placement |
| Host file preparation | `.2`, actual client | PASS; host-provided file metadata and hash; preparation not delivery |
| Mixed file preparation | `.2`, actual client | PASS; two sources and hashes |
| Actual mixed SMTP | `.2`, browser approvals | FAIL / OPEN RC7-002: signature error and expired/invalid approval; no matching messages found |
| Local new approval E2E | `.3`, mocked Redis/host/IMAP/SMTP and actual in-process routes | 14/14; not real browser/client acceptance |
| Local security hardening | `.3` | 12/12 focused checks; legacy REST hardening, oversized approval form and ASGI path boundary |
| Full local `.3` regression before RC10 | Python 3.13.5, pyzipper absent | 471 passed, 0 failed, 3 skipped; not pinned 3.12 |
| Dependency advisories | Previous snapshot 2026-12-04; current batch attempt 2026-12-05 | Historical 36 queried/no matches; fresh full scan unavailable. Partial manual checks only. |

Historical `.1` delivery of host-uploaded encrypted PDF and ZipCrypto ZIP was verified against recipient/Sent hashes and six password cases. This does not close live `.2`/`.3` host-only or mixed acceptance. One historical host exposed 17 named tools with compatibility adapters; the separate `.2` connector exposed 19, including the mixed optional argument. No universal availability claim.

## Open gates before v1.0.0

- RC7-002: root cause and actual browser approval path remain unconfirmed. Local tests do not establish a fix. Do not bypass signatures, session, user consent or TTL.
- `.3`: isolated deployed build, clean pinned regression, live host-only/mixed delivery and owner-device download digest. Independent installation by another eligible account remains unverified.
- Current full dependency vulnerability scan, security review of final code and license inventory. No independent pentest, hard parser sandbox or hash-locked dependency supply chain is claimed.
- Account eligibility for a new Plus external MCP connection is not guaranteed; check current platform policy. Free-tier usage restrictions remain.
- Final stable version bump, final regression and explicit publication approval. No GitHub push/public release is authorized by this package.

RC8 no-tab approval was deferred by owner decision; the browser-approved RC7 mechanism remains the intended design. Stable release does not require a no-tab implementation. See [testing](docs/TESTING.md) and [publication checklist](docs/RELEASE_PUBLICATION.md).

## RC10 packaging regression

Fresh local run after documentation restructuring: 471 passed, 3 skipped, 0 failed (11.39 s, Python 3.13.5, pyzipper unavailable). The runtime preflight correctly fails on this environment; this is not clean pinned-runtime evidence. Runtime sources and test files are unchanged from `.3`.

## RC11 release-gate review — 2026-12-05

This is a test/tooling-only review of the unchanged `.3` runtime, not a deployment or v1.0.0. Six extra tests execute the actual rendered attachment-approval JavaScript with a synthetic browser URL and capture its form submission, then exercise the local ASGI route with synthetic owner-session/Redis/IMAP/SMTP fixtures. The original signed fragment survives serialization in all three attachment modes. The deliberately modified signature is rejected with HTTP 403 before transport in all three modes. This does **not** exercise the ChatGPT client's link renderer, navigation, a real browser session or external services. RC7-002 remains open; Vercel Hobby no longer retains the historical log window for the two failed approvals.

A standard-library OSV query helper was added (`scripts/check_advisories.py`). It reads exact pins, follows batch pagination and reports `INCOMPLETE` on unavailable or malformed responses, never a false no-match result. Thirteen fixture tests cover pin parsing, result shape, network failure, pagination and matches. The actual current scan attempted all 34 declared runtime pins but completed 0 because of network/DNS failure; no fresh advisory conclusion is possible. It does not cover the Python interpreter, OS libraries, or unpinned test dependencies. Review matches manually and do not treat no matches as a security certification.

Fresh local regression: **490 passed, 0 failed, 3 skipped** (12.80 s; Python 3.13.5, pyzipper unavailable). Preflight: 14/34 runtime pins matched; Python 3.12 is absent, download attempt failed on DNS. The new tests total 19/19. All runtime sources remain identical to RC10. No actual mail, new deployment, configuration change or publication was performed. Stable release remains HOLD until the previously identified acceptance gates have been closed or explicitly scoped out by the owner where appropriate.

## Latest verified release-gate review — 2026-12-05

The isolated test installation now runs `.3` (READY). Its 37 runtime source SHA-1 values match the reviewed local runtime exactly. Live `backend_connection_test`: 19/19 MCP contract definitions, synthetic search/thread PASS. Live `connection_test`: 14/14 diagnostic groups PASS, SMTP authenticated and NOOP successful, no mail sent by diagnostics. The independent main deployment was not modified. The test mailbox download tool returned consistent fixture name, length and SHA-256 metadata; it did not return downloaded bytes to the owner's workstation.

The complete OSV batch query on 2026-12-05 21:56 UTC completed all 34 declared runtime pins, including pagination, with zero returned advisory IDs. The normalized package-to-version mapping SHA-256 (`d0c4993d954f07365ea009cb6b0dcbf3cdbd6ad41a46c2db559863dda5d76e75`) matches `src/requirements.txt`. This is a point-in-time known-advisory result, not a penetration test or a guarantee of security.

A previous isolated Python 3.12 preflight command completed successfully according to the Vercel command record, but its stopped sandbox no longer exposes the logs. The full `.3` regression on exact Python 3.12 and all 34 pins remains outstanding. The existing offline `.3` regression is 490 passed, 3 skipped, 0 failed on Python 3.13.5.

An exploratory Chromium/Playwright attempt with synthetic origins and intercepted requests was blocked by the environment's browser policy before navigation (6/6 scenarios blocked). No browser-level or live SMTP acceptance is inferred. The exploratory script/log are not part of this source-only review package.

**Release decision: HOLD for public/stable release.** Real host-file/mixed-attachment delivery and RC7-002 require a fresh owner-approved test through the actual ChatGPT browser. Do not retry expired links, forge user-navigation headers, or bypass owner consent. Owner-device download digest, exact pinned-runtime full regression, and independent installation remain open. No tag `v1.0.0` or remote repository publication is authorized by the review package. The no-tab RC8 requirement remains deferred.

## Actual mixed-attachment E2E acceptance — 2026-12-05

**PASS: actual owner-approved mixed attachment delivery on runtime `.3`.** The authenticated delivery-state tool returned `accepted_by_smtp`, `message_sent: true`, zero refused recipients and `saved_to_sent`. Complete enumeration of all seven test folders found exactly one matching message in INBOX and one in Sent, with no other matches. The following SHA-256 values were independently read from both copies and matched the original prepared files:

| Source | Bytes | Expected SHA-256 | INBOX | Sent |
|---|---:|---|---|---|
| WP synthetic TXT | 48 | `d39e6bbc37b65d9e7f20c79f2960b63b8711aa9f5bd3eda7adc8b2ccbbf61070` | MATCH | MATCH |
| ChatGPT synthetic TXT | 80 | `645312582c8bad008ab7f164ae4519868b58e1e45ba5dcde76ebf14c6a9bc7d0` | MATCH | MATCH |

During verification, the first delivery status was pending; it later reported SMTP acceptance. Full-message and attachment metadata reads returned HTTP 502 for both the new messages and an older known fixture. A later bounded read of both attachments in both folders succeeded, with all four digest checks matching. Diagnostic groups remained 14/14 PASS; the inspected recent Vercel warning/error/fatal log window contained no matching records. No definitive root cause can be asserted for this transient read problem or earlier RC7-002 signature failures. No SMTP retry was performed.

This closes the actual mixed delivery scenario, not the root-cause investigation or every acceptance gate. Remaining: full `.3` regression on exact Python 3.12 and 34 runtime pins, separate live host-only delivery, owner-device downloaded-byte digest, independent-user installation, reliability disposition of observed errors, and final stable release approval. No public repository or stable tag was created. Runtime code is unchanged; source-only packaging contains no signed approval URL, delivery token, real mailbox identifier or deployment ID from this test.

## Final functional acceptance — 2026-12-06 (supersedes earlier gate status)

- Exact source archive integrity reported by owner terminal: 88 entries, 87 verified files, 37 runtime files. Python 3.12.16; 34/34 runtime pins matched; `pip check` found no broken requirements; pytest **493 passed in 9.14 s**, zero failed/errors/skips, exit 0. Evidence supplied by owner, not independently rerun on this workstation.
- Live ChatGPT-only delivery on `.3`: explicit owner approval, SMTP accepted, no refused recipient, Sent saved, exactly one corresponding INBOX message and one Sent copy across seven completely enumerated test folders. Both copies contain the 80-byte synthetic attachment with SHA-256 `645312582c8bad008ab7f164ae4519868b58e1e45ba5dcde76ebf14c6a9bc7d0`. No duplicate observed. This closes the host-only delivery gate; mixed mode already passed on `.3`, WP-only on `.2`.
- Owner-device actual download: user terminal reports SHA-256 `d39e6bbc37b65d9e7f20c79f2960b63b8711aa9f5bd3eda7adc8b2ccbbf61070` for the 48-byte synthetic fixture. Matches original WP metadata. Download gate PASS.
- Three subsequent series of mixed-delivery digest reads: 12/12 passed, no repeated 502 in those samples. This is bounded evidence, not proof of permanent resolution.
- OSV: 34/34 exact runtime pins checked on 2026-12-05, zero matching advisory IDs; no independent pentest or guarantee of security. Earlier approval failures and transient HTTP 502 remain of unknown root cause; no security controls weakened. Link expiry is intentional. Independent installation by another eligible account remains unverified; new external MCP access on Plus is not guaranteed. Parser process isolation and hash-locked dependency supply chain are not claimed.

**Disposition:** the tested functional scope passes. Recommend a public prerelease using the exact tested version only after owner explicitly accepts these residual risks and authorizes public repository/release creation. Do not tag this as v1.0.0; stable release requires coordinated version change, fresh validation, and remaining gate disposition. No production change, new SMTP submission, or GitHub publication by this packaging step.

## Historical .3 production and public prerelease disposition — 2026-12-06

- The owner published the reviewed candidate as a public MIT prerelease on GitHub. The maintainer's existing production backend was updated to the same `.3` runtime, then deployed from the reviewed GitHub `main` commit with Vercel root `src` and Python 3.12. All 19 MCP contracts and 14 diagnostic groups passed; SMTP authentication and NOOP passed, and read-only access to the existing mailbox was verified. No production SMTP submission was performed in those checks. The production synthetic-thread fixture was incomplete; prior isolated acceptance remains the evidence for that scenario.
- Native in-chat approval (formerly RC8) is removed from scope. Browser-owner approval remains mandatory. The maintainer no longer requires a separate Cleanroom deployment stage; historical test evidence is retained. The intended daily client is the existing production plugin. No private deployment identifiers or credentials are recorded here.
- Stable v1.0.0 is not yet released. Independent installation and penetration testing are outstanding; earlier intermittent approval and HTTP 502 causes remain unconfirmed. Current dependency advisory evidence is dated. These are explicit remaining risks, not proof of a defect-free or certified system. A coordinated version change and fresh acceptance are required for stable release.

## RC21 reliability candidate — pinned technical acceptance

Runtime `0.9.0-rc.5.2.4` includes the shared read deadline and fixed-category redacted diagnostics described in [RELIABILITY.md](docs/RELIABILITY.md). The earlier `.3` evidence is historical and is not a new live send test for `.4`.

- Exact pinned regression on the verified candidate: Python 3.12.16; 34/34 runtime pins; pip check PASS; 547 tests, 0 failures, 0 errors, 0 skips. No live mailbox, SMTP credentials or owner tokens were used by the local tests.
- Fresh exact-pin OSV scan at 2026-12-06T14:15:17.850353+00:00: 34/34 queried, no matching advisory IDs. This is not a security certification.
- New tests include deadline, retry, worker propagation, IMAP socket guard, redacted diagnostic logging and existing approval integrity checks. No change to owner approval TTL, signature checks, SMTP retry policy or the MCP catalog is intended.
- Production smoke tests for `.4` and any actual owner-approved delivery require separate verification after deployment. Earlier HTTP 502 and approval failures have no established root cause. Independent third-party installation and pentest remain unverified. Stable v1.0.0 remains HOLD until remaining risks are accepted and a stable version is validated and published.

## Stable release scope and owner acceptance — 2026-12-06

- Owner supplied exact .4 pinned regression: 547 passed in 9.81 s, no failures or skips, Python 3.12.16 and all 34 pins; OSV returned no matches. The public Git tree matched that tested tree.
- .4 was deployed from GitHub main and verified with 19/19 MCP tools, 14/14 diagnostic groups, SMTP authentication and NOOP, and read access.
- A real, explicitly owner-approved synthetic plain message on .4 was accepted by SMTP with zero refused recipients. Sent persistence was confirmed by a separate read returning exactly one matching message. Recipient mailbox receipt was not independently checked. No automatic retry.
- The owner explicitly accepted the absence of an independent pentest and independent user installation and the unknown root causes of earlier intermittent 502/approval errors. No native in-chat approval is required; the test plugin was disconnected. These are scope decisions, not evidence that the risks vanished.
- Version 1.0.0 changes release metadata and documentation, not the transport or security mechanisms. Fresh pinned regression and final production checks are required before publication.

- Fresh stable-source pinned regression: 547/547 PASS, no errors or skips, Python 3.12.16, 34/34 runtime pins. OSV at 2026-12-06T15:49:04.865976+00:00: 34/34 queried, no matches. Final deployment and release publication remain separate verification steps.

## Published stable release and production acceptance — 2026-12-06

- Stable GitHub release [v1.0.0](https://github.com/michalpelc/wp-mail-mcp/releases/tag/v1.0.0) was published at 15:56:16 UTC, non-draft and non-prerelease, targeting commit `8853fed3a611857ec17a6285b9e2896771cdc531`. The stable tested tree is `a6854bf4766df8fda2ba4764841b2005d2de73b1`. The tagged source and release assets are immutable release records; subsequent documentation commits on main are not part of this archive.
- Clean pinned regression: 547/547 passed in 11.22 s on Python 3.12.16, no failures/errors/skips; 34/34 exact runtime pins and pip check PASS. OSV 34/34 queried with no matching advisories at 2026-12-06T15:49:04.865976Z. This is a dated package-version scan, not a penetration test or supply-chain guarantee.
- The source ZIP was verified against 91 manifest entries (92 files, 38 runtime files). GitHub's uploaded asset digest matches the verified ZIP: SHA-256 `4288487f3c744f207a49012a651ce20001126b95ef8397217ede54f1d145b482`. Use the release-specific [ZIP](https://github.com/michalpelc/wp-mail-mcp/releases/download/v1.0.0/WP-Mail-1.0.0.zip) and [checksum](https://github.com/michalpelc/wp-mail-mcp/releases/download/v1.0.0/WP-Mail-1.0.0.zip.sha256), not a moving main archive. Neither constitutes a publisher signature.
- Vercel production deployed the exact stable commit from GitHub main, with the stable alias assigned and READY. Authenticated existing plugin reported version 1.0.0 and release_stage stable; MCP contract 19/19 and diagnostic groups 14/14 passed, SMTP authenticated and NOOP passed, read access verified. No message was sent by diagnostics. The production synthetic-thread fixture was missing; earlier isolated thread acceptance is historical evidence, not a new production pass. The inspected deployment warning/error/fatal log window had no matching entries.
- Final actual send: on .4 (same transport and security mechanisms as 1.0.0), explicit owner approval, SMTP accepted, zero refused recipients, one matching Sent message found independently. No independent recipient-mailbox receipt or new live attachment delivery was verified in this final test. Earlier three-mode delivery evidence remains historical. No SMTP retry was performed.
- GitHub default-branch protection was verified active, denying deletion and force pushes without bypass actors. The test plugin was uninstalled; existing isolated recovery infrastructure was retained. No production secrets or provider credentials are included here.
- Owner accepted the absence of independent pentest and independent user installation and the unknown root causes of earlier intermittent approval/502 incidents. Bounded read response/retry policy is not a hard real-time cancellation of all underlying work. The accepted release is not a security certification or universal Plus-eligibility claim.

**Release decision: published stable v1.0.0 in the accepted scope.** Future changes require risk-appropriate regression and explicit release approval; never move the existing tags or replace release assets silently.
