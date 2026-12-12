# Test procedure and acceptance

Current results are in [TEST_REPORT.md](../TEST_REPORT.md). Tests in this archive exercise synthetic data; external service calls are simulated in local tests. Do not run them with real credentials.

## Local (required for release)

Use clean Python 3.12, install exact runtime pins and test requirements, install Lua/texlua and Node.js as needed. Run `python -m pip check`, `python scripts/check_runtime.py`, `python -m pytest -q`. Save counts, failures/skips, runtime and pin check. Run archive verifier against the final ZIP. A dependency mismatch or skipped test cannot count as full pinned-runtime acceptance.

## Independent installation and live acceptance

Use a separate mailbox/project/Redis and explicit owner consent for actual mail. Start with both send flags false. Record environment class, version, diagnostics and catalog, not real provider identities or private data.

| Gate | Expected evidence |
|---|---|
| Fresh account eligibility | Supported MCP connection on intended plan, no Sites or paid upgrade; otherwise stop. |
| Deployment | Clean build with 34 pins, correct stable origin/version, unauthenticated MCP denied. |
| OAuth | Login, authorized reads, isolated rotation/replay and reconnect as appropriate. Do not revoke an active production grant for testing. |
| Disabled SMTP | Read-only diagnostic passes, full delivery diagnostics explicitly not run, send preparation denied. |
| Read and thread | Folder listing, paginated reads, exact UIDVALIDITY, complete coverage, Smart Search and RFC parent/reply identity. |
| Files | Known synthetic TXT/JSON/ZIP/PDF/Office fixtures, wrong/missing/correct password for encrypted fixtures, SHA-256. |
| Download | Owner downloads with valid session, computes `shasum -a 256 path/to/file` (macOS), `sha256sum` (Linux) or `Get-FileHash -Algorithm SHA256` (PowerShell); compare with original. |
| Optional SMTP | Enable only owner-approved send on test environment; 14 diagnostic groups, SMTP auth/NOOP; no message sent by diagnostics. |
| Actual delivery | Separately test WP-only, ChatGPT-only and mixed with full exposed schema. Review exact preview and explicitly approve each. SMTP status, one matching Sent copy, one matching received message in appropriate folder, same hashes. |
| Replay/expiry | Negative tests in local mocked transport; never replay a real approval in a way that risks duplicate mail. |
| Security | Current complete advisory scan, review licenses/secret exposure, parser and rate-limit risks; no unsupported certification claims. |

## Synthetic thread fixture

Use an address you control, a benign subject beginning `E2E-RC-WP-ATTACHMENTS-`, and a reply that preserves the actual `In-Reply-To` or `References` relationship. Both must be visible in the selected Inbox; subject alone is not RFC thread evidence. If needed set `WP_DIAGNOSTIC_FIXTURE_DATE` to the actual fixture date. Do not alter unrelated mail, create a fake success, or treat a missing fixture as a pass. Generate small files locally, calculate SHA-256 before attaching and keep original synthetic files for comparison. An actual send is a separate authorized operation.

## Gate record

Use PASS / FAIL / SKIP / NOT RUN, with scope (local, isolated cloud, actual client) and candidate version. For an uncertain delivery, check status, Sent and recipient before any retry. The `.3` review candidate has actual mixed E2E delivery evidence (both received and Sent digests matched). Earlier approval failures remain unexplained; intermittent HTTP 502 occurred during verification and recovered. The 34-pin OSV scan completed without matches. Exact pinned regression (493/493), host-only delivery and owner-device download all passed on `.3` or its tested owner workstation. Independent-user acceptance remains unverified. Native in-chat approval (formerly RC8) is excluded from scope; browser-owner approval remains required.

### RC11 repeatable advisory gate

On an environment with network access, run:

```sh
python scripts/check_advisories.py > advisory-report.json
```

Exit 0 means the OSV queries for exact declared runtime pins completed without matches, exit 1 means complete with matches requiring review, exit 2 means incomplete. The helper sends only public package names and versions to the fixed OSV endpoint. Keep a dated report and inspect findings; it neither installs nor upgrades packages. It is not a full system scan. See [OSV querybatch documentation](https://google.github.io/osv.dev/post-v1-querybatch/). The additional browser-transport regression uses Node's URL and URLSearchParams with the rendered script and a synthetic ASGI test client, not a real ChatGPT browser session.

## Reliability candidate `.4`

The additional local audit and deadline tests bring the expected full pinned suite to 547 cases. Require zero failures, errors and skips. The read deadline is not a hard kill of synchronous work; see [RELIABILITY.md](RELIABILITY.md).

## Stable 1.0.0

The published v1.0.0 pinned suite passed 547/547 cases on Python 3.12.16 with all 34 runtime pins and zero failures/errors/skips. Run it against the intended source for each future release and verify the manifest and advisory results. The owner-approved .4 plain-message test was accepted by SMTP and one matching Sent copy was independently observed; recipient mailbox receipt was not independently confirmed. Attachment delivery evidence is historical. Do not interpret diagnostics as an SMTP submission.

Production stable 1.0.0 checks passed the 19-tool contract, 14 diagnostic groups, SMTP authentication/NOOP and ordinary read access. The production synthetic-thread fixture was missing, so do not mark that scenario as a new pass. See [current release evidence](../TEST_REPORT.md#published-stable-release-and-production-acceptance--2026-12-06). For documentation-only commits, verify the manifest and unchanged runtime/test blobs, then confirm deployment version and smoke diagnostics.

## Public CI (quality initiative)

GitHub Actions uses Python 3.12.16, Node 22 and Lua 5.4. The regression gate requires at least 547 reported cases and no failures, errors or skips; the runtime checker enforces the declared exact runtime pins. Coverage is in-process only and is not a security guarantee. Reports are generated for the tested commit, not retroactively for the published release. OSV checks run separately and weekly after the workflow reaches the default branch. Review default GitHub CodeQL findings in the Security tab. Do not add a competing SARIF-upload workflow while default setup is enabled. See [CI baseline](CI_BASELINE.md). No deployment, mailbox credentials or live SMTP acceptance are part of CI. Test-only dependencies and runner tools are not fully locked; exact runtime pins are not hashes.
