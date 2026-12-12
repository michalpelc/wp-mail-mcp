# Public CI baseline — 2026-12-12

Evidence for branch commit [076e3258](https://github.com/michalpelc/wp-mail-mcp/commit/076e3258b196a9bb28d56cdc0bc98117202bb566), not for a newly published release.

| Check | Result | Evidence |
| --- | --- | --- |
| Synthetic pytest | 547 passed in 21.57 s; zero failures, errors or skips | [CI run](https://github.com/michalpelc/wp-mail-mcp/actions/runs/49018918998) |
| Runtime | 34 exact pins checked; PASS | same CI run |
| In-process statement coverage | 3,594 / 6,591 statements (54.53%, displayed as 55%); subprocess execution is not included | same CI run |
| Runtime OSV scan | PASS; script exit 0 means complete with no matching advisories | same CI run |
| Custom CodeQL | Analysis executed; SARIF processing rejected because GitHub default setup is enabled. No clean-scan conclusion is established. | [CodeQL run](https://github.com/michalpelc/wp-mail-mcp/actions/runs/49018919065) |

The custom CodeQL workflow is removed from the proposed changes to preserve the existing default configuration and avoid conflicting uploads. Review the default configuration, latest results and any findings in the repository Security tab before merge. A successful analysis run alone does not establish that there are no findings.

The existing 1.0.0 runtime, tag, release archive and manifest are unchanged. These results validate a hosted synthetic suite; they are not an independent installation, penetration test or live delivery test.

## Maintainer security alert triage — 2026-12-12

The maintainer's authenticated GitHub API output showed zero open Secret Scanning alerts and one open CodeQL alert (#1, py/insecure-protocol, high) at tests/test_rc3_network_oauth.py:189. Source review confirms this is a synthetic HTTPS listener bound to 127.0.0.1 with an ephemeral certificate, using SSLContext(PROTOCOL_TLS_SERVER), not a deployed service. The test verifies both the expected TLS hostname and rejection of an incorrect certificate; these checks remain intact. The candidate now explicitly requires TLS 1.2 or newer in that listener. No CodeQL query or test was disabled; no alert was dismissed. A fresh CodeQL result is still required to establish alert disposition. This review does not certify the production runtime or prove absence of other findings.

The manifest is the historical v1.0.0 release manifest, not a digest of the development branch. Verify the original archive or tagged source against it; any new published release needs a newly generated manifest.
