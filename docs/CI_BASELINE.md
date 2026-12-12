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
