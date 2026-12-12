# Quality roadmap

The published v1.0.0 remains the stable runtime. These are planned gates, not completed audits.

| Milestone | Acceptance criteria |
| --- | --- |
| 1.0.1 quality and transparency | Public synthetic CI, exact runtime pins, at least 547 test cases with zero skips/errors/failures; review coverage and advisory results; enable private vulnerability reporting and secret scanning; documented review and release process. |
| 1.1.0 security and reliability | Real-browser synthetic approval tests; fault injection and correlation IDs without private data; validate safe default approval mode while preserving existing owner opt-in; prompt-injection boundary tests. No automatic retry of uncertain SMTP. |
| 1.2.0 architecture | Replace historical registration overrides in small reviewed changes; preserve 19-tool schemas, OAuth, IMAP read-only semantics, approval and file contracts; compare route maps and regression results against baseline. |
| 1.3.0 independent validation | Document clean installations by independent testers and commission independent code/security review; record findings and remediation. |

## Guardrails

No production credentials, mailbox content or signed URLs in CI. No automatic deployment from Actions. Existing Vercel Git integration is separate and may create previews; verify isolation before using previews. Do not merge until required checks and a manual review pass. No changes to the published tag/archive. New release metadata and manifest must be generated and verified only for a separately approved release. CI is not a pentest or live mailbox acceptance.

## Operational checklist

- Enable GitHub private vulnerability reporting and secret scanning/push protection where available in repository Settings.
- Correct the repository topic from ouath2 to oauth2.
- Review Actions permissions, require regression checks on main once available, and review Vercel preview environment isolation.
- Review CodeQL and secret scanning findings privately before publishing fixes.
- Re-run the exact pinned suite and review the current OSV evidence before release.
