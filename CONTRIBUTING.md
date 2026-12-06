# Contributing

Use a separate local Python 3.12 environment, synthetic data and separate non-production credentials. Read [SECURITY.md](SECURITY.md), [test procedure](docs/TESTING.md) and [architecture](docs/ARCHITECTURE.md). Preserve tool contracts, read-only IMAP, explicit browser-owner approval, signed capabilities, strict network policies, UIDVALIDITY, and atomic one-use claims. No direct send or automatic retry of uncertain SMTP.

Include focused regressions and full test results (including skips, exact runtime and pin mismatches). Do not add CI/CD or new paid dependencies. Do not commit credentials, `.env`, `.vercel`, real mail, private test IDs, signed URLs or sensitive logs. Provide reproducible synthetic issue cases. Send security findings privately through a maintainer-established channel, not a public issue with sensitive details. Publication is subject to review; no public project channel exists yet.
