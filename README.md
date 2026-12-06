# WP Mail MCP

Private, single-owner bridge between WP Poczta and a compatible MCP client, using Python/FastAPI, Vercel and Upstash Redis. MIT-licensed project source. No ChatGPT Sites, CI/CD or extra paid service is required by the code.

**WP Mail MCP 1.0.0 — stable release source.** Based on the accepted .4 runtime; GitHub release publication and deployment verification are separate steps. Optional sending requires explicit browser-owner approval; native in-chat approval is outside scope. See [reliability notes](docs/RELIABILITY.md).

[Polski](README.pl.md) · [Install](docs/INSTALL.md) · [Install in Polish](docs/INSTALL.pl.md) · [Architecture](docs/ARCHITECTURE.md) · [Security](SECURITY.md) · [Troubleshooting](docs/TROUBLESHOOTING.md) · [Current acceptance](TEST_REPORT.md)

[Example prompts](docs/USAGE.md)

## What it does

- Read and search messages without marking them read; folder discovery, pagination, batch reads, smart search and RFC-related threads.
- Inspect attachments, compute SHA-256, read supported PDF/Office/images and ZIP contents within limits; protected downloads and password-dependent parsing. Scanned PDFs may have no text layer.
- Prepare outgoing messages with WP and/or host-provided files. The owner reviews the exact draft and approves it in a browser. SMTP acceptance, Sent persistence and recipient delivery are distinct results. No deletion tools; no direct SMTP via MCP.
- OAuth authorization code + PKCE, rotating refresh grants, dedicated Redis, signed short-lived references and atomic claims.

## Compatibility and costs — read before installation

Existing Plus installations were exercised successfully during development. **A fresh arbitrary external MCP connection is not guaranteed on every Plus account.** Current OpenAI guidance describes full custom MCP for Business/Enterprise/Edu and read/fetch connections for Pro. Check whether your own account has the supported `Add custom MCP server` option before provisioning anything. If unavailable, stop; no upgrade or Sites workaround is part of this project. See [platform requirements](docs/PLATFORM.md).

Vercel Hobby is restricted to personal/non-commercial use. Upstash Free has quotas; provider/account eligibility and resource limits apply. The software does not require paid add-ons; it cannot guarantee free operation for all uses. The project is not affiliated with WP, OpenAI, Vercel or Upstash.

## Quick start

1. Read the platform requirements above. Prepare your own dedicated WP mailbox, Redis database and stable HTTPS Vercel project. Keep the two send flags false initially.
2. Follow [manual installation](docs/INSTALL.md) with your own private environment settings and generated secrets. Deploy only `src/` manually.
3. Connect the supported MCP client to `https://your-mail-project.vercel.app/mcp-mail` using OAuth. Sign in only on your own backend. The owner panel is `/panel`.
4. Check read-only diagnostics and a synthetic mailbox fixture. Optional owner-approved sending requires explicit acceptance, a valid owner session and a five-minute approval link. Never automate the approval click.
5. Follow [testing](docs/TESTING.md) and [upgrade/rollback](docs/UPGRADE.md). Do not use this software for sensitive or business-critical mail without independent acceptance.

## Verify and test locally

Python 3.12 is the intended runtime. In a separate environment with no live credentials:

```sh
python3.12 -m venv .venv
source .venv/bin/activate
python -m pip install -r src/requirements.txt -r requirements-test.txt
python -m pip check
python scripts/check_runtime.py
python -m pytest -q
```

Install a Lua interpreter (`lua` or `texlua`) for the Lua transaction tests. Install Node.js if running the browser-script checks. Do not silently downgrade runtime pins or count skips as passes. See [TEST_REPORT.md](TEST_REPORT.md) for precise historical versus current evidence.

Use a trusted copy of `scripts/verify_release.py` to check a downloaded ZIP against its internal manifest; compare its SHA-256 with an independently trusted digest. Neither is a publisher signature.

## Release and contributions

[Changelog](CHANGELOG.md) · [Contributing](CONTRIBUTING.md) · [Third-party notices](THIRD_PARTY_NOTICES.md) · [Manual publication checklist](docs/RELEASE_PUBLICATION.md). All three attachment delivery modes have live acceptance evidence (WP-only on `.2`; mixed and host-only on `.3`), and the owner-device download digest matched. The unchanged `.3` passed 493/493 tests on Python 3.12.16 with all 34 exact runtime pins and no skips. The 34-pin OSV scan returned no matches on 2026-12-05. Earlier approval failures and transient HTTP 502 reads recovered but their causes remain unconfirmed. Independent third-party installation and pentest are not established. The .3 prerelease is historical. The .4 candidate passed 547/547 pinned tests and an owner-approved production SMTP/Sent acceptance test on 2026-12-06. The maintainer accepted the documented residual risks; independent third-party installation, independent pentest and root-cause attribution remain unverified. See the latest evidence in TEST_REPORT.md. The maintainer uses the existing production project linked to GitHub (`main`, root `src`), with no separate mandatory Cleanroom stage or custom CI/CD workflow. Review changes and preserve rollback capability before deployment.
