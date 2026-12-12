# WP Mail MCP

[![CI](https://github.com/michalpelc/wp-mail-mcp/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/michalpelc/wp-mail-mcp/actions/workflows/ci.yml) [![CodeQL](https://github.com/michalpelc/wp-mail-mcp/actions/workflows/codeql.yml/badge.svg?branch=main)](https://github.com/michalpelc/wp-mail-mcp/actions/workflows/codeql.yml)

Private, single-owner bridge between WP Poczta and a compatible MCP client, using Python/FastAPI, Vercel and Upstash Redis. MIT-licensed project source. No ChatGPT Sites, deployment workflow or extra paid service is required by the code. Public GitHub Actions provide synthetic validation only.

**WP Mail MCP 1.0.0 — first stable release, published 2026-12-06.** The maintainer's production instance runs 1.0.0. Optional sending requires explicit browser-owner approval; native in-chat approval is outside scope. See [reliability notes](docs/RELIABILITY.md).

[**Stable release v1.0.0**](https://github.com/michalpelc/wp-mail-mcp/releases/tag/v1.0.0) · [Source ZIP](https://github.com/michalpelc/wp-mail-mcp/releases/download/v1.0.0/WP-Mail-1.0.0.zip) · [SHA-256](https://github.com/michalpelc/wp-mail-mcp/releases/download/v1.0.0/WP-Mail-1.0.0.zip.sha256)

[Polski](README.pl.md) · [Install](docs/INSTALL.md) · [Install in Polish](docs/INSTALL.pl.md) · [Architecture](docs/ARCHITECTURE.md) · [Security](SECURITY.md) · [Troubleshooting](docs/TROUBLESHOOTING.md) · [Current acceptance](TEST_REPORT.md)

[Example prompts](docs/USAGE.md) · [**ChatGPT visual walkthrough (English)**](docs/CHATGPT_EXAMPLES.md)

## See it in action

![Illustrative example of reading recent inbox messages](docs/images/chatgpt/01-inbox.svg)

*Synthetic screenshot-style example, not a live ChatGPT capture.* [Explore all seven illustrated English workflows](docs/CHATGPT_EXAMPLES.md), including job search, threads, PDF attachments, browser approval and diagnostics.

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
2. Follow [manual installation](docs/INSTALL.md) with your own private environment settings and generated secrets. Deploy only `src/` manually, or link your own reviewed Git repository with Vercel Root Directory set to `src`.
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

[Quality roadmap](docs/ROADMAP.md) · [Changelog](CHANGELOG.md) · [Contributing](CONTRIBUTING.md) · [Third-party notices](THIRD_PARTY_NOTICES.md) · [Release and maintenance checklist](docs/RELEASE_PUBLICATION.md).

The published stable release passed **547/547 tests** on Python 3.12.16 with 34/34 runtime pins, zero errors or skips, and a 34-pin OSV scan with no matches on 2026-12-06. Its production checks passed the 19-tool contract and all 14 diagnostic groups, including SMTP authentication and NOOP. Actual plain-message SMTP/Sent acceptance was verified on the behaviorally equivalent .4 candidate; attachment delivery evidence is historical (WP-only on .2, mixed and host-only on .3). Recipient receipt was not independently checked for the final plain message. See [current evidence](TEST_REPORT.md#published-stable-release-and-production-acceptance--2026-12-06).

Independent third-party installation, independent pentest and root-cause attribution for previous intermittent approval/502 failures remain unverified; the maintainer accepted these residual risks. The production project uses GitHub main (root `src`) and a single connected production MCP plugin, with no mandatory Cleanroom stage or custom CI/CD workflow. Review changes and preserve rollback capability. Documentation on main can be newer than the immutable tagged release; use the verified release archive for reproducible installation.
