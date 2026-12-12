# Manual installation (English)

[Polska wersja](INSTALL.pl.md) · [Platform eligibility](PLATFORM.md) · [Current test evidence](../TEST_REPORT.md)

**Version 1.0.0 — published stable release.** Before creating any external resources, verify the client exposes the supported custom MCP setup on your existing account. See PLATFORM.md; stop if unavailable. Vercel Hobby is for personal/non-commercial use, and Upstash Free quotas apply.

Download the [official source ZIP](https://github.com/michalpelc/wp-mail-mcp/releases/download/v1.0.0/WP-Mail-1.0.0.zip) and [SHA-256 file](https://github.com/michalpelc/wp-mail-mcp/releases/download/v1.0.0/WP-Mail-1.0.0.zip.sha256) from the [release](https://github.com/michalpelc/wp-mail-mcp/releases/tag/v1.0.0). Verify the ZIP before extraction as described in section 8. The tagged release is fixed; main documentation may be newer.

## 1. Prerequisites

- A WP Poczta account with IMAP access and the authentication method accepted by WP for external clients. Use a dedicated app password if your account supports it; verify with WP before proceeding.
- A dedicated Upstash Redis REST database for this installation, not shared with other users or deployments. The code expects the `*.upstash.io` HTTPS REST endpoint and support for `SET NX EX`, `GETDEL`, and `EVAL`. A read-only Redis token is insufficient.
- A Vercel account/project and stable HTTPS origin. Vercel builds tested previously used Python 3.12 and FastAPI autodetection. Choose an account and plan whose function duration, memory and networking limits suit the workload; compatibility of real WP SMTP/IMAP may depend on the plan or provider.
- A compatible MCP client with OAuth authorization-code + PKCE support. This implementation registers the ChatGPT callback shown in the README; generic clients with other callbacks are not currently supported.

## 2. Secrets and environment

Generate new credentials on your own trusted computer. The following prints secrets to your local terminal; do not copy the output to chat, issues, screenshots, logs or source control. Store the raw owner key and bridge token in a password manager. Only the owner-key hash belongs in the backend.

```bash
python3 - <<'PY'
import hashlib, secrets
owner = secrets.token_hex(32)
print('Owner key (keep private):', owner)
print('MCP_OWNER_KEY_HASH:', hashlib.sha256(owner.encode()).hexdigest())
print('WP_BRIDGE_TOKEN:', secrets.token_urlsafe(48))
print('WP_SEND_SIGNING_KEY:', secrets.token_urlsafe(48))
PY
```

Configure the variables in Vercel Project Settings → Environment Variables, production only initially. Values in `.env.example` are placeholders. Do not expose production secrets to preview environments or other projects.

| Variable | Purpose / Cel |
|---|---|
| `WP_PUBLIC_BASE_URL` | Required stable HTTPS origin, lowercase DNS hostname, no port/path/query/fragment/userinfo. Example: `https://my-mail.vercel.app`. A trailing slash is normalized. |
| `WP_EMAIL`, `WP_APP_PASSWORD` | WP mailbox login and password; secret. |
| `WP_BRIDGE_TOKEN` | Random server credential, at least 32 characters; also entered by the owner at OAuth/panel login. |
| `MCP_OWNER_KEY_HASH` | Lowercase 64-character SHA-256 of the owner key (not the raw owner key). |
| `WP_MAIL_REDIS_KV_REST_API_URL`, `WP_MAIL_REDIS_KV_REST_API_TOKEN` | Dedicated Upstash HTTPS REST URL and write-capable token. |
| `WP_SEND_SIGNING_KEY` | Independent random key, at least 32 characters; signs cursors and protects delivery artifacts, even when sending is disabled. |
| `WP_SEND_ENABLED` | Must remain `false`. Legacy direct send is not supported. |
| `WP_OWNER_APPROVED_SEND_ENABLED` | Initially `false`; optionally set `true` only after read-only tests and owner acceptance. |
| `WP_SEND_MODE` (candidate v1.1.0, not published) | Optional explicit policy: `READ_ONLY`, `REVIEW_AND_SEND`, or `ONE_CLICK_SEND`. Both enabled modes require the original flag and signing key. Invalid configuration disables send; existing opt-in deployments retain one-click if unset. |
| `WP_MAX_ATTACHMENT_BYTES` | Optional configured maximum attachment size, 1–100,000,000 bytes. |
| `WP_OUTGOING_MAX_WIRE_BYTES` | Optional outgoing MIME size limit (not raw file size). The provider may impose a lower effective limit. |
| `WP_CHAT_FILE_AZURE_HOSTS` | Optional explicit additional trusted Azure Blob Storage delivery hosts; do not add wildcards or unrelated storage. No Azure resource or subscription is required. |
| `WP_SEND_REDIS_URL`, `WP_SEND_REDIS_TOKEN` | Optional separate legacy nonce store; leave unset to use the OAuth store. |

The raw owner key is only used on your backend's OAuth/owner dashboard forms. Never put it in `.env` or the connector configuration. Use a dedicated Redis store, distinct keys for each install, and a stable origin. Changing the origin or owner/bridge key invalidates or makes existing OAuth grants unusable; reconnect when required. Revoke browser sessions by signing out. Owner browser sessions expire after seven days of inactivity and at most 30 days by default. Previous session records without an issuance date require fresh sign-in.

If you already exported the settings into a private shell environment, `python scripts/check_config.py` checks configuration shape without printing values or making network requests. It does not validate the credentials against the provider.

## 3. Manual deployment to Vercel

Use the Vercel CLI installed from the official source or the Vercel dashboard. The deployment root is `src/` (contains `app.py` and `requirements.txt`); do not upload private local files or `.env` files. For an existing backend, record the current production deployment ID before changes, retain the previous deployment, and verify that the configured public origin matches the existing stable alias. For an independent project, create your own project first and set its production environment as above.

```bash
cd src
vercel login
vercel link
# Verify the selected team and project in the terminal.
vercel --prod
```

This is an illustrative manual command sequence; use the existing CLI login if available and select your own project. Do not automatically promote a preview using missing production credentials. Verify the resulting stable domain and inspect deployment logs before continuing. On a regression, use the Vercel project's Deployments view to restore the previous healthy production deployment. Keep the prior configuration and do not rotate secrets as part of a routine deployment.

## 4. Basic smoke checks

```bash
# Replace with your actual stable HTTPS origin.
BASE=https://your-mail-project.vercel.app
curl -fsS "$BASE/"
curl -fsS "$BASE/.well-known/oauth-protected-resource/mcp-mail"
curl -i "$BASE/mcp-mail"
```

Expected for this version: version `1.0.0` and mode `read-only` initially, metadata pointing exclusively to your configured origin, and HTTP 401 on unauthenticated MCP. A protected Vercel preview may respond with Vercel authentication first; do not disable its protection merely to test.

## 5. Connect ChatGPT / a compatible MCP client

On the web, where offered: Plugins → + → Add custom MCP server → name and HTTPS URL → OAuth → review risk warning → Create as a plugin. Install/select the resulting private plugin and test it. If that option or tool is unavailable, stop; do not bypass restrictions. Do not upgrade or use Sites for this project.

Where your client/account offers custom MCP server configuration, enter `https://your-mail-project.vercel.app/mcp-mail` and select OAuth. Complete the authorization flow through your own backend, enter the raw owner key and bridge token in its owner form, and verify the consent before granting access. The allowed redirect is fixed to the ChatGPT callback, so another client may need a reviewed implementation change. Client interface names and eligibility can vary. Do not reinstall an existing working connector simply to update backend code. Dynamic client registration expires after 30 days of inactivity. Successful authorization-code exchange or refresh atomically renews the registration TTL; an expired client is never revived. The refresh token still expires after seven days. Reconnect if either grant or registration expires.

After connecting, call `connection_test` (read-only diagnostics must pass; full delivery diagnostics are explicitly not run with SMTP disabled), then `backend_connection_test`, `list_folders`, `list_recent_messages` (limit 1), then inspect a synthetic test message. The backend advertises 19 tools; the client may expose fewer. Follow cursors and UIDVALIDITY consistently. If `smart_search_messages` or `read_thread` are missing in the host, do not claim their direct availability: use the documented fallback or refresh the client tool catalog where supported. `fixture_missing` in a new, empty test mailbox is not proof of backend failure; create independent synthetic parent/reply fixtures to test thread support.

## 6. Optional send acceptance

After successful read-only checks, explicitly enable `WP_OWNER_APPROVED_SEND_ENABLED=true` if desired and manually redeploy. Keep `WP_SEND_ENABLED=false`. In the browser, open your own `/panel` and authenticate. Prepare a message to an address you control, review every recipient including BCC, exact subject/body, file names, sizes and hashes, then open the clearly labelled approval link yourself. Verify `file_send_status` for unified attachment delivery, delivery at the recipient, exactly one Sent copy and matching Message-ID and SHA-256. A successful SMTP submission is not proof of final mailbox delivery. Do not retry an uncertain SMTP outcome automatically.

## 7. Local development

Use Python 3.12; keep this environment separate from live credentials. `.env.example` is documentation, not auto-loaded configuration.

```bash
python3.12 -m venv .venv
source .venv/bin/activate
python -m pip install -r src/requirements.txt -r requirements-test.txt
python -m pip check
python scripts/check_runtime.py
python -m pytest -q
WP_PUBLIC_BASE_URL=https://mail-bridge.example.invalid python -m uvicorn app:app --app-dir src --host 127.0.0.1 --port 8000 --no-access-log
```

`uvicorn` is a development server; install it in the local virtual environment if absent. This synthetic origin is suitable for local import/health/contract tests only; OAuth and real browser approval require your configured HTTPS origin. Never point local tests at a real mailbox. See [TESTING.md](TESTING.md) for the limitations of the current validation.

## 8. Verify the release archive offline

Save the source ZIP and its checksum in the same folder. On macOS use `shasum -a 256 -c WP-Mail-1.0.0.zip.sha256`; on Linux use `sha256sum -c WP-Mail-1.0.0.zip.sha256`. Compare with the published digest through a trusted channel. From a trusted copy of `scripts/verify_release.py`, run:

```bash
python scripts/verify_release.py path/to/release.zip --expected-version 1.0.0
```

This uses only Python standard-library modules, checks every declared member without extraction, rejects ambiguous paths and extra members, and verifies SHA-256. It does not deploy, contact an API, or verify a cryptographic publisher signature. Deploy only `src/` after verifying the selected project, stable public base URL and current rollback target. For optional native Git integration, set Root Directory to `src` and review all commits to the configured production branch before pushing. Existing production secrets remain in production. No new service or CI/CD is required.

## Upgrade notes (RC5.2 and later)

- Keep your existing project, OAuth connection, credentials and plugin identity. Sign in again at `/panel` on the owner browser after deployment; do not share the raw key or bridge token.
- Downloads now require an owner session by default. If a browser reports a session requirement, authenticate and reopen or regenerate the five-minute link.
- Strict file-host allowlist is enabled by default. Review the exact host of a legitimate host-provided file (never its signed URL) before configuring `WP_CHAT_FILE_AZURE_HOSTS`; avoid wildcard or arbitrary storage accounts.
- Optional `WP_OWNER_SESSION_IDLE_DAYS` (default 7, no greater than the absolute limit) and `WP_OWNER_SESSION_MAX_DAYS` (default and maximum 30). Secure downloads use `WP_DOWNLOAD_REQUIRE_OWNER_SESSION=true`, strict host checks use `WP_CHAT_FILE_STRICT_HOSTS=true`.
- Set optional `WP_DIAGNOSTIC_FIXTURE_DATE` to the ISO date of your own synthetic parent/reply test emails if they are older than the rolling diagnostic window. Do not copy a fixture date from a different installation.
- Use Python 3.12 and the pinned `src/requirements.txt`. Dependency changes are not an automatic production migration: test Preview and owner-approved send/download acceptance before release.

The offline runtime verifier requires Python 3.12 and matches every pinned version. A PASS is a version check only: it is not a hash lock, vulnerability scan, provider connection or independent live installation proof. If dependencies cannot be resolved, stop and inspect the configured index; never silently downgrade.

### Troubleshooting an unapproved regional delivery host
If a legitimate native ChatGPT attachment returns HTTP 422 for an unapproved Azure delivery hostname, review that exact hostname. Add only a verified exact read-only delivery host to `WP_CHAT_FILE_AZURE_HOSTS` in private deployment settings and redeploy. Keep `WP_CHAT_FILE_STRICT_HOSTS=true`; do not add wildcards, arbitrary storage, or signed URLs. Earlier acceptance required one additional exact regional hostname; other installations may receive different hosts. Do not copy another installation's allowlist. This is configuration of a pre-existing file transport, not provisioning Azure services.

## Final acceptance

Follow [TESTING.md](TESTING.md) and [UPGRADE.md](UPGRADE.md). A healthy endpoint is not a full acceptance. Record actual client catalog, hashes, result and skipped tests; RC7-002 remains open. See [TROUBLESHOOTING.md](TROUBLESHOOTING.md) for failed approvals and 410 responses.

The authenticated direct-send link itself is the approval action and may immediately submit mail; never open it merely for preview.
