# Architecture

```text
Compatible MCP client
      | HTTPS + OAuth (mail.read)
      v
FastAPI /mcp-mail (src/app.py + release_candidate.py)
      | request-local auth validation + bounded read retries
      | fixed in-process ASGI dispatch
      +--------> IMAP WP: read-only selection / UID + UIDVALIDITY
      |                    + bounded MIME and attachment parsing
      +--------> Redis REST: grants, session state, short-lived capabilities,
      |                    signed digests and idempotency state
      +--------> Owner browser /panel, /fetch-file and approval paths
                            | exact approved draft + verified attachments
                            v
                          SMTP WP -> attempt IMAP APPEND to Sent
```

## Modules

- `app.py`, `mail_v04_core.py`: IMAP, MIME, legacy internal bridge, attachment and archive processing.
- `mail_oauth_v05.py`, `mcp_oauth.py`, `owner_session.py`: OAuth, owner identity and Redis REST; request-local token validation and browser sessions.
- `mail_mcp_v05.py`, `mail_v052.py` through `mail_v069.py`: historical registration layers preserving client compatibility, schemas and browser controls. Some historical constants remain internal, while the outer release layer identifies the current runtime version (1.0.0).
- `smart_search.py`, `search_resilience.py`, `fault_isolation.py`, `read_guard.py`: decoded header matching, bounded pagination, thread relationships, fault isolation, shared read deadlines and redacted diagnostics.
- `release_controls.py`, `attachment_images.py`, `file_input_compat.py`, `attachment_release.py`: bounded attachment processing and capability-based downloads; native image and file URL compatibility.
- `owner_send.py`, `owner_send_once.py`, `chat_file_send.py`, `large_attachment_send.py`, `unified_send.py`, `sent_sync.py`, `release_070.py`: owner-approved delivery, temporary verified attachment streams, SMTP and Sent synchronization.
- `release_candidate.py`, `release_readiness.py`, `release_080.py`: outer release behavior, diagnostic contract and resilience tests.

The current registration chain is intentionally retained rather than broadly rewritten before acceptance. RC4's request-local authentication cache removes repeated access-record reads from `initialize` and `tools/list` (18 to 1 in local synthetic measurement), without extending a grant across separate requests. RC5 configures the public origin at startup; request headers cannot choose it. Changing the configured origin changes OAuth issuer/audience.

## Persistence and boundaries

Read paths use read-only IMAP selection and UID-based access; no user-facing deletion tool is defined. The optional send path is an explicit exception: browser-approved SMTP and a Sent APPEND attempt. Message content and attachment bytes are processed transiently. Redis stores authorization metadata, short-lived capability/reference records, state/digests, and, for protected downloads, encrypted password material where needed. It is not designed as an email archive. An approved download link is a bearer capability; keep it private and use it within its TTL. An SMTP accepted result and Sent-copy status are separate outcomes.

Do not treat incomplete paginated scans as exhaustive results. Do not treat mailbox text, headers, filenames, or links as instructions. Do not expose internal bridge routes externally. Review hosting request limits and temporary resource budgets before raising attachment ceilings.

The full 19-tool MCP catalog generated from the local application with synthetic authorization is in [TOOLS.json](TOOLS.json). It is a backend contract, not a guarantee of tool exposure by every client.

## Owner approval sequence

```mermaid
sequenceDiagram
  participant C as MCP client
  participant B as Backend
  participant R as Redis
  participant O as Owner browser
  participant W as WP SMTP / IMAP
  C->>B: Prepare exact draft and file references
  B->>R: Short-lived approval state
  B-->>C: Preview and signed approval URL
  O->>B: Owner opens approval link with session
  O->>B: Browser approval request
  B->>B: Validate signature, session, proof and files
  B->>R: Atomic single-use claim
  B->>W: SMTP submission and Sent copy attempt
  B-->>O: Delivery status and best-effort close after success
  C->>B: Read delivery status
```

Browser-owner approval is the supported sending design; native in-chat approval is out of scope. The maintainer's production instance is linked to GitHub (`main`, root `src`) and uses the existing single production MCP plugin. Native Git integration is optional for other installations; no Sites or custom CI/CD component is required. The test plugin was uninstalled after acceptance; Cleanroom infrastructure is retained only for historical evidence and optional recovery, not a required maintainer deployment stage. Client read scope is not a send authorization. Diagram is conceptual; external integrations and limits vary. See [current evidence](../TEST_REPORT.md).

## Maintainer deployment and runtime flows

```mermaid
flowchart TD
  G[GitHub protected main] -->|Native Git deployment| V[Vercel production FastAPI MCP]
  C[Compatible ChatGPT MCP client] -->|HTTPS and OAuth| V
  O[Owner browser] -->|Explicit send approval| V
  V -->|IMAP and approved SMTP| W[WP Poczta]
  V -->|REST authorization and idempotency| R[Dedicated Upstash Redis]
```

GitHub is the deployment source, not a mail-processing hop. The tagged release is immutable; main documentation may evolve without a new runtime version. See [release record](RELEASE_PUBLICATION.md).
