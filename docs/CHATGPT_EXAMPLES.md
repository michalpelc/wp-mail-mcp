# ChatGPT — End User Experience

**WP Mail MCP 1.0.0 | English prompt cookbook**

These screenshot-style illustrations show realistic example conversations using the documented tool contract and the tested browser-owner approval workflow. **They are reconstructed examples with synthetic data, not captures of a live ChatGPT account.** ChatGPT's layout, plugin name, tool indicators, formatting, and actions vary by client and account. The tools shown are explanatory labels, not guaranteed client UI elements. No actual mailbox data, authorization links, or credentials are included.

## Getting started

After completing [installation](INSTALL.md) and connecting your private MCP server on a compatible account, select your installed plugin when needed. Write in natural language; you do not need to type API payloads. Start with read-only requests. Sending must be explicitly requested and owner-approved in a browser. Do not open a direct-send link simply to inspect it.

## 1. Read the latest emails

**Copy this prompt into ChatGPT:**

```text
Use WP Mail MCP. Show my five latest inbox messages with sender, subject and date. Do not mark anything as read.
```

![Illustrative ChatGPT conversation: Read the latest emails](images/chatgpt/01-inbox.svg)

Expected operation: `list_recent_messages`. Five headers returned. Messages have not been marked as read; older messages were not scanned. Use the returned folder and message reference for a follow-up read.

## 2. Find and prioritize job opportunities

**Copy this prompt into ChatGPT:**

```text
Search my inbox for job opportunities received from November 30 through December 6, 2026. Follow all search pages, read relevant emails, and recommend which ones to answer. Draft replies only.
```

![Illustrative ChatGPT conversation: Find and prioritize job opportunities](images/chatgpt/02-job-search.svg)

Expected operation: `search_messages / smart_search_messages + read_messages`. Example search coverage: INBOX, 30 Nov–6 Dec; 12 candidates reviewed, 3 relevant. All returned cursors followed; no scan errors in this example. Suggested next step: ask for the rate and remote-work policy. No reply was sent.

## 3. Summarize an email thread

**Copy this prompt into ChatGPT:**

```text
Open the full thread for the email titled Project onboarding. Identify decisions, outstanding questions and next actions. Tell me if the scan is incomplete.
```

![Illustrative ChatGPT conversation: Summarize an email thread](images/chatgpt/03-thread.svg)

Expected operation: `read_thread + read_messages`. Decisions: tentative start date. Open question: onboarding checklist. Next action: request the missing checklist. Example: relationships confirmed from Message-ID, In-Reply-To and References. Scope is INBOX only, not the whole mailbox.

## 4. Inspect and summarize a PDF attachment

**Copy this prompt into ChatGPT:**

```text
Find the email titled Example service agreement. List the attachments, then summarize the PDF. Flag payment terms, deadlines and any missing or truncated text.
```

![Illustrative ChatGPT conversation: Inspect and summarize a PDF attachment](images/chatgpt/04-attachments.svg)

Expected operation: `search_messages + attachment_info + read_attachment`. The summary is based on the extracted document text, not a legal opinion. Review the original before signing. You can request metadata with SHA-256 or a private download link. Do not share that link.

## 5. Prepare an email with an uploaded file

**Copy this prompt into ChatGPT:**

```text
Prepare an email to my test address demo-recipient@example.com. Subject: Sample report. Attach the uploaded sample-report.pdf. Show the complete draft and file details. Do not send without my approval.
```

![Illustrative ChatGPT conversation: Prepare an email with an uploaded file](images/chatgpt/05-prepare-send.svg)

Expected operation: `prepare_send_with_files`. Review every recipient, the full message and the attachment. Approval expires after 300 seconds. Illustration only — no active link. In the actual chat, clicking the direct-send link can send immediately in an authenticated owner browser.

## 6. Check the result after owner approval

**Copy this prompt into ChatGPT:**

```text
I approved the draft in my browser. Check the existing delivery status and verify its Sent copy. Do not send it again.
```

![Illustrative ChatGPT conversation: Check the result after owner approval](images/chatgpt/06-delivery.svg)

Expected operation: `file_send_status / send_message (status only) + search_messages`. SMTP acceptance is not proof of receipt. This status check does not send or retry anything. The actual owner browser may open a separate tab and may not close automatically. Check explicit status before doing anything else.

## 7. Check the connection

**Copy this prompt into ChatGPT:**

```text
Check my WP Mail MCP connection, backend version, tool contract and diagnostic groups. Do not send a real email or change settings.
```

![Illustrative ChatGPT conversation: Check the connection](images/chatgpt/07-diagnostics.svg)

Expected operation: `backend_connection_test + connection_test + mail_status`. This illustrates a delivery-enabled diagnostic result. Read-only installs report a different scope and do not run the full SMTP suite. If a read times out, preserve the cursor and retry manually or request a smaller page.

## More English commands

| Task | Prompt |
| --- | --- |
| Unread mail | Show my unread messages from the last seven days. Follow all pages, state the coverage and leave them unread. |
| Compare offers | Find job offers in the last month. Compare role, rate, location and contract type. State which fields are missing; do not invent them. |
| Invoice search | Find emails containing PDF invoices from Example Supplier in November 2026. List dates, totals where extractable and missing documents. |
| Download | Prepare a private download link for the selected attachment. Show the filename, size and SHA-256. Do not open or redeem the link. |
| Archive | List the contents of the selected ZIP and extract only the requested file if supported. Do not execute anything inside. |
| Draft reply | Draft a polite English response to the selected recruiter. Show me the complete draft; do not send. |
| Read timeout | Continue the previous search from the same cursor. Use a smaller page size if necessary; report all missing pages or errors. |

## What the actual sending flow does

1. ChatGPT prepares the draft and displays its exact recipients, subject, body and attachment preview. Preparation never sends mail.
2. A real direct-send link is short-lived (300 seconds). If the user deliberately opens it in the authenticated owner browser, that action may immediately submit mail; no second click is guaranteed. Plain drafts may additionally expose a manual-review URL. Never share, modify or replay signed links.
3. The separate browser tab may display status text such as: `Message accepted by WP SMTP. Copy saved in WP Sent. Check confirmation in ChatGPT. You can close this tab.` This wording is present in the implementation when SMTP acceptance and Sent persistence are reported. Other outcomes require their own status checks.
4. Back in the chat, ask for the status of the existing approval. `send_message` and `file_send_status` are status-only tools. Confirm Sent separately, and check the receiving mailbox if available. SMTP acceptance alone is not delivery proof. Never automatically resend an uncertain message.

## Evidence and limits

The production 1.0.0 contract and diagnostic groups passed; real plain-message SMTP/Sent acceptance was observed on .4. The earlier WP-only, host-only and mixed-attachment tests are documented historical evidence. See [TEST_REPORT.md](../TEST_REPORT.md) for precise scope. This guide does not claim another live test, independent user installation, universal Plus availability, or an exact ChatGPT UI capture.

[Tool guide](USAGE.md) · [Troubleshooting](TROUBLESHOOTING.md) · [Security](../SECURITY.md) · [Platform eligibility](PLATFORM.md)
