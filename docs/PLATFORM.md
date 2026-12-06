# Platform eligibility and resource limits / Zgodność platform

Reviewed 2026-12-05; provider policies can change. No account or plan change is automated by this source. Check eligibility before creating resources.

| Platform | Required by the code | Caveat |
|---|---|---|
| ChatGPT | Existing compatible external MCP connection, OAuth | Existing Plus connection observed working. Current official custom-server documentation does not guarantee fresh arbitrary Plus connections; it documents Business/Enterprise/Edu full MCP and Pro read/fetch. Stop if unavailable; no upgrade, Sites or workaround is part of this project. |
| Vercel | FastAPI hosting, stable HTTPS, Python 3.12, network access to WP/Redis | Hobby is personal/non-commercial only; observe function limits, networking, data transfer and terms. Do not assume business mail automation qualifies. |
| Upstash | Dedicated Redis REST with write token and atomic operations | Free has quotas and possible inactivity archiving. The provider states adding a payment method switches free resources to pay-as-you-go. Do not add a payment method merely to follow this guide. |
| WP | Own mailbox and authorized IMAP/SMTP credentials | Authentication and delivery limits are provider-specific; no guarantee of SMTP delivery to Inbox. |

No CI/CD, Sites, external Azure subscription or additional paid service is part of the design. Host-provided attachments can be delivered through pre-existing storage infrastructure; approved exact delivery host configuration is not provisioning that infrastructure.

Official references (consult current policies):
- [OpenAI custom MCP setup](https://help.openai.com/en/articles/12584461-connecting-custom-mcp-servers-in-chatgpt)
- [Vercel Hobby plan](https://vercel.com/docs/plans/hobby), [FastAPI on Vercel](https://vercel.com/docs/frameworks/backend/fastapi), [CLI deployments](https://vercel.com/docs/projects/deploy-from-cli), [limits](https://vercel.com/docs/limits)
- [Upstash getting started](https://upstash.com/docs/redis/overall/getstarted), [REST API](https://upstash.com/docs/redis/features/restapi), [plan changes](https://upstash.com/docs/redis/howto/upgrade-database), [FAQ](https://upstash.com/docs/redis/help/faq)

Do not infer universal eligibility from one working account. No native in-chat send capability is claimed.
