# Manual upgrade and rollback / Aktualizacja i powrót

The RC10 package does not change runtime code from `.3`; `.3` itself is not yet deployed or accepted. Do not replace a healthy production version merely because this documentation is newer.

## Before an upgrade

1. Verify the source ZIP using a trusted verifier and independently obtained digest. Read acceptance status and changes. Run clean Python 3.12 `pip check`, runtime pin verification and full tests; do not waive skips silently.
2. Record current deployment and stable origin privately; retain a rollback target. Preserve current OAuth identity, signing/bridge keys, Redis and mailbox credentials. Never copy production secrets into a preview or backup archive.
3. Deploy to a dedicated test project with isolated Redis and mailbox first. Run unauthorized and authorized diagnostics, read checks and synthetic end-to-end acceptance. Actual sends require owner approval. If full acceptance is incomplete, do not promote.
4. On explicit approval, manually deploy only `src/` to the intended project. Verify selected team/project before `vercel --prod`, inspect build, verify version and read-only checks. Do not enable a send flag as part of routine upgrade. No CI/CD.

## Rollback

If the new version fails, stop new sends, read status for any in-flight operations, and retain evidence without exposing secrets. Restore the prior healthy deployment from Vercel's deployment view (or redeploy the verified previous source with the same stable origin and compatible configuration). Do not rotate credentials or flush Redis as a routine rollback. Check health/version, unauthenticated denial, OAuth/read access and expected sending state. Redis state may outlive a deployment; rollback does not undo email already accepted by SMTP. Do not reissue an uncertain send automatically. If rollback compatibility is unclear, stop and investigate in an isolated environment.

After an actual credential compromise, rotate affected credentials through the appropriate provider, invalidate grants/sessions as supported and reconnect. This is separate from ordinary deployment. Document the incident without exposing old or new credentials.
