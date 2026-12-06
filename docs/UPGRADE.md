# Manual upgrade and rollback / Aktualizacja i powrót

Stable runtime `1.0.0` is published and was verified on the maintainer's existing production project through GitHub. Start upgrades from a verified release tag/archive; main may contain newer documentation. The maintainer uses `main` with Vercel root `src`, without a mandatory separate Cleanroom deployment. Do not replace a healthy production version merely because this documentation is newer.

## Before an upgrade

1. Verify the source ZIP using a trusted verifier and independently obtained digest. Read acceptance status and changes. Run clean Python 3.12 `pip check`, runtime pin verification and full tests; do not waive skips silently.
2. Record current deployment and stable origin privately; retain a rollback target. Preserve current OAuth identity, signing/bridge keys, Redis and mailbox credentials. Never copy production secrets into a preview or backup archive.
3. Run offline regression and synthetic integration checks without live credentials before changing runtime code. A separate test project is optional for the maintainer, and recommended for higher-risk changes or independent installations. Do not use production mailbox data as a test fixture. Actual sends require owner approval. If required acceptance is incomplete, do not promote.
4. On explicit approval, deploy the reviewed commit from `main` with Vercel root `src` or manually deploy only `src/` to the intended project. Git integration can trigger deployments on pushes; restrict writes to the production branch. Inspect build, confirm stable alias, version and read-only diagnostics. Preserve send flags and credentials. No custom CI/CD required.

## Rollback

If the new version fails, stop new sends, read status for any in-flight operations, and retain evidence without exposing secrets. Restore the prior healthy deployment from Vercel's deployment view (or redeploy the verified previous source with the same stable origin and compatible configuration). Do not rotate credentials or flush Redis as a routine rollback. Check health/version, unauthenticated denial, OAuth/read access and expected sending state. Redis state may outlive a deployment; rollback does not undo email already accepted by SMTP. Do not reissue an uncertain send automatically. If rollback compatibility is unclear, stop and investigate in an isolated environment.

After an actual credential compromise, rotate affected credentials through the appropriate provider, invalidate grants/sessions as supported and reconnect. This is separate from ordinary deployment. Document the incident without exposing old or new credentials.

## Reliability policy introduced in `.4`

Review [the changed read deadline policy](RELIABILITY.md) before upgrading. Keep the existing deployment and stable origin available for rollback. Confirm the new version and the existing 19-tool contract, diagnostics and ordinary read operations after deployment. No credentials or send flags should change. No mandatory Cleanroom stage is introduced.

## Stable 1.0.0

The stable version retains the .4 read deadlines, owner approval, and 19-tool contract. Stable v1.0.0 production passed version, alias and diagnostic checks; .4 is a verified previous rollback target for this release. For subsequent upgrades, retain the immediately preceding healthy deployment. Do not move published Git tags when rolling back. Do not change secrets or enable sending as part of the upgrade.
