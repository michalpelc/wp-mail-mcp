# Manual GitHub publication checklist

**Public prerelease `v0.9.0-rc.5.2.3` was published on 2026-12-06.** The subsequent .4 runtime was accepted on the maintainer's production project. Version 1.0.0 changes release metadata, tests and documentation; publish only after fresh validation and production verification. The selected MIT license and author notice are retained. This checklist describes future releases; a source archive is not permission to publish.

## Required before publication

- Resolve or explicitly agree release scope for every open gate in [TEST_REPORT.md](../TEST_REPORT.md), including the unexplained earlier RC7-002 approval failures and transient read errors. All three live delivery modes, owner-device download, and 493/493 pinned-runtime tests passed in the documented scope. The 34-pin OSV scan completed without matches on 2026-12-05. For a prerelease, document and explicitly accept the absence of independent-user installation and independent pentest and the remaining reliability risks; refresh advisory results if stale and complete final source/licensing review. For stable release, close or explicitly disposition all remaining gates.
- Verify no private environment files, deployment identities, mail/attachments, secret material or signed URLs are included. Review Git history separately; a source scan does not inspect history. Only use synthetic fixtures. Verify the archive and record its digest; manifest is not a signature.
- Obtain explicit owner permission for repository creation, author identity and public release. Stable v1.0.0 requires a coordinated runtime/version/test/documentation change and fresh acceptance. Do not tag this candidate v1.0.0. A public prerelease also requires explicit approval.
- Retain `.env.example`, MIT notice, third-party notices, tests, current documentation, and source. No custom CI/CD workflow is required. The maintainer uses Vercel's Git integration with root `src`; a push to the production branch can trigger a deployment. Restrict changes to trusted contributors and verify the exact commit before promotion. No credentials in Git configuration/remote URLs.

## When approved (commands illustrative only)

Create a new private repository in the intended GitHub account. Extract the verified source archive to a clean directory, review the complete staged diff, license, author identity and secrets scan before any commit.

```sh
git init -b main
git add --all
git status --short
git diff --cached --stat
# Inspect the full staged diff locally; do not publish secrets.
# Configure and verify your own author identity.
git commit -m "Initial reviewed WP Mail MCP release"
# Substitute the actual approved repository URL:
git remote add origin <approved-repository-url>
git push -u origin main
```

Only after separate public-release approval, change visibility and create the matching tag/release with the reviewed source and checksum. Configure deployments only with separate approval and verify the intended production target. Check that the published README describes platform eligibility, browser approval and residual risks accurately. Do not claim security certification or universal Plus support.

## Subsequent `.4` candidate

The original `.3` tag remains immutable. The `.4` candidate on main must pass the pinned regression and a fresh advisory check before an authorized production push. A successful code push does not publish a stable release or establish independent acceptance.

## Stable 1.0.0

Retain the immutable .3 tag. Publish v1.0.0 as a non-prerelease only from the verified stable commit, with source archive and SHA-256 if available. A successful Git push does not itself publish a GitHub Release. The owner accepted the remaining risks on 2026-12-06. Do not claim independent testing or guaranteed Plus availability.
