# Release and maintenance checklist

**Stable v1.0.0 is published and production verified (2026-12-06).** The earlier .3 prerelease is retained. The stable release is not a security certification or guarantee of availability on every account.

## Published release record

- [GitHub Release v1.0.0](https://github.com/michalpelc/wp-mail-mcp/releases/tag/v1.0.0) — non-prerelease, published 2026-12-06 at 15:56:16 UTC.
- Release commit: `8853fed3a611857ec17a6285b9e2896771cdc531`; tested tree: `a6854bf4766df8fda2ba4764841b2005d2de73b1`.
- [Verified source archive](https://github.com/michalpelc/wp-mail-mcp/releases/download/v1.0.0/WP-Mail-1.0.0.zip) and [checksum](https://github.com/michalpelc/wp-mail-mcp/releases/download/v1.0.0/WP-Mail-1.0.0.zip.sha256). Archive SHA-256: `4288487f3c744f207a49012a651ce20001126b95ef8397217ede54f1d145b482`.
- 547/547 pinned regression, 34/34 runtime pins, OSV no matches, 91/91 manifest files, production MCP contract 19/19 and diagnostics 14/14. See [acceptance report](../TEST_REPORT.md).
- Owner accepted the documented remaining independent-validation and historical root-cause risks. Real SMTP/Sent acceptance was on .4; attachment delivery evidence is historical.

## Before future releases

1. Review the intended scope, dependency alerts, source/licensing and any residual risks; get explicit release approval. Use synthetic fixtures only. Do not include real mailbox data, secrets, signed URLs or private deployment identities in source or logs. Review Git history separately from a source scan.
2. Follow [testing](TESTING.md). Use Python 3.12 with exact pins, run pip check and the complete suite without unexplained skips, refresh advisory evidence and verify the manifest. Review runtime changes before pushing: the maintainer's protected main branch deploys to Vercel automatically with root `src`. Preserve the previous healthy deployment. No custom CI/CD workflow is required.
3. Coordinate version metadata, tests, documentation and changelog for the new version. Use Semantic Versioning: patch for compatible fixes, minor for compatible features, major for incompatible changes. Verify the reviewed commit and runtime on the intended production alias before formal stable publication. No credentials in Git remote URLs.
4. Generate a files-only source ZIP (manifest paths and MANIFEST.json, no extra directory entries or local environment files) and verify it using a trusted `scripts/verify_release.py`. Record SHA-256; a manifest or checksum is not a publisher signature. Attach the ZIP and checksum to the release.
5. Publish the exact reviewed commit with a new tag; mark prerelease only for a candidate. A Git push alone does not publish a release. Do not move existing tags or silently overwrite published assets, including .3 and v1.0.0. If only main documentation changes, keep the published archive and tag unchanged. Review final public documentation for accurate platform eligibility, browser approval and validation limits.

## Maintenance

Follow [upgrade/rollback](UPGRADE.md), [security](../SECURITY.md), and [read reliability](RELIABILITY.md). Keep production secrets private and isolated. Stop on uncertain delivery; never automatically resend. Independent penetration testing and independent third-party account installation remain unverified. Reassess accepted risks for subsequent releases.
