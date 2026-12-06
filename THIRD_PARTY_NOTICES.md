# Third-party dependency inventory — review candidate

Source-only distribution: this package lists Python dependencies, but does not vendor their distributions or license files. They retain their upstream licenses. The values below come from installed package metadata in an isolated Vercel Preview on 2026-12-04, not a legal opinion. Upstream license text, notices, and any bundled binary components must be reviewed before distributing built artifacts. `pip` and `vercel-runtime` are platform components. No new service is required by the transitive OpenTelemetry API dependency.

| Package | Version | Reported license |
|---|---|---|
| annotated-doc | 0.0.7 | MIT |
| annotated-types | 0.8.0 | MIT |
| anyio | 4.16.0 | MIT |
| attrs | 26.1.0 | MIT |
| certifi | 2026.11.20 | MPL-2.0 |
| cffi | 2.1.1 | MIT-0 |
| cryptography | 50.0.2 | Apache-2.0 OR BSD-3-Clause |
| defusedxml | 0.7.1 | PSFL |
| et-xmlfile | 2.0.0 | MIT |
| fastapi | 0.165.0 | MIT |
| h11 | 0.16.0 | MIT |
| httpcore | 1.0.9 | BSD-3-Clause |
| httpx | 0.28.1 | BSD-3-Clause |
| idna | 3.20 | BSD-3-Clause |
| jsonschema | 4.26.0 | MIT |
| jsonschema-specifications | 2025.9.1 | MIT |
| lxml | 6.2.1 | BSD-3-Clause |
| openpyxl | 3.1.5 | MIT |
| opentelemetry-api | 1.45.3 | Apache-2.0 |
| pillow | 13.0.0 | MIT-CMU |
| pip | 26.3 | MIT |
| pycparser | 3.12 | BSD-3-Clause |
| pycryptodomex | 3.24.2 | BSD, Public Domain |
| pydantic | 2.14.4 | MIT |
| pydantic-core | 2.50.5 | MIT |
| pypdf | 7.1.1 | BSD-3-Clause |
| python-docx | 1.2.0 | MIT |
| python-pptx | 1.0.2 | MIT |
| pyzipper | 0.4.0 | MIT |
| referencing | 0.37.0 | MIT |
| rpds-py | 2026.9.1 | MIT |
| starlette | 1.10.0 | BSD-3-Clause |
| typing-extensions | 4.16.0 | PSF-2.0 |
| typing-inspection | 0.4.5 | MIT |
| vercel-runtime | 0.26.0 | Apache-2.0 |
| xlsxwriter | 3.3.5 | BSD-2-Clause |

The inventory is historical; the 34 runtime pins were queried in OSV on 2026-12-05 with no matches. A complete fresh license verification for any distributed built artifacts is still required. The owner has selected MIT for the original project source; see [LICENSE](LICENSE). Third-party dependencies retain their own licenses. This is a source-only package and publication remains separately subject to owner approval.
