# Architecture refactoring candidate (v1.2.0)

First mechanical extraction: shared MCP route detach/attach and bounded body replay in mcp_route.py. Seven active registration layers use the shared primitives, preserving route methods, route count, ASGI scope, per-invocation receive behavior and existing authorization, diagnostics, retries and SMTP gates. Tests cover duplicate/missing routes and independent replay. No production deployment or version change is implied.

Next: characterize each layer's responsibility and ordering; extract catalog/response transformations, then explicit application composition and provider interfaces. Do not delete versioned layers or change OAuth, pending record formats, attachment digest binding or the 19-tool contracts until their behavior is characterized. The old registration chain is still present in this first increment.
