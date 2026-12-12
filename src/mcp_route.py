"""Shared MCP route composition primitives.

These helpers do not authenticate, parse, retry or authorize requests. They
preserve the existing middleware chain and make the common mechanics explicit.
"""
from fastapi import Request

PATH = "/mcp-mail"
METHODS = ("POST", "GET", "DELETE")


def detach(app):
    """Detach exactly one MCP route and return its endpoint, or fail closed."""
    routes = [route for route in app.router.routes if getattr(route, "path", None) == PATH]
    if len(routes) != 1:
        raise RuntimeError("Unexpected MCP route")
    route = routes[0]
    endpoint = route.endpoint
    app.router.routes.remove(route)
    return endpoint


def attach(app, endpoint):
    app.add_api_route(PATH, endpoint, methods=list(METHODS), include_in_schema=False)


def replay(scope, raw):
    """Fresh request over already-bounded bytes with the original ASGI scope.

    Each invocation receives the bytes once, followed by disconnect. Do not
    accept unbounded streams or reuse this request across retry attempts.
    """
    received = False

    async def receive():
        nonlocal received
        if not received:
            received = True
            return {"type": "http.request", "body": raw, "more_body": False}
        return {"type": "http.disconnect"}

    return Request(scope, receive)
