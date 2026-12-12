"""Characterize the shared composition primitive without providers."""
import asyncio

import pytest
from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse

import mcp_route


def test_replay_preserves_scope_and_yields_body_once():
    scope = {"type":"http","method":"POST","path":"/mcp-mail","headers":[]}
    async def run():
        for _ in range(2):
            req = mcp_route.replay(scope, b'{"fixture":true}')
            assert req.scope is scope
            assert await req.receive() == {"type":"http.request","body":b'{"fixture":true}',"more_body":False}
            assert await req.receive() == {"type":"http.disconnect"}
    asyncio.run(run())


def test_single_mcp_route_detach_and_attach_keeps_contract():
    app = FastAPI()
    async def endpoint(request: Request):
        return JSONResponse({"ok": True})
    mcp_route.attach(app, endpoint)
    assert mcp_route.detach(app) is endpoint
    with pytest.raises(RuntimeError, match="Unexpected MCP route"):
        mcp_route.detach(app)
    mcp_route.attach(app, endpoint)
    route = next(r for r in app.routes if r.path == mcp_route.PATH)
    assert route.methods == {"POST","GET","DELETE"}
    assert route.include_in_schema is False
    mcp_route.attach(app, endpoint)
    with pytest.raises(RuntimeError, match="Unexpected MCP route"):
        mcp_route.detach(app)
    assert sum(r.path == mcp_route.PATH for r in app.routes) == 2
