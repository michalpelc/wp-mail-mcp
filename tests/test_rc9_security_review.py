"""RC9 targeted security regression using only local synthetic ASGI fixtures."""
import asyncio
import json
from unittest.mock import Mock
from fastapi import FastAPI
import httpx
import pytest
import app
import mail_oauth_v05 as auth
import mail_v04_core as core
import large_attachment_send as large
from test_rc7_approval_e2e import world, COOKIE, prepare, proof, rpc
import mail_v052 as browser

@pytest.mark.parametrize('flag',['false','true'])
@pytest.mark.parametrize('path',['/mail/send/prepare','/mail/send'])
def test_legacy_direct_rest_hidden_by_external_boundary(monkeypatch,flag,path):
    monkeypatch.setenv('WP_SEND_ENABLED',flag)
    monkeypatch.setenv('WP_SEND_SIGNING_KEY','fixture-only-'+'z'*40)
    monkeypatch.setenv('WP_BRIDGE_TOKEN','fixture-only-'+'b'*40)
    monkeypatch.setenv('WP_SEND_REDIS_URL','https://fixture.upstash.io')
    monkeypatch.setenv('WP_SEND_REDIS_TOKEN','fixture-only')
    build=Mock(side_effect=AssertionError('Legacy direct path reached draft build'))
    monkeypatch.setattr(core,'build_message',build)
    monkeypatch.setattr(core,'claim_nonce',Mock(side_effect=AssertionError('Legacy direct path reached nonce claim')))
    draft={'to':['receiver@example.invalid'],'subject':'Synthetic','body':'No real data'}
    request=draft if path.endswith('/prepare') else {'draft':draft,'confirmation_token':'a'*32+'.9999999999.'+'a'*64}
    # Use a plausible, unexpired token structure so a false positive from an expired timestamp is impossible.
    if path.endswith('/send'):
        import time
        request['confirmation_token']='a'*32+'.'+str(int(time.time())+60)+'.'+'a'*64
    async def run():
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app.app,raise_app_exceptions=False),base_url=auth.BASE) as c:
            r=await c.post(path,json=request,headers={'authorization':'Bearer '+('fixture-only-'+'b'*40)})
            assert r.status_code==404,r.text
            build.assert_not_called();core.claim_nonce.assert_not_called()
    asyncio.run(run())

def test_oversized_approval_form_rejected_before_provider_io(world):
    records,smtp,copies,clock=world
    async def run():
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app.app),base_url=auth.BASE,cookies={browser.COOKIE:COOKIE}) as c:
            r=await c.post(large.PATH,content=b'sealed='+b'a'*60001+b'&proof='+b'b'*43,headers={'origin':auth.BASE,'sec-fetch-site':'same-origin','content-type':'application/x-www-form-urlencoded'})
            assert r.status_code==400,r.text
            assert r.json()['status']=='rejected' and not smtp and not copies
    asyncio.run(run())

@pytest.mark.parametrize('flag',['false','true'])
@pytest.mark.parametrize('path',['/mail/send/prepare','/mail/send'])
def test_legacy_core_disabled_even_without_outer_middleware(monkeypatch,flag,path):
    # Test the historical core in an isolated in-process fixture, not the live server.
    monkeypatch.setenv('WP_SEND_ENABLED',flag)
    monkeypatch.setenv('WP_SEND_SIGNING_KEY','fixture-only-'+'z'*40)
    monkeypatch.setenv('WP_BRIDGE_TOKEN','fixture-only-'+'b'*40)
    monkeypatch.setenv('WP_SEND_REDIS_URL','https://fixture.upstash.io')
    monkeypatch.setenv('WP_SEND_REDIS_TOKEN','fixture-only')
    build=Mock(side_effect=AssertionError('Legacy direct path reached draft build'))
    monkeypatch.setattr(core,'build_message',build)
    monkeypatch.setattr(core,'claim_nonce',Mock(side_effect=AssertionError('Legacy direct path reached nonce claim')))
    isolated=FastAPI();core.register(isolated,app.authorize)
    import time
    draft={'to':['receiver@example.invalid'],'subject':'Synthetic','body':'No real data'}
    request=draft if path.endswith('/prepare') else {'draft':draft,'confirmation_token':'a'*32+'.'+str(int(time.time())+60)+'.'+'a'*64}
    async def run():
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=isolated,raise_app_exceptions=False),base_url=auth.BASE) as c:
            r=await c.post(path,json=request,headers={'authorization':'Bearer '+('fixture-only-'+'b'*40)})
            assert r.status_code==403,r.text
            build.assert_not_called();core.claim_nonce.assert_not_called()
    asyncio.run(run())

@pytest.mark.parametrize('path',['/mail/status','/mail/send/prepare','/mail/send'])
def test_legacy_boundary_uses_router_path_not_reconstructed_url(monkeypatch,path):
    monkeypatch.setenv('WP_BRIDGE_TOKEN','fixture-only-'+'b'*40)
    async def run():
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app.app,raise_app_exceptions=False),base_url=auth.BASE) as c:
            # A malformed host must not turn a blocked legacy path into a public one.
            r=await c.request('GET' if path.endswith('/status') else 'POST',path,headers={'Host':'fixture.example.invalid/other?x=','Authorization':'Bearer '+('fixture-only-'+'b'*40)},json={})
            assert r.status_code in (400,404),r.text
    asyncio.run(run())
