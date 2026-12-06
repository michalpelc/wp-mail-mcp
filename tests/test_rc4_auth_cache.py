"""Request-local authentication regression with synthetic records; no network."""
import asyncio
import time
from unittest.mock import patch
import httpx
import pytest
from fastapi import Request
import app
import mail_oauth_v05 as auth
import release_candidate as rc

OWNER='synthetic-owner'
TOKEN='A'*43
OTHER='B'*43

def access(**overrides):
    return dict(owner=OWNER,exp=int(time.time())+600,aud=auth.RESOURCE,scope=auth.SCOPE,iss=auth.ISSUER,**{}) | overrides

def request(token=TOKEN, origin=None):
    headers=[(b'authorization',f'Bearer {token}'.encode())]
    if origin is not None:headers.append((b'origin',origin.encode()))
    return Request({'type':'http','method':'POST','path':'/mcp-mail','headers':headers})

@pytest.mark.parametrize('method',['initialize','tools/list'])
def test_actual_mcp_single_access_lookup(method):
    calls=[]
    def lookup(kind,digest):
        calls.append((kind,digest));return access()
    async def scenario():
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app.app),base_url=auth.BASE) as client:
            with patch.object(auth,'owner_version',return_value=OWNER),patch.object(auth,'get',side_effect=lookup):
                for _ in range(2):
                    before=len(calls)
                    res=await client.post('/mcp-mail',json={'jsonrpc':'2.0','id':1,'method':method,'params':{'protocolVersion':'2025-11-25'} if method=='initialize' else {}},headers={'Authorization':'Bearer '+TOKEN})
                    assert res.status_code==200
                    assert len(calls)-before==1
                    assert calls[-1]==('access',auth.sha(TOKEN))
                    if method=='initialize':assert res.json()['result']['serverInfo']['version']==rc.VERSION
                    else:assert len(res.json()['result']['tools'])==19
    asyncio.run(scenario())

def test_nested_request_same_scope_lookup_once():
    req=request()
    with patch.object(auth,'owner_version',return_value=OWNER),patch.object(auth,'get',return_value=access()) as get:
        with auth.request_auth_scope(req):
            assert auth.check_token(req)
            assert auth.check_token(Request(req.scope))
        assert get.call_count==1
        assert auth._AUTH_REQUEST.get() is None

def test_no_cache_outside_scope():
    req=request()
    with patch.object(auth,'owner_version',return_value=OWNER),patch.object(auth,'get',return_value=access()) as get:
        assert auth.check_token(req) and auth.check_token(req)
        assert get.call_count==2

def test_different_scope_does_not_inherit_grant():
    req=request()
    with patch.object(auth,'owner_version',return_value=OWNER),patch.object(auth,'get',side_effect=[access(),None]) as get:
        with auth.request_auth_scope(req):
            assert auth.check_token(req)
            assert auth.check_token(request()) is None
        assert get.call_count==2

def test_invalid_token_not_cached():
    req=request()
    with patch.object(auth,'owner_version',return_value=OWNER),patch.object(auth,'get',side_effect=[None,access()]) as get:
        with auth.request_auth_scope(req):
            assert auth.check_token(req) is None
            assert auth.check_token(req)
        assert get.call_count==2

def test_owner_rotation_invalidates_cached_grant():
    req=request()
    with patch.object(auth,'owner_version',side_effect=[OWNER,'new-owner']),patch.object(auth,'get',return_value=access()) as get:
        with auth.request_auth_scope(req):
            assert auth.check_token(req)
            assert auth.check_token(req) is None
        assert get.call_count==1

def test_expiry_checked_on_cache_hit():
    req=request()
    with patch.object(auth,'owner_version',return_value=OWNER),patch.object(auth,'get',return_value=access(exp=100)),patch.object(auth.time,'time',side_effect=[99,100]):
        with auth.request_auth_scope(req):
            assert auth.check_token(req)
            assert auth.check_token(req) is None

def test_returned_record_mutation_cannot_change_cached_identity():
    req=request()
    with patch.object(auth,'owner_version',return_value=OWNER),patch.object(auth,'get',return_value=access()) as get:
        with auth.request_auth_scope(req):
            first=auth.check_token(req);first['owner']='changed';first['exp']=0
            assert auth.check_token(req)['owner']==OWNER
        assert get.call_count==1

def test_changed_header_requires_fresh_validation():
    req=request()
    with patch.object(auth,'owner_version',return_value=OWNER),patch.object(auth,'get',side_effect=[access(),None]) as get:
        with auth.request_auth_scope(req):
            assert auth.check_token(req)
            req.scope['headers']=[(b'authorization',('Bearer '+OTHER).encode())]
            assert auth.check_token(Request(req.scope)) is None
            assert get.call_args.args==('access',auth.sha(OTHER))

def test_changed_origin_rejected_without_lookup():
    req=request()
    with patch.object(auth,'owner_version',return_value=OWNER),patch.object(auth,'get',return_value=access()) as get:
        with auth.request_auth_scope(req):
            assert auth.check_token(req)
            req.scope['headers'].append((b'origin',b'https://untrusted.example.invalid'))
            assert auth.check_token(Request(req.scope)) is None
        assert get.call_count==1

def test_exception_cleanup():
    req=request()
    with patch.object(auth,'owner_version',return_value=OWNER),patch.object(auth,'get',side_effect=[access(),None]):
        with pytest.raises(RuntimeError):
            with auth.request_auth_scope(req):
                assert auth.check_token(req)
                raise RuntimeError('synthetic')
        assert auth._AUTH_REQUEST.get() is None
        assert auth.check_token(req) is None

def test_concurrent_requests_separate_grants():
    async def scenario():
        one=request();two=request(OTHER)
        ready=asyncio.Event();done=asyncio.Event()
        def lookup(kind,digest):return access() if digest==auth.sha(TOKEN) else None
        async def first():
            with auth.request_auth_scope(one):
                assert auth.check_token(one)
                ready.set();await done.wait()
                assert auth.check_token(one)
        async def second():
            await ready.wait()
            with auth.request_auth_scope(two):
                assert auth.check_token(two) is None
            done.set()
        with patch.object(auth,'owner_version',return_value=OWNER),patch.object(auth,'get',side_effect=lookup) as get:
            await asyncio.gather(first(),second())
            assert get.call_count==2
        assert auth._AUTH_REQUEST.get() is None
    asyncio.run(scenario())

def test_revocation_between_requests():
    req=request()
    with patch.object(auth,'owner_version',return_value=OWNER),patch.object(auth,'get',side_effect=[access(),None]):
        with auth.request_auth_scope(req):assert auth.check_token(req)
        with auth.request_auth_scope(request()):assert auth.check_token(request()) is None
