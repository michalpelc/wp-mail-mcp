"""RC7-001: real final ASGI route, synthetic OAuth grants, no network/SMTP."""
import asyncio
import time
from unittest.mock import patch, AsyncMock
import httpx
import pytest
from fastapi import HTTPException
import app
import mail_oauth_v05 as auth
import mail_v063 as legacy_session
import owner_send as sending
import owner_session as sessions
import release_candidate as rc

OWNER='rc7-synthetic-owner'
TOKEN='R'*43
QUERY={'jsonrpc':'2.0','id':7,'method':'tools/call','params':{'name':'connection_test','arguments':{}}}

def grant():
    return {'owner':OWNER,'exp':int(time.time())+600,'aud':auth.RESOURCE,'scope':auth.SCOPE,'iss':auth.ISSUER}

def request(query=QUERY, token=TOKEN, content_type='application/json', origin=None):
    async def run():
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app.app),base_url=auth.BASE) as client:
            h={'Content-Type':content_type}
            if token:h['Authorization']='Bearer '+token
            if origin:h['Origin']=origin
            return await client.post('/mcp-mail',json=query,headers=h)
    return asyncio.run(run())

@pytest.fixture
def isolated(monkeypatch):
    monkeypatch.setenv('WP_SEND_ENABLED','false')
    monkeypatch.setenv('WP_OWNER_APPROVED_SEND_ENABLED','false')
    with patch.object(auth,'owner_version',return_value=OWNER),patch.object(auth,'get',return_value=grant()) as lookup,patch.object(sessions,'selftest',return_value={'synthetic_session':True}) as session,patch.object(auth,'rotation_selftest',new_callable=AsyncMock,return_value={'checks':{'rotated':True},'passed':1,'total':1}) as rotation,patch.object(sending,'prepare',side_effect=AssertionError('Must not prepare a send draft')) as prepare,patch.object(app,'mailbox',side_effect=AssertionError('Must not access mailbox')):
        yield lookup,session,rotation,prepare

def result(response):
    import json
    assert response.status_code==200
    r=response.json()['result'];return r,json.loads(r['content'][0]['text'])

def test_original_session_diagnostic_reproduces_disabled_send(monkeypatch):
    monkeypatch.setenv('WP_OWNER_APPROVED_SEND_ENABLED','false')
    async def run():
        with pytest.raises(HTTPException) as e:
            await legacy_session.http_checks(app.app)
        assert e.value.status_code==403
    with patch.object(auth,'get',return_value=None),patch.object(auth,'put'):
        asyncio.run(run())

def test_read_only_connection_succeeds_without_draft_or_mailbox(isolated):
    lookup,session,rotation,prepare=isolated
    r,d=result(request())
    assert r['isError'] is False and d['status']=='VERCEL_MCP_MAIL_OK'
    assert d['diagnostic_mode']=='read_only' and d['full_delivery_diagnostics']=='not_run_smtp_disabled'
    assert d['diagnostic_summary']['passed']==d['diagnostic_summary']['total']==3
    assert d['send_enabled'] is False and d['version']==rc.VERSION
    lookup.assert_called_once_with('access',auth.sha(TOKEN));session.assert_called_once();rotation.assert_awaited_once();prepare.assert_not_called()

@pytest.mark.parametrize('kind',['missing','invalid','wrong_origin','expired','wrong_audience'])
def test_diagnostic_auth_not_bypassed(isolated,kind):
    lookup,session,rotation,prepare=isolated
    kwargs={}
    if kind=='missing':kwargs['token']=None
    elif kind=='invalid':lookup.return_value=None
    elif kind=='wrong_origin':kwargs['origin']='https://example.invalid'
    elif kind=='expired':lookup.return_value=grant()|{'exp':0}
    elif kind=='wrong_audience':lookup.return_value=grant()|{'aud':'https://example.invalid'}
    assert request(**kwargs).status_code==401
    session.assert_not_called();rotation.assert_not_awaited();prepare.assert_not_called()

@pytest.mark.parametrize('args',[{'unexpected':1},[],None])
def test_read_only_diagnostic_rejects_bad_arguments(isolated,args):
    _,session,rotation,prepare=isolated
    q={**QUERY,'params':{**QUERY['params'],'arguments':args}}
    assert request(q).json()['error']['code']==-32602
    session.assert_not_called();rotation.assert_not_awaited();prepare.assert_not_called()

def test_read_only_diagnostic_requires_json(isolated):
    _,session,rotation,_=isolated
    assert request(content_type='text/plain').json()['error']['code']==-32700
    session.assert_not_called();rotation.assert_not_awaited()

@pytest.mark.parametrize('which',['session_failure','oauth_failure','oauth_exception','legacy_send_enabled','missing_signing_key'])
def test_read_only_diagnostic_fail_closed(isolated,monkeypatch,which):
    _,session,rotation,prepare=isolated
    if which=='session_failure':session.return_value={'synthetic_session':False}
    elif which=='oauth_failure':rotation.return_value={'checks':{'rotated':True},'passed':0,'total':1}
    elif which=='oauth_exception':rotation.side_effect=RuntimeError('synthetic')
    elif which=='legacy_send_enabled':monkeypatch.setenv('WP_SEND_ENABLED','true')
    elif which=='missing_signing_key':monkeypatch.setenv('WP_OWNER_APPROVED_SEND_ENABLED','true');monkeypatch.delenv('WP_SEND_SIGNING_KEY',raising=False)
    r,d=result(request());assert r['isError'] is True and d['status']=='VERCEL_MCP_MAIL_DIAGNOSTIC_FAILED'
    assert d['diagnostic_summary']['status']=='fail' and d['diagnostic_summary']['failed_groups']
    prepare.assert_not_called()

def test_enabled_delivery_keeps_original_diagnostic_path(isolated,monkeypatch):
    monkeypatch.setenv('WP_OWNER_APPROVED_SEND_ENABLED','true');monkeypatch.setenv('WP_SEND_SIGNING_KEY','R'*48)
    from fastapi.responses import JSONResponse
    with patch.object(rc,'invoke_read',new_callable=AsyncMock,return_value=JSONResponse({'jsonrpc':'2.0','id':7,'result':{'isError':True,'content':[{'type':'text','text':'{"status":"fixture_original_path"}'}]}})) as invoke:
        r,d=result(request());assert r['isError'] is True and d['status']=='fixture_original_path';invoke.assert_awaited_once()


def test_explicit_read_only_overrides_enabled_flag(isolated, monkeypatch):
    monkeypatch.setenv("WP_OWNER_APPROVED_SEND_ENABLED", "true")
    monkeypatch.setenv("WP_SEND_SIGNING_KEY", "R"*48)
    monkeypatch.setenv("WP_SEND_MODE", "READ_ONLY")
    r, data = result(request())
    assert r["isError"] is False
    assert data["diagnostic_mode"] == "read_only" and data["send_enabled"] is False


def test_manual_mode_diagnostic_does_not_run_direct_send_checks(isolated, monkeypatch):
    monkeypatch.setenv("WP_OWNER_APPROVED_SEND_ENABLED", "true")
    monkeypatch.setenv("WP_SEND_SIGNING_KEY", "R"*48)
    monkeypatch.setenv("WP_SEND_MODE", "REVIEW_AND_SEND")
    r, data = result(request())
    assert r["isError"] is False
    assert data["diagnostic_mode"] == "manual_review" and data["send_enabled"] is True
    assert data["full_delivery_diagnostics"] == "not_run_manual_mode"
    isolated[-1].assert_not_called()
