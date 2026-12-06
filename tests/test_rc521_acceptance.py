"""Final diagnostic and real ASGI download boundary tests with synthetic data only."""
import asyncio
import hashlib
import json
from unittest.mock import patch
import httpx
import pytest
from fastapi import HTTPException
from fastapi.responses import JSONResponse
import app
import release_candidate as rc
import mail_oauth_v05 as auth
import mail_v052 as browser
import mail_v054 as direct
import owner_session as sessions
import release_controls as controls


def diagnostic_fixture():
    out = {}
    for key, prefix in rc.FLAT_DIAGNOSTICS.items():
        out.update({key:{'fixture':True},prefix+'_passed':1,prefix+'_total':1})
    for key in rc.NESTED_DIAGNOSTICS:
        out[key]={'checks':{'fixture':True},'passed':1,'total':1}
    return out


def test_all_required_diagnostics_are_aggregated():
    r=rc.diagnostic_summary(diagnostic_fixture())
    assert r['status']=='pass' and r['total']==r['passed']==14


@pytest.mark.parametrize('group',[*rc.FLAT_DIAGNOSTICS,*rc.NESTED_DIAGNOSTICS])
def test_any_missing_group_prevents_pass(group):
    data=diagnostic_fixture();del data[group]
    r=rc.diagnostic_summary(data)
    assert r['status']=='fail' and group in r['failed_groups']


def test_historical_integration_failure_cannot_be_masked():
    data=diagnostic_fixture()
    data.update(integration_tests={'unknown_redemption_rejected':False},integration_passed=0,integration_total=1)
    assert rc.diagnostic_summary(data)['failed_groups']==['integration_tests']
    assert rc.diagnostic_summary(data)['status']=='fail'


@pytest.mark.parametrize('checks,passed,total',[({},0,0),({'x':1},1,1),({'x':True},True,1),({'x':False},1,1),({'x':True},1,2),({'x':True},0,1),({'x':True},'1',1)])
def test_corrupt_or_false_diagnostic_counters_rejected(checks,passed,total):
    assert not rc.valid_diagnostic_group(checks,passed,total)


def test_upstream_error_never_cleared_even_if_all_groups_pass():
    r=rc.diagnostic_summary(diagnostic_fixture(),prior_error=True)
    assert r['status']=='fail' and r['prior_error'] and r['passed']==r['total']


def test_read_retry_delayed_exact_payload_no_new_attempts():
    calls=[];delays=[]
    async def endpoint(req):
        calls.append(await req.body())
        return rc.rpc_fixture(502) if len(calls)==1 else JSONResponse({'ok':True})
    async def sleep(value):delays.append(value)
    r=asyncio.run(rc.invoke_read(endpoint,{'type':'http','method':'POST','path':'/mcp-mail','headers':[]},b'fixture',True,sleep=sleep))
    assert calls==[b'fixture',b'fixture'] and delays==[rc.RETRY_DELAY]
    assert json.loads(r.body)=={'ok':True}


def test_no_backoff_or_retry_when_remaining_budget_is_insufficient():
    calls=[];delays=[];clock=[0]
    async def endpoint(req):
        calls.append(await req.body());clock[0]=rc.RETRY_BUDGET-rc.RETRY_DELAY/2;return rc.rpc_fixture(502)
    async def sleep(value):delays.append(value)
    r=asyncio.run(rc.invoke_read(endpoint,{'type':'http','method':'POST','path':'/mcp-mail','headers':[]},b'fixture',True,clock=lambda:clock[0],sleep=sleep))
    assert len(calls)==1 and not delays and rc.transient_response(r)


@pytest.mark.parametrize('session_required',[True,False])
def test_real_download_route_session_integrity_and_replay(monkeypatch,session_required):
    import time
    monkeypatch.setenv('WP_DOWNLOAD_REQUIRE_OWNER_SESSION',str(session_required).lower())
    owner='synthetic-owner';sid='B'*43;cap='A'*43;unknown='C'*43
    content=b'synthetic file fixture only';digest=hashlib.sha256(content).hexdigest();now=int(time.time())
    store={('browser',auth.sha(sid)):{'owner':owner,'issued':now,'exp':now+60},
           (direct.KIND,auth.sha(cap)):{'owner':owner,'exp':now+60,'args':{},'size':len(content),'sha256':digest,'filename':'fixture.txt','path':'/mail/attachment/chunk'}}
    reads=[]
    def get(kind,key,consume=False):
        reads.append((kind,key,consume));return store.pop((kind,key),None) if consume else store.get((kind,key))
    async def run():
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app.app),base_url=auth.BASE) as c:
            h={'Origin':auth.BASE}
            r=await c.post('/fetch-file',data={'capability':unknown},headers=h)
            assert r.status_code==(403 if session_required else 410)
            if session_required:
                before=len(reads);r=await c.post('/fetch-file',data={'capability':cap},headers=h)
                assert r.status_code==403 and len(reads)==before
                assert (direct.KIND,auth.sha(cap)) in store
            c.cookies.set(browser.COOKIE,sid,domain=auth.HOST,path='/')
            r=await c.post('/fetch-file',data={'capability':unknown},headers=h)
            assert r.status_code==410
            r=await c.post('/fetch-file',data={'capability':cap},headers=h)
            assert r.status_code==200 and r.content==content and hashlib.sha256(r.content).hexdigest()==digest
            assert r.headers['content-disposition'].startswith('attachment;')
            r=await c.post('/fetch-file',data={'capability':cap},headers=h)
            assert r.status_code==410
    with patch.object(auth,'owner_version',return_value=owner),patch.object(auth,'get',side_effect=get),patch.object(auth,'rate',return_value=True),patch.object(controls,'load_file',return_value=content) as load:
        asyncio.run(run());load.assert_called_once()
    assert (direct.KIND,auth.sha(cap)) not in store
