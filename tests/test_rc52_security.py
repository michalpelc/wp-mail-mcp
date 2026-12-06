"""RC5.2 remediation fixtures: no live mailbox, SMTP, Redis or network."""
import asyncio
import json
import time
from unittest.mock import patch
from http.cookies import SimpleCookie
from fastapi import Request, HTTPException
from fastapi.responses import Response
import pytest
import mail_oauth_v05 as auth
import mail_v052 as browser
import owner_session as sessions
import mail_v054 as direct
import release_controls as controls
import release_070 as delivery
import mail_v04_core as core

OWNER='synthetic-owner'; CAP='a'*43

def req(path='/fetch-file', fields=None, cookie=None):
    from urllib.parse import urlencode
    body=urlencode(fields or {'capability':CAP}).encode()
    headers=[(b'origin',auth.BASE.encode()),(b'content-type',b'application/x-www-form-urlencoded'),(b'sec-fetch-site',b'same-origin')]
    if cookie:headers.append((b'cookie',f'{browser.COOKIE}={cookie}'.encode()))
    done=False
    async def receive():
        nonlocal done
        if done:return {'type':'http.disconnect'}
        done=True;return {'type':'http.request','body':body,'more_body':False}
    return Request({'type':'http','method':'POST','path':path,'headers':headers,'query_string':b''},receive)

@pytest.mark.parametrize('bad',[None,{}, {'issued':False}, {'issued':0}, {'issued':2**40}, {'issued':'yesterday'}, {'exp':2**40}, {'owner':'other'}])
def test_invalid_or_legacy_browser_sessions_fail_closed(bad):
    now=int(time.time())
    r=None if bad is None else {**{'owner':OWNER,'exp':now+100},**bad}
    with patch.object(auth,'owner_version',return_value=OWNER),patch.object(auth,'get',return_value=r):
        assert browser.session(req(cookie=CAP)) is None

@pytest.mark.parametrize('age,remaining,expected',[(1,60,True),(sessions.ABSOLUTE_TTL-10,9,True),(sessions.ABSOLUTE_TTL,1,False),(1,sessions.SESSION_TTL+1,False)])
def test_idle_and_absolute_bounds(age,remaining,expected):
    now=int(time.time());r={'owner':OWNER,'issued':now-age,'exp':now+remaining}
    with patch.object(auth,'owner_version',return_value=OWNER):
        assert sessions.valid_browser_record(r,now) is expected


def test_cookie_and_redis_creation():
    with patch.object(auth,'owner_version',return_value=OWNER),patch.object(auth,'put') as put:
        response=sessions.create_session(Response());c=SimpleCookie();c.load(response.headers['set-cookie']);v=c[browser.COOKIE]
        _,_,record,ttl=put.call_args.args
        assert ttl==sessions.SESSION_TTL==int(v['max-age']);assert record['exp']-record['issued']==ttl
        assert v['secure'] and v['httponly'] and v['samesite']=='lax' and v['path']=='/'


def test_renewal_truncated_at_absolute_age():
    now=int(time.time());issued=now-sessions.ABSOLUTE_TTL+1000
    old={'owner':OWNER,'issued':issued,'exp':now+100}; raw=json.dumps(old)
    with patch.object(auth,'owner_version',return_value=OWNER),patch.object(auth,'redis',side_effect=[raw,1]) as redis:
        response=Response();assert sessions.renew_if_due(CAP,response)
        args=redis.call_args.args;record=json.loads(args[-2]);ttl=args[-1]
        assert record['issued']==issued and record['exp']==issued+sessions.ABSOLUTE_TTL and 998<=ttl<=1000
        assert f'Max-Age={ttl}' in response.headers['set-cookie']


def test_renewal_cannot_resurrect_logged_out_session():
    now=int(time.time());r={'owner':OWNER,'issued':now-2*86400,'exp':now+100}
    with patch.object(auth,'owner_version',return_value=OWNER),patch.object(auth,'redis',side_effect=[json.dumps(r),0]):
        response=Response();assert not sessions.renew_if_due(CAP,response);assert 'set-cookie' not in response.headers


def record():
    return {'owner':OWNER,'exp':int(time.time())+60,'size':3,'sha256':'a'*64,'path':'/mail/attachment/chunk','args':{},'filename':'fixture.txt'}


def test_download_no_session_does_not_consume(monkeypatch):
    monkeypatch.setenv('WP_DOWNLOAD_REQUIRE_OWNER_SESSION','true')
    with patch.object(browser,'session',return_value=None),patch.object(auth,'get') as get:
        response=asyncio.run(controls.redeem(req()));assert response.status_code==403;get.assert_not_called()


@pytest.mark.parametrize('allowed,expected',[(False,429),(True,200)])
def test_download_checks_budget_before_atomic_consumption(allowed,expected,monkeypatch):
    monkeypatch.setenv('WP_DOWNLOAD_REQUIRE_OWNER_SESSION','true');r=record()
    with patch.object(browser,'session',return_value={'owner':OWNER}),patch.object(auth,'owner_version',return_value=OWNER),patch.object(auth,'get',side_effect=[r,r]) as get,patch.object(auth,'rate',return_value=allowed),patch.object(controls,'load_file',return_value=b'abc') as load:
        result=asyncio.run(controls.redeem(req()));assert result.status_code==expected
        assert len(get.call_args_list)==(2 if allowed else 1)
        if allowed:assert get.call_args_list[1].args[-1] is True;load.assert_called_once()
        else:load.assert_not_called()


def test_download_replay_rejected_before_fetch(monkeypatch):
    monkeypatch.setenv('WP_DOWNLOAD_REQUIRE_OWNER_SESSION','true')
    with patch.object(browser,'session',return_value={'owner':OWNER}),patch.object(auth,'owner_version',return_value=OWNER),patch.object(auth,'get',side_effect=[record(),None]),patch.object(auth,'rate',return_value=True),patch.object(controls,'load_file') as load:
        assert asyncio.run(controls.redeem(req())).status_code==410;load.assert_not_called()


def test_download_compatibility_opt_out(monkeypatch):
    monkeypatch.setenv('WP_DOWNLOAD_REQUIRE_OWNER_SESSION','false')
    with patch.object(browser,'session') as session,patch.object(auth,'get',return_value=None):
        assert asyncio.run(controls.redeem(req())).status_code==410;session.assert_not_called()


@pytest.mark.parametrize('host,strict,accepted',[
    ('oaisdmntprnortheu.blob.core.windows.net',True,True),
    ('oaisdmntpritalynorth.blob.core.windows.net',True,False),
    ('oaisdmntpritalynorth.blob.core.windows.net',False,True),
    ('files.oaiusercontent.com',True,True),('other.oaiusercontent.com',True,False),('other.oaiusercontent.com',False,True),('unrelatedstorage.blob.core.windows.net',False,False)])
def test_strict_host_policy(monkeypatch,host,strict,accepted):
    monkeypatch.setenv('WP_CHAT_FILE_STRICT_HOSTS',str(strict).lower());url='https://'+host+'/fixture/file?sp=r&sr=b&se=2099-01-01&sig=synthetic'
    if accepted:assert delivery.validate_url(url)==url
    else:
        with pytest.raises(HTTPException) as e:delivery.validate_url(url)
        assert e.value.status_code==422


def test_explicit_extra_host_in_strict_mode(monkeypatch):
    monkeypatch.setenv('WP_CHAT_FILE_STRICT_HOSTS','true');monkeypatch.setenv('WP_CHAT_FILE_AZURE_HOSTS','oaisdmntpritalynorth.blob.core.windows.net')
    assert delivery.approved_azure('oaisdmntpritalynorth.blob.core.windows.net')


def test_document_size_cap_independent_of_download_limit():
    with pytest.raises(HTTPException) as e:core.extract_text('x.pdf','application/pdf',b'x'*(core.MAX_INSPECTION_BYTES+1),None,1000)
    assert e.value.status_code==413;assert controls.MAX_BYTES>core.MAX_INSPECTION_BYTES


def test_document_concurrency_and_release_on_failure():
    assert core.INSPECTION_SLOT.acquire(blocking=False)
    try:
        with pytest.raises(HTTPException) as e:core.extract_text('x.txt','text/plain',b'x',None,100)
        assert e.value.status_code==429
    finally:core.INSPECTION_SLOT.release()
    with pytest.raises(HTTPException):core.extract_text('x.pdf','application/pdf',b'bad',None,100)
    assert core.extract_text('x.txt','text/plain',b'hello',None,100)['text']=='hello'


def test_bounded_text_accumulator():
    r=core.extract_text('fixture.txt','text/plain',b'a'*10000,None,100)
    assert r['text']=='a'*100 and r['text_truncated'] is True


def test_stateless_panel_proof_has_no_redis_write(monkeypatch):
    monkeypatch.setenv('WP_BRIDGE_TOKEN','synthetic-'+('x'*40))
    with patch.object(auth,'owner_version',return_value=OWNER),patch.object(auth,'redis') as redis,patch.object(auth,'put') as put:
        response=sessions.login_page();assert response.status_code==200
        proof=sessions.new_panel_proof();assert sessions.PANEL_PROOF_TTL-1<=sessions.panel_proof_ttl(proof)<=sessions.PANEL_PROOF_TTL
        assert sessions.panel_proof_ttl(proof[:-1]+('1' if proof[-1]!='1' else '0'))==0
        redis.assert_not_called();put.assert_not_called()


def test_panel_proof_expired_and_owner_rotation(monkeypatch):
    monkeypatch.setenv('WP_BRIDGE_TOKEN','x'*40)
    with patch.object(auth,'owner_version',return_value=OWNER):
        proof=sessions.new_panel_proof()
        with patch.object(sessions.time,'time',return_value=time.time()+601):assert sessions.panel_proof_ttl(proof)==0
    with patch.object(auth,'owner_version',return_value='rotated'):assert sessions.panel_proof_ttl(proof)==0


def test_atomic_panel_proof_claim_replay(monkeypatch):
    monkeypatch.setenv('WP_BRIDGE_TOKEN','x'*40)
    with patch.object(auth,'owner_version',return_value=OWNER),patch.object(auth,'redis',side_effect=['OK',None]) as redis:
        proof=sessions.new_panel_proof();assert sessions.claim_panel_proof(proof);assert not sessions.claim_panel_proof(proof)
        assert redis.call_args.args[3:5]==('NX','EX')


def test_vercel_source_is_pseudonymous_and_ignores_client_headers(monkeypatch):
    monkeypatch.setenv('VERCEL','1');monkeypatch.setenv('WP_BRIDGE_TOKEN','x'*40)
    def request(ip,header='x-vercel-forwarded-for'):return Request({'type':'http','headers':[(header.encode(),ip.encode())]})
    a=auth.trusted_source(request('8.8.8.8'));assert len(a)==64 and '8.8.8.8' not in a
    assert auth.trusted_source(request('1.1.1.1'))!=a
    assert auth.trusted_source(request('8.8.8.8','x-forwarded-for')) is None
    assert auth.trusted_source(request('8.8.8.8, 1.1.1.1')) is None
    assert auth.trusted_source(request('127.0.0.1')) is None
    monkeypatch.setenv('VERCEL','0');assert auth.trusted_source(request('8.8.8.8')) is None


def test_source_bucket_rejected_before_global_bucket():
    with patch.object(auth,'trusted_source',return_value='a'*64),patch.object(auth,'rate',return_value=False) as rate:
        assert not auth.public_rate(req(),'register',60,10,600)
        rate.assert_called_once_with('register:src:'+'a'*64,10,600)


def test_client_bucket_rejected_before_global_bucket():
    with patch.object(auth,'trusted_source',return_value=None),patch.object(auth,'rate',return_value=False) as rate:
        assert not auth.public_rate(req(),'authorize',40,12,600,client='fixture',client_limit=8)
        rate.assert_called_once_with('authorize:client:'+auth.sha('fixture'),8,600)


def test_malformed_registration_does_not_consume_rate_budget():
    import httpx
    from fastapi import FastAPI
    app=FastAPI();auth.register(app)
    async def run():
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app),base_url=auth.BASE) as client:
            return await client.post('/oauth/mail/register',json={'redirect_uris':['https://foreign.invalid']})
    with patch.object(auth,'public_rate') as rate:
        assert asyncio.run(run()).status_code==400;rate.assert_not_called()


def test_valid_owner_can_approve_even_if_failed_login_rate_is_exhausted():
    from test_rc51_oauth_lifecycle import ClockStore,CID,VERIFIER
    store=ClockStore();store.put('client',CID,{'redirect':auth.CALLBACK},auth.CLIENT_TTL)
    flow='A'*43;proof='B'*43
    store.put('flow',flow,{'client':CID,'state':'fixture','challenge':auth.b64sha(VERIFIER),'proof':auth.sha(proof)},600)
    with patch.object(auth,'redis',store),patch.object(auth,'owner_version',return_value=OWNER),patch.object(auth,'verify_owner',return_value=True),patch.object(auth,'public_rate',return_value=False) as rate:
        response=asyncio.run(auth.approve(req('/oauth/mail/approve',{'flow':flow,'proof':proof,'owner_key':'synthetic','bridge_token':'synthetic'})))
        assert response.status_code==303;rate.assert_not_called()


def test_isolated_oauth_diagnostic_does_not_touch_real_grants():
    from test_rc51_oauth_lifecycle import ClockStore,seed,CID,GRANT
    class Store(ClockStore):
        def __call__(self,op,*args):
            if op=='TTL':
                k=args[0];return self.records[k][1]-self.now if self._get(k) is not None else -2
            if op=='EXPIRE':
                k,ttl=args;v=self._get(k)
                if v is None:return 0
                self._set(k,v,ttl);return 1
            if op=='DEL':
                n=0
                for k in args:
                    if self.records.pop(k,None) is not None:n+=1
                return n
            return super().__call__(op,*args)
    store=Store();seed(store);before=dict(store.records)
    with patch.object(auth,'redis',store),patch.object(auth,'owner_version',return_value=OWNER):
        result=asyncio.run(auth.rotation_selftest())
    assert result['passed']==result['total']==10,result
    assert store.records==before and auth._DIAGNOSTIC_STORAGE.get() is None
    assert not any('token' in k and isinstance(v,str) for k,v in result.items())


def test_isolated_diagnostic_cleans_namespace_on_error():
    with patch.object(auth,'owner_version',return_value=None):result=asyncio.run(auth.rotation_selftest())
    assert result['checks']['diagnostic_completed'] is False
    assert auth._DIAGNOSTIC_STORAGE.get() is None


def test_strict_file_hosts_default(monkeypatch):
    monkeypatch.delenv('WP_CHAT_FILE_STRICT_HOSTS',raising=False)
    assert delivery.strict_file_hosts()
    assert delivery.approved_azure('oaisdmntprnortheu.blob.core.windows.net')
    assert not delivery.approved_azure('oaisdmntpritalynorth.blob.core.windows.net')


def test_office_inspection_expanded_size_checked_before_parser(monkeypatch):
    from types import SimpleNamespace
    from unittest.mock import MagicMock
    z=MagicMock()
    monkeypatch.setattr(core,'open_zip',lambda data:(z,[SimpleNamespace(file_size=core.MAX_OFFICE_INSPECTION_EXPANDED+1)]))
    with pytest.raises(HTTPException) as e:
        core.extract_text('sample.docx','application/octet-stream',b'PK',None,1000)
    assert e.value.status_code==413
    z.__exit__.assert_called_once()
    assert core.extract_text('sample.txt','text/plain',b'ok',None,100)['text']=='ok'
