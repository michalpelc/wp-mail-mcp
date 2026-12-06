"""Offline lifecycle test: real FastAPI routes, clocked atomic Redis model.
No external account or secret is used. Actual Redis REST integration is separate.
"""
import asyncio
import json
from concurrent.futures import ThreadPoolExecutor
from threading import RLock, Barrier
from unittest.mock import patch

import httpx
import pytest
from fastapi import FastAPI, Request
import mail_oauth_v05 as auth
from test_rc3_network_oauth import make_request

DAY=86400
OWNER='synthetic-owner'
CID='wp_mail_'+'A'*43
GRANT='B'*43
VERIFIER='C'*43

class ClockStore:
    def __init__(self):
        self.now=0
        self.records={}
        self.lock=RLock()
        self.before_eval=None
    def _get(self,key):
        row=self.records.get(key)
        if row and row[1]>self.now:return row[0]
        self.records.pop(key,None)
        return None
    def _set(self,key,value,ttl):self.records[key]=(value,self.now+ttl)
    def advance(self,seconds):self.now+=seconds
    def put(self,kind,key,value,ttl):self._set(auth.storage(kind,auth.sha(key)),json.dumps(value,separators=(',',':')),ttl)
    def expiration(self,kind,key):
        k=auth.storage(kind,auth.sha(key));return self.records[k][1] if self._get(k) is not None else None
    def __call__(self,op,*args):
        if op=='EVAL' and args[0]==auth.ROTATE and self.before_eval:self.before_eval()
        with self.lock:
            if op=='GET':return self._get(args[0])
            if op=='SET':
                k,v,nx,ex,ttl=args;assert nx=='NX' and ex=='EX'
                if self._get(k) is not None:return None
                self._set(k,v,ttl);return 'OK'
            if op=='EVAL':
                script,n,*rest=args
                if script==auth.ROTATE:
                    assert n==4
                    source,access,refresh,client,expected,a,r,client_raw,client_ttl=rest
                    if self._get(client)!=client_raw:return -2
                    if self._get(source)!=expected:return 0
                    if self._get(access) is not None or self._get(refresh) is not None:return -1
                    self._set(access,a,3600);self._set(refresh,r,7*DAY)
                    self._set(client,client_raw,client_ttl);self.records.pop(source);return 1
                if script==auth.COMMIT:
                    assert n==3
                    flow,code,receipt,raw,grant,reply=rest
                    if self._get(flow)!=raw:return 0
                    if self._get(code) is not None or self._get(receipt) is not None:return -1
                    self._set(code,grant,120);self._set(receipt,reply,120);self.records.pop(flow);return 1
                if n==1 and 'INCR' in script:
                    key,ttl=rest;return 1  # rate limiting exercised elsewhere
            raise AssertionError('unexpected command '+op)


def bind(client=CID):return {'client':client,'owner':OWNER,'aud':auth.RESOURCE,'scope':auth.SCOPE,'iss':auth.ISSUER}
def seed(store):
    store.put('client',CID,{'redirect':auth.CALLBACK},auth.CLIENT_TTL)
    store.put('refresh',GRANT,bind(),7*DAY)
def refresh_args(grant=GRANT,**extra):return {'client_id':CID,'grant_type':'refresh_token','refresh_token':grant,**extra}
def exchange(params):return asyncio.run(auth.token_exchange(make_request(params)))


def test_full_route_lifecycle_beyond_thirty_days():
    from urllib.parse import parse_qs,urlsplit
    from html.parser import HTMLParser
    class Hidden(HTMLParser):
        def __init__(self):super().__init__();self.values={}
        def handle_starttag(self,tag,attrs):
            a=dict(attrs)
            if tag=='input' and a.get('type')=='hidden':self.values[a['name']]=a['value']
    store=ClockStore();app=FastAPI();auth.register(app)
    async def scenario():
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app),base_url=auth.BASE) as c:
            reg=await c.post('/oauth/mail/register',json={'redirect_uris':[auth.CALLBACK],'grant_types':['authorization_code','refresh_token']})
            assert reg.status_code==201
            cid=reg.json()['client_id'];assert store.expiration('client',cid)==30*DAY
            a=await c.get('/oauth/mail/authorize',params={'client_id':cid,'response_type':'code','redirect_uri':auth.CALLBACK,'resource':auth.RESOURCE,'scope':auth.SCOPE,'state':'fixture-state','code_challenge':auth.b64sha(VERIFIER),'code_challenge_method':'S256'})
            assert a.status_code==200
            parser=Hidden();parser.feed(a.text)
            approve=await c.post('/oauth/mail/approve',data={**parser.values,'owner_key':'synthetic','bridge_token':'synthetic'},headers={'Origin':auth.BASE},follow_redirects=False)
            assert approve.status_code==303
            q=parse_qs(urlsplit(approve.headers['location']).query);assert q['state']==['fixture-state']
            params={'client_id':cid,'grant_type':'authorization_code','code':q['code'][0],'code_verifier':VERIFIER,'redirect_uri':auth.CALLBACK}
            t=await c.post('/oauth/mail/token',data=params);assert t.status_code==200
            assert (await c.post('/oauth/mail/token',data=params)).status_code==400
            grant=t.json()['refresh_token'];seen={grant}
            for i in range(1,8):
                store.advance(6*DAY)
                r={'client_id':cid,'grant_type':'refresh_token','refresh_token':grant}
                t=await c.post('/oauth/mail/token',data=r);assert t.status_code==200
                assert store.expiration('client',cid)==store.now+30*DAY
                assert store.expiration('refresh',t.json()['refresh_token'])==store.now+7*DAY
                assert store.expiration('access',t.json()['access_token'])==store.now+3600
                assert (await c.post('/oauth/mail/token',data=r)).status_code==400
                grant=t.json()['refresh_token'];assert grant not in seen;seen.add(grant)
                req=Request({'type':'http','headers':[(b'authorization',('Bearer '+t.json()['access_token']).encode())]})
                assert auth.check_token(req)['client']==cid
            assert store.now==42*DAY
            store.advance(8*DAY)
            assert (await c.post('/oauth/mail/token',data={'client_id':cid,'grant_type':'refresh_token','refresh_token':grant})).status_code==400
            assert store.expiration('client',cid)==42*DAY+30*DAY
    with patch.object(auth,'redis',store),patch.object(auth,'owner_version',return_value=OWNER),patch.object(auth,'verify_owner',return_value=True):asyncio.run(scenario())

@pytest.mark.parametrize('bad',[{'resource':'https://foreign.invalid/mcp-mail'},{'scope':'mail.write'},{'refresh_token':'D'*43},{'client_id':'wp_mail_'+'E'*43}])
def test_invalid_request_never_extends_registration(bad):
    store=ClockStore();seed(store);store.advance(DAY)
    with patch.object(auth,'redis',store),patch.object(auth,'owner_version',return_value=OWNER):r=exchange(refresh_args(**bad))
    assert r.status_code in (400,401)
    assert store.expiration('client',CID)==30*DAY
    assert store.expiration('refresh',GRANT)==7*DAY

@pytest.mark.parametrize('mutation',['expired','deleted','modified'])
def test_client_change_between_lookup_and_atomic_issue(mutation):
    store=ClockStore();seed(store);key=auth.storage('client',auth.sha(CID))
    def mutate():
        if mutation=='modified':store._set(key,'{"redirect":"different"}',30*DAY)
        elif mutation=='expired':store.records[key]=(store.records[key][0],store.now)
        else:store.records.pop(key)
    store.before_eval=mutate
    with patch.object(auth,'redis',store),patch.object(auth,'owner_version',return_value=OWNER):r=exchange(refresh_args())
    assert r.status_code==401 and json.loads(r.body)['error']=='invalid_client'
    assert store.expiration('refresh',GRANT)==7*DAY
    assert not any(':access:' in k for k in store.records)


def test_two_concurrent_refreshes_only_one_issues():
    store=ClockStore();seed(store);store.advance(DAY);barrier=Barrier(2);store.before_eval=lambda:barrier.wait(timeout=5)
    with patch.object(auth,'redis',store),patch.object(auth,'owner_version',return_value=OWNER):
        with ThreadPoolExecutor(max_workers=2) as pool:out=list(pool.map(lambda _:exchange(refresh_args()),range(2)))
    assert sorted(x.status_code for x in out)==[200,400]
    assert store.expiration('client',CID)==31*DAY
    assert sum(':access:' in k for k in store.records)==1
    assert sum(':refresh:' in k for k in store.records)==1


def test_expired_client_is_not_resurrected():
    store=ClockStore();seed(store);store.advance(31*DAY)
    store.put('refresh',GRANT,bind(),7*DAY)
    with patch.object(auth,'redis',store),patch.object(auth,'owner_version',return_value=OWNER):r=exchange(refresh_args())
    assert r.status_code==401 and store.expiration('client',CID) is None
    assert store.expiration('refresh',GRANT)==38*DAY
