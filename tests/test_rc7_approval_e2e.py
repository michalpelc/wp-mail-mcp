"""Offline integrated RC7 acceptance. Network, provider I/O and MCP bearer are fixtures.
Browser headers simulate an owner click only inside the local ASGI test client.
No external server, active owner session, mailbox, or approval is used.
"""
import asyncio
import hashlib
import json
import re
import time
from email import policy
from email.parser import BytesParser
from functools import partial
from threading import RLock
from urllib.parse import urlsplit

import httpx
import pytest
from fastapi import HTTPException
import app
import chat_file_send as legacy
import large_attachment_send as large
import mail_oauth_v05 as auth
import mail_v052 as browser
import owner_send_once as once
import release_070 as delivery
import sent_sync as sent
import unified_send as unified

WP = {'folder':'INBOX','expected_uidvalidity':'42','uid':'17','index':0}
CHAT = {'file_id':'file_fixture','file_name':'chat.txt','mime_type':'text/plain','download_url':'https://files.oaiusercontent.com/fixture'}
WP_DATA = b'WP synthetic bytes\r\n'
CHAT_DATA = b'ChatGPT synthetic bytes\n'
OWNER = 'synthetic-owner-for-offline-tests'
COOKIE = 'a'*43

@pytest.fixture
def world(monkeypatch):
    monkeypatch.setenv('WP_OWNER_APPROVED_SEND_ENABLED','true')
    monkeypatch.setenv('WP_SEND_SIGNING_KEY','fixture-only-'+'z'*40)
    monkeypatch.setenv('WP_CHAT_FILE_STRICT_HOSTS','true')
    monkeypatch.setattr(auth,'owner_version',lambda:OWNER)
    monkeypatch.setattr(auth,'check_token',lambda req: {'synthetic':True} if req.headers.get('authorization')=='Bearer synthetic-fixture' else None)
    monkeypatch.setattr(auth,'rate',lambda *args:True)
    records={}; lock=RLock(); smtp=[]; copies=[]; clock=[int(time.time())]
    def redis(op,*args):
        with lock:
            if op in ('GET','GETDEL'):
                key=args[0]; row=records.get(key)
                if row and row[1]<=clock[0]: records.pop(key);row=None
                if op=='GETDEL':records.pop(key,None)
                return row[0] if row else None
            if op=='SET':
                k,v,*opts=args
                if 'NX' in opts and k in records and records[k][1]>clock[0]:return None
                records[k]=(v,clock[0]+int(opts[-1]));return 'OK'
            raise AssertionError('Unexpected fixture Redis command '+op)
    monkeypatch.setattr(auth,'redis',redis)
    auth.put('browser',auth.sha(COOKIE),{'owner':OWNER,'issued':clock[0],'exp':clock[0]+86400},86400)
    def read(ref):
        assert ref==WP
        return 'wp.txt','text/plain',WP_DATA
    def fetch(ref,budget,sink=None,deadline=None):
        assert delivery.validate_url(ref['download_url'])==CHAT['download_url']
        assert len(CHAT_DATA)<=budget
        if sink:sink(CHAT_DATA)
        return len(CHAT_DATA),hashlib.sha256(CHAT_DATA).hexdigest()
    creds=lambda:('sender@example.invalid','synthetic-only')
    probe=lambda:{'authenticated':True,'advertised_size_bytes':100000}
    monkeypatch.setattr(unified,'prepare',partial(unified.prepare,reader=read,chat_fetch=fetch,limit_probe=probe,credentials=creds))
    monkeypatch.setattr(large,'prepare',partial(large.prepare,fetch=fetch,limit_probe=probe,credentials=creds))
    def combined(ref,budget,sink=None,deadline=None):
        return unified.stream_wp(ref,budget,sink,deadline,read) if ref['download_url']==unified.INTERNAL else fetch(ref,budget,sink,deadline)
    monkeypatch.setattr(large,'build_wire',lambda rec,sender,stream,fetcher:unified.BASE_BUILD(rec,sender,stream,combined))
    def simulate(sender,password,recipients,stream,size):
        data=stream.read();assert len(data)==size
        smtp.append((recipients,data))
        return 'accepted_by_smtp',0
    def archive(stream,size,bcc):
        stream.seek(0);copies.append(stream.read());return 'saved_to_sent'
    monkeypatch.setattr(delivery,'smtp_transport',simulate)
    # The outer archive context wrapper still controls invocation of this test transport.
    monkeypatch.setattr(sent,'archive',archive)
    # archive_accepted has a captured default, supply the synthetic archive explicitly.
    original_archive=sent.archive_accepted
    monkeypatch.setattr(sent,'archive_accepted',lambda stream,size,state:original_archive(stream,size,state,archive))
    monkeypatch.setattr(large,'redeem',partial(delivery.redeem,delivery=partial(delivery.send_once,fetch=fetch,transport=simulate,credentials=creds)))
    monkeypatch.setattr(delivery.smtplib,'SMTP_SSL',lambda *a,**k:pytest.fail('Unexpected real SMTP'))
    return records,smtp,copies,clock

async def rpc(client,name,args):
    r=await client.post('/mcp-mail',headers={'authorization':'Bearer synthetic-fixture'},json={'jsonrpc':'2.0','id':1,'method':'tools/call','params':{'name':name,'arguments':args}})
    assert r.status_code==200
    return json.loads(r.json()['result']['content'][0]['text'])

async def prepare(client,mode):
    args={'to':['receiver@example.invalid'],'subject':'Offline RC7','body':'Synthetic only','files':[CHAT] if mode!='wp' else []}
    if mode!='chat':args['attachments']=[WP]
    r=await rpc(client,'prepare_send_with_files',args)
    assert r['status']=='awaiting_owner_approval',r
    assert r['message_sent'] is False
    return r

async def proof(client):
    r=await client.get(large.PATH,headers={'sec-fetch-user':'?1','sec-fetch-mode':'navigate','sec-fetch-dest':'document'})
    p=re.search(r"const proof='([A-Za-z0-9_-]{43})'",r.text)
    assert p,r.text[:300]
    return p.group(1)

async def redeem(client,token,p,headers=None):
    return await client.post(large.PATH,data={'sealed':token,'proof':p},headers={'origin':auth.BASE,'sec-fetch-site':'same-origin'} if headers is None else headers)

@pytest.mark.parametrize('mode',['wp','chat','mixed'])
def test_full_route_delivery_and_replay(world,mode):
    records,smtp,copies,clock=world
    async def run():
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app.app),base_url=auth.BASE,cookies={browser.COOKIE:COOKIE}) as c:
            draft=await prepare(c,mode);token=urlsplit(draft['direct_send_url']).fragment
            assert not smtp and not copies
            p=await proof(c);assert not smtp
            result=await redeem(c,token,p);assert result.status_code==200,result.text
            assert result.json()['status']=='accepted_by_smtp'
            assert len(smtp)==len(copies)==1
            expected=([WP_DATA] if mode!='chat' else [])+([CHAT_DATA] if mode!='wp' else [])
            assert smtp[0][0]==['receiver@example.invalid']
            assert [x.get_payload(decode=True) for x in BytesParser(policy=policy.default).parsebytes(smtp[0][1]).iter_attachments()]==expected
            assert copies[0]==smtp[0][1]
            status=await rpc(c,'file_send_status',{'confirmation_token':draft['confirmation_token']})
            assert status['message_sent'] is True and status['sent_copy_status']=='saved_to_sent',status
            assert (await redeem(c,token,p)).status_code==410
            assert len(smtp)==len(copies)==1
    asyncio.run(run())

@pytest.mark.parametrize('case,expected',[('signature',403),('sealed',403),('expired',410),('wrong_origin',403),('missing_metadata',403),('wrong_session',403),('missing_proof',400),('unknown_proof',403),('owner_rotated',403)])
def test_rejections_before_transport(world,monkeypatch,case,expected):
    records,smtp,copies,clock=world
    async def run():
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app.app),base_url=auth.BASE,cookies={browser.COOKIE:COOKIE}) as c:
            draft=await prepare(c,'mixed');token=urlsplit(draft['direct_send_url']).fragment
            p=await proof(c);headers={'origin':auth.BASE,'sec-fetch-site':'same-origin'}
            if case=='signature':token=token[:-1]+('0' if token[-1]!='0' else '1')
            if case=='sealed':token=token[:20]+('A' if token[20]!='A' else 'B')+token[21:]
            if case=='expired':
                # Advance both the simulated Redis and the real token time checks.
                clock[0]+=301;monkeypatch.setattr(time,'time',lambda:clock[0])
            if case=='wrong_origin':headers['origin']='https://foreign.example.invalid'
            if case=='missing_metadata':headers.pop('sec-fetch-site')
            if case=='wrong_session':c.cookies.clear()
            if case=='missing_proof':p='bad'
            if case=='unknown_proof':p='b'*43
            if case=='owner_rotated':monkeypatch.setattr(auth,'owner_version',lambda:'rotated-fixture')
            result=await redeem(c,token,p,headers);assert result.status_code==expected,result.text
            assert not smtp and not copies
    asyncio.run(run())

@pytest.mark.parametrize('headers',[{}, {'sec-fetch-user':'?1','sec-fetch-mode':'navigate','sec-fetch-dest':'document','sec-purpose':'prefetch'}])
def test_no_navigation_proof_on_passive_get(world,headers):
    records,smtp,copies,clock=world
    async def run():
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app.app),base_url=auth.BASE,cookies={browser.COOKIE:COOKIE}) as c:
            r=await c.get(large.PATH,headers=headers)
            assert r.status_code==200 and "const proof=''" in r.text and not smtp and not copies
    asyncio.run(run())
