"""Regression of exact regional config and native mixed MCP approval, no network.

The native schema is tested here; this does not assert that a frozen ChatGPT
catalog exposes the optional WP references or that a live message was sent.
"""
import asyncio
import hashlib
import io
import json
from functools import partial
from email import policy
from email.parser import BytesParser
from urllib.parse import urlsplit

import httpx
import pytest
from fastapi import HTTPException
import app
import attachment_release as hosts
import chat_file_send as legacy
import large_attachment_send as large
import mail_oauth_v05 as auth
import release_070 as delivery
import unified_send as unified

REGION = 'oaisdmntprdenmarkeast.blob.core.windows.net'
OTHER = 'oaisdmntpritalynorth.blob.core.windows.net'
QUERY = '?sp=r&sr=b&se=2099-01-01&sig=synthetic'

def url(host):
    return 'https://' + host + '/fixture/file' + QUERY


def test_exact_region_configuration(monkeypatch):
    monkeypatch.setenv('WP_CHAT_FILE_STRICT_HOSTS', 'true')
    with pytest.raises(HTTPException) as exc:
        delivery.validate_url(url(REGION))
    assert exc.value.status_code == 422
    monkeypatch.setenv('WP_CHAT_FILE_AZURE_HOSTS', REGION)
    assert delivery.strict_file_hosts()
    assert delivery.validate_url(url(REGION)) == url(REGION)
    for existing in hosts.BASE_HOSTS:
        assert delivery.validate_url(url(existing)) == url(existing)
    with pytest.raises(HTTPException) as exc:
        delivery.validate_url(url(OTHER))
    assert exc.value.status_code == 422


@pytest.mark.parametrize('bad', [
    'http://' + REGION + '/fixture/file' + QUERY,
    'https://' + REGION + '.example.invalid/fixture/file' + QUERY,
    'https://' + REGION + '/fixture/file?sp=rw&sr=b&se=2099-01-01&sig=synthetic',
    'https://' + REGION + '/fixture/file?sp=r&sr=c&se=2099-01-01&sig=synthetic',
    'https://' + REGION + '/fixture/file?sp=r&sr=b&se=2099-01-01',
    'https://' + REGION + '/fixture/file' + QUERY + '&sig=duplicate',
])
def test_added_region_does_not_weaken_url_policy(monkeypatch, bad):
    monkeypatch.setenv('WP_CHAT_FILE_STRICT_HOSTS', 'true')
    monkeypatch.setenv('WP_CHAT_FILE_AZURE_HOSTS', REGION)
    with pytest.raises(HTTPException) as exc:
        delivery.validate_url(bad)
    assert exc.value.status_code == 422


def test_region_wildcard_not_loaded(monkeypatch):
    monkeypatch.setenv('WP_CHAT_FILE_STRICT_HOSTS', 'true')
    monkeypatch.setenv('WP_CHAT_FILE_AZURE_HOSTS', '*.blob.core.windows.net,oaisdmntpr*.blob.core.windows.net')
    assert hosts.allowed_hosts() == hosts.BASE_HOSTS
    with pytest.raises(HTTPException):
        delivery.validate_url(url(REGION))


def test_native_mixed_mcp_preparation_and_claim(monkeypatch):
    monkeypatch.setenv('WP_OWNER_APPROVED_SEND_ENABLED', 'true')
    monkeypatch.setenv('WP_SEND_SIGNING_KEY', 'synthetic-only-' + 'k' * 40)
    monkeypatch.setenv('WP_CHAT_FILE_STRICT_HOSTS', 'true')
    monkeypatch.setenv('WP_CHAT_FILE_AZURE_HOSTS', REGION)
    owner = 'synthetic-owner-only'
    store = {}
    def put(kind, key, value, ttl):
        store[(kind, key)] = value
    def get(kind, key, consume=False):
        return store.pop((kind, key), None) if consume else store.get((kind, key))
    monkeypatch.setattr(auth, 'owner_version', lambda: owner)
    monkeypatch.setattr(auth, 'rate', lambda *args: True)
    monkeypatch.setattr(auth, 'put', put)
    monkeypatch.setattr(auth, 'get', get)
    monkeypatch.setattr(auth, 'redis', lambda *args: pytest.fail('unexpected real Redis call'))
    ref = {'folder':'INBOX','uid':'17','expected_uidvalidity':'42','index':0}
    chat = {'file_id':'file_fixture','file_name':'chat.txt','mime_type':'text/plain','download_url':url(REGION)}
    wp_bytes, chat_bytes = b'synthetic wp', b'synthetic chat'
    def read(r):
        assert r == ref
        return 'wp.txt', 'text/plain', wp_bytes
    def fetch(r, budget, sink=None, deadline=None):
        assert delivery.validate_url(r['download_url']) == url(REGION)
        assert budget >= len(chat_bytes)
        if sink: sink(chat_bytes)
        return len(chat_bytes), hashlib.sha256(chat_bytes).hexdigest()
    credentials = lambda: ('sender@example.invalid', 'synthetic-only')
    monkeypatch.setattr(unified, 'prepare', partial(unified.prepare, reader=read, chat_fetch=fetch, limit_probe=lambda: {'authenticated':True,'advertised_size_bytes':100000}, credentials=credentials))
    def no_smtp(*args, **kwargs):
        pytest.fail('SMTP must not be opened during preparation')
    monkeypatch.setattr(delivery.smtplib, 'SMTP_SSL', no_smtp)
    args = {'to':['recipient@example.invalid'],'subject':'Mixed fixture','body':'Synthetic only','attachments':[ref],'files':[chat]}
    request = {'jsonrpc':'2.0','id':1,'method':'tools/call','params':{'name':'prepare_send_with_files','arguments':args}}
    async def prepare():
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app.app),base_url=auth.BASE) as client:
            monkeypatch.setattr(auth, 'check_token', lambda req: None)
            assert (await client.post('/mcp-mail',json=request)).status_code == 401
            assert not store
            monkeypatch.setattr(auth, 'check_token', lambda req: {'synthetic':True})
            response=await client.post('/mcp-mail',json=request)
            result=response.json()['result']
            assert not result.get('isError'), result
            return json.loads(result['content'][0]['text'])
    preview = asyncio.run(prepare())
    assert preview['status']=='awaiting_owner_approval' and preview['message_sent'] is False
    assert [a['source'] for a in preview['preview']['chat_attachments']]==['wp','chatgpt']
    assert len(store)==1
    signed=urlsplit(preview['direct_send_url']).fragment
    record=unified.unseal(signed)
    assert [a['sha256'] for a in record['files']]==[hashlib.sha256(x).hexdigest() for x in (wp_bytes,chat_bytes)]
    assert large.pending(record)==store[(legacy.PENDING,auth.sha(record['nonce']))]
    def combined(r,budget,sink=None,deadline=None):
        return unified.stream_wp(r,budget,sink,deadline,read) if r['download_url']==unified.INTERNAL else fetch(r,budget,sink,deadline)
    out=io.BytesIO()
    recipients,size=unified.BASE_BUILD(record,credentials()[0],out,combined)
    assert recipients==args['to'] and size==len(out.getvalue())
    assert [a.get_payload(decode=True) for a in BytesParser(policy=policy.default).parsebytes(out.getvalue()).iter_attachments()]==[wp_bytes,chat_bytes]
    # Exercise the actual delivery claim with a synthetic transport. The
    # owner approval route itself is covered by separate boundary tests.
    # No live SMTP, Redis, IMAP, or external HTTP is used in this fixture.
    states, deliveries = [], []
    monkeypatch.setattr(large, 'build_wire', lambda rec,sender,stream,fetcher: unified.BASE_BUILD(rec,sender,stream,combined))
    monkeypatch.setattr(large, 'set_result', lambda rec,state,refused=None: states.append((state,refused)))
    def simulated_transport(sender,password,recipients,stream,size):
        wire=stream.read()
        assert len(wire)==size and recipients==args['to']
        assert [a.get_payload(decode=True) for a in BytesParser(policy=policy.default).parsebytes(wire).iter_attachments()]==[wp_bytes,chat_bytes]
        deliveries.append(size)
        return 'accepted_by_smtp',0
    assert delivery.send_once(record,fetch=fetch,transport=simulated_transport,credentials=credentials)=='accepted_by_smtp'
    assert len(deliveries)==1 and states==[('delivery_in_progress',None),('accepted_by_smtp',0)]
    assert not store
    with pytest.raises(HTTPException) as exc:
        delivery.send_once(record,fetch=fetch,transport=simulated_transport,credentials=credentials)
    assert exc.value.status_code==410 and len(deliveries)==1
