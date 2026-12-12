import asyncio
import hashlib
import json
import socket
import time
from unittest.mock import patch
from urllib.parse import urlencode

import httpcore
import httpx
import pytest
from fastapi import HTTPException, Request
import app
import mail_oauth_v05 as auth
import release_070 as network
import owner_send as sending
import chat_file_send as legacy
import large_attachment_send as large

URL='https://files.oaiusercontent.com/fixture?x=%2B&x=%2f'
REF={'download_url':URL,'file_id':'fixture','file_name':'test.txt','mime_type':'text/plain'}
OWNER='fixture-owner'
CID='wp_mail_'+'A'*43
GRANT='B'*43
VERIFIER='C'*43

def addresses(*ips):
    return [(socket.AF_INET6 if ':' in ip else socket.AF_INET,socket.SOCK_STREAM,6,'',(ip,443)) for ip in ips]

@pytest.mark.parametrize('bad',['127.0.0.1','10.0.0.1','169.254.169.254','100.64.0.1','224.0.0.1','::1','fc00::1','::ffff:8.8.8.8','2002:0808:0808::1','2001::1'])
def test_any_unsafe_dns_result_blocks_connection(bad):
    with pytest.raises(HTTPException) as exc:network.public_dns('fixture.invalid',lambda *a,**k:addresses('8.8.8.8',bad))
    assert exc.value.status_code==422

def test_empty_dns_rejected():
    with pytest.raises(HTTPException):network.public_dns('fixture.invalid',lambda *a,**k:[])

def test_single_resolution_and_tls_hostname():
    # Exercise HTTPX -> httpcore -> network backend; no real sockets or TLS keys.
    calls=[];data=b'fixture'
    class Stream:
        def start_tls(self,ssl_context,server_hostname,timeout=None):
            calls.append(('tls',server_hostname,ssl_context.check_hostname,ssl_context.verify_mode));return self
        def write(self,buf,timeout=None):calls.append(('write',buf))
        def read(self,max_bytes,timeout=None):
            if any(x[0]=='read' for x in calls):return b''
            calls.append(('read',));return b'HTTP/1.1 200 OK\r\nContent-Length: 7\r\nConnection: close\r\n\r\n'+data
        def close(self):pass
        def get_extra_info(self,name):return None
    def connect(self,host,port,**kwargs):calls.append(('connect',host,port));return Stream()
    with patch.object(socket,'getaddrinfo',return_value=addresses('8.8.8.8')) as resolve,patch('httpcore._backends.sync.SyncBackend.connect_tcp',connect):
        chunks=[];size,digest=network.secure_stream(REF,100,sink=chunks.append)
    assert resolve.call_count==1 and calls[0]==('connect','8.8.8.8',443)
    assert calls[1][0:3]==('tls','files.oaiusercontent.com',True) and calls[1][3]==2
    wire=b''.join(x[1] for x in calls if x[0]=='write')
    assert b'GET /fixture?x=%2B&x=%2f HTTP/1.1' in wire and b'host: files.oaiusercontent.com' in wire.lower()
    assert size==7 and digest==hashlib.sha256(data).hexdigest() and b''.join(chunks)==data

@pytest.mark.parametrize('ip',['8.8.8.8','2001:4860:4860::8888'])
def test_pinned_request_preserves_signed_query_and_sni(ip):
    seen=[]
    def respond(request):
        seen.append(request);return httpx.Response(200,content=b'x')
    with httpx.Client(transport=httpx.MockTransport(respond)) as c:
        pinned=network.PinnedFileClient(c,URL,ip)
        with pinned.stream('GET',URL) as r:assert r.read()==b'x'
    req=seen[0];assert req.url.host==ip and req.url.raw_path==b'/fixture?x=%2B&x=%2f'
    assert req.headers['host']=='files.oaiusercontent.com' and req.extensions['sni_hostname']=='files.oaiusercontent.com'

def test_pinned_client_rejects_changed_target():
    with httpx.Client(transport=httpx.MockTransport(lambda r:pytest.fail('Unexpected request'))) as c:
        with pytest.raises(HTTPException):network.PinnedFileClient(c,URL,'8.8.8.8').stream('GET',URL+'2')

@pytest.mark.parametrize('value',[None,42,'[1]','NaN','{"x":','null','"text"',b'\xff'])
def test_corrupt_storage_record_fails_closed(value):
    with patch.object(auth,'redis',return_value=value):assert auth.get('fixture','key') is None

def test_empty_record_is_valid():
    with patch.object(auth,'redis',return_value='{}'):assert auth.get('fixture','key')=={}

@pytest.mark.parametrize('a,b',[(None,None),(42,'42'),('x',42),('\ud800','\ud800')])
def test_comparison_does_not_coerce_or_raise(a,b):assert not auth.same(a,b)

def make_request(params):
    raw=urlencode(params).encode();received=False
    async def receive():
        nonlocal received
        if received:return {'type':'http.disconnect'}
        received=True;return {'type':'http.request','body':raw,'more_body':False}
    return Request({'type':'http','method':'POST','path':'/oauth/mail/token','headers':[(b'content-type',b'application/x-www-form-urlencoded')]},receive)

class Store:
    # In-memory Redis command model. EVAL emulates the intended atomic operation;
    # this test is not a real Redis/Lua server integration.
    def __init__(self):self.values={};self.calls=[];self.ttl={}
    def __call__(self,op,*args):
        self.calls.append(op)
        if op=='GET':return self.values.get(args[0])
        if op=='EVAL':
            script,n,source,access,refresh,client,expected,a,r,client_raw,client_ttl=args
            assert script==auth.ROTATE and n==4
            if self.values.get(client)!=client_raw:return -2
            if self.values.get(source)!=expected:return 0
            if access in self.values or refresh in self.values:return -1
            self.values.update({access:a,refresh:r});self.ttl.update({access:3600,refresh:604800,client:client_ttl});del self.values[source];return 1
        pytest.fail('Unexpected Redis command '+op)
    def put(self,kind,key,value):self.values[auth.storage(kind,auth.sha(key))]=json.dumps(value,separators=(',',':'))

@pytest.mark.parametrize('kind',['code','refresh'])
def test_oauth_grant_rotation_and_replay(kind):
    store=Store();store.put('client',CID,{'redirect':auth.CALLBACK})
    record={'client':CID,'owner':OWNER,'aud':auth.RESOURCE,'scope':auth.SCOPE,'iss':auth.ISSUER,'challenge':auth.b64sha(VERIFIER)}
    store.put(kind,GRANT,record)
    params={'client_id':CID,'grant_type':'authorization_code' if kind=='code' else 'refresh_token'}
    params.update({'code':GRANT,'code_verifier':VERIFIER,'redirect_uri':auth.CALLBACK} if kind=='code' else {'refresh_token':GRANT})
    with patch.object(auth,'redis',store),patch.object(auth,'owner_version',return_value=OWNER):
        first=asyncio.run(auth.token_exchange(make_request(params)));second=asyncio.run(auth.token_exchange(make_request(params)))
    assert first.status_code==200 and second.status_code==400
    result=json.loads(first.body); assert len(result['access_token'])==43 and len(result['refresh_token'])==43
    assert auth.storage(kind,auth.sha(GRANT)) not in store.values and store.calls.count('EVAL')==1
    assert sorted(store.ttl.values())==[3600,604800,2592000]

@pytest.mark.parametrize('field,bad',[('iss','other'),('aud','other'),('scope','mail.write'),('owner','other'),('client','other')])
def test_refresh_wrong_binding_not_consumed(field,bad):
    store=Store();store.put('client',CID,{'redirect':auth.CALLBACK});store.put('refresh',GRANT,{**{'client':CID,'owner':OWNER,'aud':auth.RESOURCE,'scope':auth.SCOPE,'iss':auth.ISSUER},field:bad})
    with patch.object(auth,'redis',store),patch.object(auth,'owner_version',return_value=OWNER):r=asyncio.run(auth.token_exchange(make_request({'client_id':CID,'grant_type':'refresh_token','refresh_token':GRANT})))
    assert r.status_code==400 and 'EVAL' not in store.calls and auth.storage('refresh',auth.sha(GRANT)) in store.values

def test_rotation_collision_preserves_old_grant():
    store=Store();store.put('client',CID,{'redirect':auth.CALLBACK});store.put('refresh',GRANT,{'x':1});store.put('access','D'*43,{'old':True});key=auth.storage('refresh',auth.sha(GRANT))
    with patch.object(auth,'redis',store),patch.object(auth,'token',side_effect=['D'*43,'E'*43]):r=auth.issue(CID,OWNER,'refresh',GRANT,store.values[key],store.values[auth.storage('client',auth.sha(CID))])
    assert r.status_code==503 and key in store.values and len(store.values)==3

@pytest.mark.parametrize('module,fn,record',[(sending,'pending_record',{'nonce':GRANT,'draft':{}}),(legacy,'pending',{'nonce':GRANT}),(large,'pending',{'nonce':GRANT})])
@pytest.mark.parametrize('bad',[float('nan'),float('inf'),True,'later'])
def test_malformed_pending_expiry_never_accepted(module,fn,record,bad):
    with patch.object(module,'fingerprint',return_value='digest'),patch.object(auth,'get',return_value={'owner':OWNER,'digest':'digest','exp':bad}),patch.object(auth,'owner_version',return_value=OWNER):
        with pytest.raises(HTTPException) as exc:getattr(module,fn)(record)
    assert exc.value.status_code==410

import mcp_oauth as redis_rest

@pytest.mark.parametrize('bad',['http://db.upstash.io','https://db.upstash.io:8443','https://db.upstash.io.evil.invalid','https://user@db.upstash.io','https://db.upstash.io/path','https://db.upstash.io/?x=1','https://db.upstash.io:bad','https://[broken'])
def test_invalid_redis_config_never_connects(bad):
    with patch.dict('os.environ',{'WP_MAIL_REDIS_KV_REST_API_URL':bad,'WP_MAIL_REDIS_KV_REST_API_TOKEN':'synthetic'}),patch.object(redis_rest,'build_opener') as opener:
        with pytest.raises(HTTPException) as e:redis_rest.redis('GET','fixture')
    assert e.value.status_code==503 and not opener.called

@pytest.mark.parametrize('raw',[b'[]',b'{}',b'{"error":"fixture"}',b'x'*8000001])
def test_bad_redis_response_rejected(raw):
    from unittest.mock import MagicMock
    opener=MagicMock();opener.open.return_value.__enter__.return_value.read.return_value=raw
    with patch.dict('os.environ',{'WP_MAIL_REDIS_KV_REST_API_URL':'https://db.upstash.io','WP_MAIL_REDIS_KV_REST_API_TOKEN':'synthetic'}),patch.object(redis_rest,'build_opener',return_value=opener):
        with pytest.raises(HTTPException) as e:redis_rest.redis('GET','fixture')
    assert e.value.status_code==503

def test_redis_uses_no_environment_proxy_and_bounded_read():
    from unittest.mock import MagicMock
    opener=MagicMock();response=opener.open.return_value.__enter__.return_value;response.read.return_value=b'{"result":"OK"}'
    with patch.dict('os.environ',{'WP_MAIL_REDIS_KV_REST_API_URL':'https://db.upstash.io','WP_MAIL_REDIS_KV_REST_API_TOKEN':'synthetic'}),patch.object(redis_rest,'build_opener',return_value=opener) as factory:
        assert redis_rest.redis('GET','fixture')=='OK'
    assert factory.call_args.args[0].proxies=={} and isinstance(factory.call_args.args[1],redis_rest.NoRedirect)
    response.read.assert_called_once_with(8000001)

@pytest.mark.parametrize('cert_host,accept',[('files.oaiusercontent.com',True),('wrong.example.invalid',False)])
def test_pinned_tls_real_local_certificate(tmp_path,cert_host,accept):
    # Real local TLS handshake with a synthetic CA/cert. No Internet traffic,
    # no production credentials. The loopback IP is injected only in this test.
    import datetime as dt
    import ssl
    import threading
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes,serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import NameOID
    from http.server import BaseHTTPRequestHandler,HTTPServer
    key=rsa.generate_private_key(public_exponent=65537,key_size=2048)
    subject=x509.Name([x509.NameAttribute(NameOID.COMMON_NAME,cert_host)])
    now=dt.datetime.now(dt.timezone.utc)
    cert=(x509.CertificateBuilder().subject_name(subject).issuer_name(subject).public_key(key.public_key()).serial_number(x509.random_serial_number()).not_valid_before(now-dt.timedelta(days=1)).not_valid_after(now+dt.timedelta(days=1)).add_extension(x509.SubjectAlternativeName([x509.DNSName(cert_host)]),critical=False).add_extension(x509.BasicConstraints(ca=True,path_length=None),critical=True).sign(key,hashes.SHA256()))
    crt=tmp_path/'fixture.crt';pem=tmp_path/'fixture.key';crt.write_bytes(cert.public_bytes(serialization.Encoding.PEM));pem.write_bytes(key.private_bytes(serialization.Encoding.PEM,serialization.PrivateFormat.TraditionalOpenSSL,serialization.NoEncryption()))
    observed=[]
    class Handler(BaseHTTPRequestHandler):
        def log_message(self,*a):pass
        def do_GET(self):
            observed.append(('host',self.headers['Host']));self.send_response(200);self.send_header('Content-Length','2');self.end_headers();self.wfile.write(b'ok')
    server=HTTPServer(('127.0.0.1',0),Handler)
    ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version=ssl.TLSVersion.TLSv1_2
    ctx.load_cert_chain(crt,pem)
    ctx.set_servername_callback(lambda sock,name,context:observed.append(('sni',name)))
    server.socket=ctx.wrap_socket(server.socket,server_side=True)
    thread=threading.Thread(target=server.serve_forever,daemon=True);thread.start()
    try:
        url=f'https://files.oaiusercontent.com:{server.server_port}/fixture'
        with httpx.Client(verify=ssl.create_default_context(cafile=str(crt)),trust_env=False,timeout=3) as client:
            pinned=network.PinnedFileClient(client,url,'127.0.0.1')
            if accept:
                with pinned.stream('GET',url) as r:assert r.read()==b'ok'
                assert ('host','files.oaiusercontent.com') in observed
            else:
                with pytest.raises(httpx.ConnectError):
                    with pinned.stream('GET',url):pass
        assert ('sni','files.oaiusercontent.com') in observed
    finally:server.shutdown();server.server_close();thread.join(timeout=3)

def test_concurrent_owner_approval_calls_smtp_once():
    import threading
    from concurrent.futures import ThreadPoolExecutor
    record={'nonce':GRANT,'draft':{}};current={'owner':OWNER,'digest':'digest','exp':int(time.time())+600}
    store={'pending':current};lock=threading.Lock();barrier=threading.Barrier(2);deliveries=[];states=[]
    def get(kind,key,consume=False):
        with lock:
            value=store.pop('pending',None) if consume else store.get('pending')
        if not consume:barrier.wait(timeout=3)
        return value
    def send(r):deliveries.append(r);return 0
    def attempt():
        try:return sending.send_once(record,send)
        except HTTPException as e:return e.status_code
    with patch.object(auth,'get',get),patch.object(auth,'owner_version',return_value=OWNER),patch.object(sending,'fingerprint',return_value='digest'),patch.object(sending,'set_result',side_effect=lambda r,state,*a:states.append(state)):
        with ThreadPoolExecutor(max_workers=2) as pool:out=list(pool.map(lambda _:attempt(),range(2)))
    assert len(deliveries)==1 and set(out)=={'accepted_by_smtp',410}
    assert states==['delivery_in_progress','accepted_by_smtp']

def test_storage_failure_before_smtp_fails_closed():
    record={'nonce':GRANT,'draft':{}};current={'owner':OWNER,'digest':'digest','exp':int(time.time())+600}
    with patch.object(auth,'get',return_value=current),patch.object(auth,'owner_version',return_value=OWNER),patch.object(sending,'fingerprint',return_value='digest'),patch.object(sending,'set_result',side_effect=HTTPException(503,'fixture')):
        with pytest.raises(HTTPException) as e:sending.send_once(record,lambda r:pytest.fail('Unexpected SMTP delivery'))
    assert e.value.status_code==503
