"""Synthetic end-to-end MIME and strict-host regression; no network or SMTP."""
import asyncio
import base64
import hashlib
import io
import json
from contextlib import contextmanager
from email import policy
from email.message import EmailMessage
from email.parser import BytesParser
from unittest.mock import patch
import httpx
import pytest
from fastapi import HTTPException
import app
import mail_oauth_v05 as auth
import mail_v04_core as core
import release_070 as delivery
import unified_send as unified

PASSWORD = 'rc6-fixture-only'  # Public synthetic fixture password, not a credential.
PAYLOAD = b'RC6 synthetic fixture only. No private data.\n'
ZIP = base64.b64decode('UEsDBAoACQAAAOGxhF1w+UgLOQAAAC0AAAAPAAAAcmM2LWZpeHR1cmUudHh0LlnX8pYxx6QO/ZdaRnJPt8/iKF+h7DMSM+l4Uxv7i9sJi+UhdzX1rXhaSRaKOJMGLOEGoddntAItUEsHCHD5SAs5AAAALQAAAFBLAQIeAwoACQAAAOGxhF1w+UgLOQAAAC0AAAAPAAAAAAAAAAEAAACkgQAAAAByYzYtZml4dHVyZS50eHRQSwUGAAAAAAEAAQA9AAAAdgAAAAAA')  # Traditional ZipCrypto fixture; AES ZIP tests are separate.
REF = {'folder':'INBOX','uid':'17','expected_uidvalidity':'42'}

@pytest.fixture
def encrypted_mime(monkeypatch):
    from pypdf import PdfWriter
    out = io.BytesIO(); writer = PdfWriter(); writer.add_blank_page(width=100,height=100)
    writer.encrypt(PASSWORD,algorithm='AES-256'); writer.write(out)
    pdf = out.getvalue()
    msg=EmailMessage();msg['From']='sender@example.invalid';msg['To']='recipient@example.invalid';msg['Subject']='Synthetic encrypted fixture';msg.set_content('Synthetic only')
    msg.add_attachment(pdf,maintype='application',subtype='pdf',filename='rc6-encrypted.pdf')
    msg.add_attachment(ZIP,maintype='application',subtype='zip',filename='rc6-encrypted.zip')
    wire=msg.as_bytes(policy=policy.SMTP);calls=[]
    class FixtureIMAP:
        def response(self,name):assert name=='UIDVALIDITY';return name,[b'42']
        def uid(self,cmd,uid,query):
            assert cmd=='FETCH' and uid=='17';calls.append(query)
            if query=='(RFC822.SIZE)':return 'OK',[f'1 (RFC822.SIZE {len(wire)})'.encode()]
            assert 'BODY.PEEK' in query
            return 'OK',[(b'1 (BODY[]',wire),b')']
    @contextmanager
    def mailbox(folder='INBOX',select=True):
        assert folder=='INBOX';yield FixtureIMAP()
    monkeypatch.setattr(app,'mailbox',mailbox)
    monkeypatch.setenv('WP_BRIDGE_TOKEN','synthetic-test-only-bridge-token-not-production')
    return pdf,calls

async def rpc(name,args):
    with patch.object(auth,'check_token',return_value={'synthetic':True}):
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app.app),base_url=auth.BASE) as client:
            r=await client.post('/mcp-mail',json={'jsonrpc':'2.0','id':1,'method':'tools/call','params':{'name':name,'arguments':args}})
    assert r.status_code==200
    result=r.json()['result'];return result,json.loads(result['content'][0]['text'])

@pytest.mark.parametrize('index,password,expected',[(0,None,'password_required'),(0,'wrong','password_invalid'),(0,PASSWORD,'no_text_layer_ocr_required'),(1,None,'password_required'),(1,'wrong','password_invalid'),(1,PASSWORD,'ok')])
def test_encrypted_mime_through_mcp(encrypted_mime,index,password,expected):
    pdf,calls=encrypted_mime
    args={**REF,'index':index}
    if index==1:args['member_index']=0
    if password is not None:args['password']=password
    result,data=asyncio.run(rpc('read_attachment',args))
    assert data.get('status')==expected, data
    assert PASSWORD not in json.dumps(result) and 'data_base64' not in json.dumps(result)
    if password==PASSWORD:
        assert not result.get('isError')
        assert data['sha256']==hashlib.sha256(pdf if index==0 else PAYLOAD).hexdigest()
    else:assert data.get('password_field')=='password' and 'sha256' not in data
    assert calls and all('BODY.PEEK' in x or x=='(RFC822.SIZE)' for x in calls)

def test_encrypted_archive_list_through_mcp(encrypted_mime):
    result,data=asyncio.run(rpc('list_archive',{**REF,'index':1}))
    assert not result.get('isError') and data['members']==[{'index':0,'filename':'rc6-fixture.txt','size_bytes':len(PAYLOAD),'encrypted':True,'directory':False}]

@pytest.mark.parametrize('mixed',[False,True])
@pytest.mark.parametrize('changed',[False,True])
def test_strict_host_verified_mime(monkeypatch,mixed,changed):
    monkeypatch.setenv('WP_CHAT_FILE_STRICT_HOSTS','true')
    wp={**REF,'index':0}; chat={'file_id':'file_fixture','download_url':'https://files.oaiusercontent.com/fixture','file_name':'fixture.txt','mime_type':'text/plain'}
    value={'to':['recipient@example.invalid'],'subject':'Fixture','body':'Synthetic only','attachments':[wp] if mixed else [],'files':[chat]}
    draft,refs,files=unified.validate_inputs(value);nonce=auth.token();sender='sender@example.invalid'
    data=[PAYLOAD];calls=[]
    def respond(request):
        assert request.url.host=='files.oaiusercontent.com' and request.method=='GET';calls.append(request.method)
        return httpx.Response(200,headers={'Content-Length':str(len(data[0]))},stream=httpx.ByteStream(data[0]))
    def reader(ref):return 'wp.txt','text/plain',b'WP synthetic fixture'
    with httpx.Client(transport=httpx.MockTransport(respond),follow_redirects=False,trust_env=False) as client:
        def fetch(ref,budget,sink=None,deadline=None):return delivery.secure_stream(ref,budget,sink,client=client,deadline=deadline)
        items=unified.build_manifest(draft,refs,files,nonce,sender,100000,reader,fetch)
        record={'draft':draft,'files':items,'nonce':nonce,'wire_cap':100000}
        if changed:data[0]=b'X'*len(PAYLOAD)
        out=io.BytesIO()
        def combined(ref,budget,sink=None,deadline=None):return unified.stream_wp(ref,budget,sink,deadline,reader) if ref['download_url']==unified.INTERNAL else fetch(ref,budget,sink,deadline)
        if changed:
            with pytest.raises(HTTPException) as e:unified.BASE_BUILD(record,sender,out,combined)
            assert e.value.status_code==409
        else:
            recipients,size=unified.BASE_BUILD(record,sender,out,combined)
            parts=list(BytesParser(policy=policy.default).parsebytes(out.getvalue()).iter_attachments())
            assert [x.get_payload(decode=True) for x in parts]==([b'WP synthetic fixture'] if mixed else [])+[PAYLOAD]
            assert size==len(out.getvalue()) and recipients==['recipient@example.invalid']
        assert calls==['GET','GET']

def test_strict_host_rejected_before_fetch(monkeypatch):
    monkeypatch.setenv('WP_CHAT_FILE_STRICT_HOSTS','true')
    with httpx.Client(transport=httpx.MockTransport(lambda request:pytest.fail('Unapproved host was fetched'))) as client:
        with pytest.raises(HTTPException) as e:delivery.secure_stream({'download_url':'https://other.oaiusercontent.com/fixture'},100,client=client)
        assert e.value.status_code==422
