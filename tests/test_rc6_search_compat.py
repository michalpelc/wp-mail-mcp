"""Frozen 17-tool ChatGPT adapter, with synthetic fixtures only."""
import asyncio
import json
from unittest.mock import patch
import httpx
import pytest
from fastapi import HTTPException
import app
import smart_search as ss
import release_candidate as rc

FOLDER='INBOX'; SENT='f_U2VudA'; UV='42'

def query(prefix,payload,**kwargs):
    return {'field':'text','query':prefix+json.dumps(payload,separators=(',',':'),ensure_ascii=False),**kwargs}

def row(uid,mid,subject,refs=(),folder=FOLDER):
    return {'uid':uid,'uidvalidity':UV,'folder':folder,'message-id':mid,'subject':subject,'from':'BMW <test@example.invalid>','to':'owner@example.invalid','cc':'','bcc':'','date':'','in_reply_to':list(refs),'references':list(refs),'dedup_key':mid}

P=row('1','<parent@example.invalid>','Szkoda – Łódź'); C=row('2','<child@example.invalid>','Zmiana tematu',[P['message-id']]); X=row('3','<other@example.invalid>','Inny temat'); S=row('9','<sent@example.invalid>','Odpowiedź',[C['message-id']],SENT)

async def call(client,name,args):
    r=await client.post('/mcp-mail',json={'jsonrpc':'2.0','id':1,'method':'tools/call','params':{'name':name,'arguments':args}})
    if r.status_code!=200:return r.status_code,None
    result=r.json()['result'];return r.status_code,json.loads(result['content'][0]['text'])

@pytest.fixture
def fixtures(monkeypatch):
    monkeypatch.setenv('WP_SEND_SIGNING_KEY','synthetic-test-signing-key-only-123456789')
    async def rpc(endpoint,request,name,args):
        assert name=='list_folders'
        return {'folders':[{'id':FOLDER,'name':'INBOX'},{'id':SENT,'name':'Sent'}]}
    def scan(norm,folder,name,before=None,expected=None):
        if expected not in (None,UV):raise HTTPException(409,'UIDVALIDITY changed')
        records=([X,C,P] if folder==FOLDER else [S]);records=[r for r in records if before is None or int(r['uid'])<int(before)]
        selected=records[:norm['scan_limit']]
        return {'records':selected,'errors':[],'uidvalidity':UV,'scanned':len(selected),'next_before_uid':selected[-1]['uid'] if len(records)>len(selected) else None}
    def seed(folder,name,uv,uid):
        if uv!=UV:raise HTTPException(409,'UIDVALIDITY changed')
        return next(r for r in [X,C,P,S] if r['folder']==folder and r['uid']==uid)
    def request_page(norm,folder,before,expected,thread=False):
        return ss.scan(norm,folder,folder,before,expected), (ss.seed_header(norm['folder'],norm['folder'],norm['expected_uidvalidity'],norm['uid']) if thread else None)
    monkeypatch.setattr(ss,'request_page',request_page);monkeypatch.setattr(ss,'rpc_call',rpc);monkeypatch.setattr(ss,'scan',scan);monkeypatch.setattr(ss,'seed_header',seed);monkeypatch.setattr(ss.auth,'owner_version',lambda:'synthetic-owner')


def test_compat_via_actual_mcp_route_pagination(fixtures):
    async def run():
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app.app),base_url=rc.auth.BASE) as client:
            args=query('wp:smart:',{'criteria':[{'field':'from','query':'bmw'},{'field':'subject','query':'ŁÓDŹ'}]},limit=1)
            status,_=await call(client,'search_messages',args);assert status==401
            with patch.object(rc.auth,'check_token',return_value={'synthetic':True}):
                results=[]
                for i in range(3):
                    status,res=await call(client,'search_messages',args)
                    assert status==200 and res['compatibility_mode']=='smart_search_messages' and res['uidvalidity']==UV
                    results.extend(res['messages'])
                    if i<2:
                        assert not res['search_complete'] and res['next_before_uid'] is not None
                        args.update(before_uid=res['next_before_uid'],expected_uidvalidity=res['uidvalidity'])
                    else:assert res['search_complete'] and res['next_before_uid'] is None
                assert [r['uid'] for r in results]==['1']
    asyncio.run(run())


def test_thread_changed_subject_and_cross_folder(fixtures):
    async def run():
        with patch.object(rc.auth,'check_token',return_value={'synthetic':True}):
            async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app.app),base_url=rc.auth.BASE) as client:
                seed={'folder':FOLDER,'uid':'2','expected_uidvalidity':UV}
                _,r=await call(client,'search_messages',query('wp:thread:',seed,folder=FOLDER,limit=10))
                assert r['compatibility_mode']=='read_thread' and r['search_complete'] and {x['uid'] for x in r['messages']}=={'1','2'}
                _,r=await call(client,'search_messages',query('wp:thread:',seed,folder=SENT,limit=10))
                assert r['search_complete'] and [x['uid'] for x in r['messages']]==['9']
                _,r=await call(client,'read_thread',{'scope':'selected','folders':[FOLDER],**seed})
                assert r['complete'] and {x['uid'] for x in r['messages']}=={'1','2'}
    asyncio.run(run())

@pytest.mark.parametrize('bad',[{'before_uid':2},{'limit':True},{'limit':51},{'expected_uidvalidity':'0'},{'before_uid':True,'expected_uidvalidity':UV},{'unexpected':'x'},{'folder':'../x'},{'since':'2026-99-99'}])
def test_invalid_outer_arguments(bad):
    with pytest.raises(HTTPException) as e:ss.compat_params(query('wp:smart:',{},**bad),'wp:smart:')
    assert e.value.status_code==422

@pytest.mark.parametrize('raw',['wp:smart:{','wp:smart:{"match":"all","match":"any"}','wp:smart:{"scope":"all"}','wp:smart:[]','wp:smart:{"criteria":[{"field":"shell","query":"x"}]}','wp:smart:{"criteria":[{"field":"subject","query":"'+('x'*250)+'"}]}','wp:thread:{}','wp:thread:{"folder":"INBOX","uid":"0","expected_uidvalidity":"42"}'])
def test_invalid_payload(raw):
    args={'field':'text','query':raw}
    with pytest.raises(HTTPException) as e:ss.compat_params(args,ss.compat_mode(args))
    assert e.value.status_code==422

@pytest.mark.parametrize('args',[{'query':'BMW'},{'field':'subject','query':'wp:smart:{}'},{'field':'text','query':'prefix wp:smart:{}'},{'field':'text','query':'wp:other:{}'}])
def test_legacy_not_intercepted(args):assert ss.compat_mode(args) is None


def test_scan_error_not_complete(fixtures):
    def fail(*args):raise HTTPException(503,'synthetic failure')
    with patch.object(ss,'scan',fail):
        r=asyncio.run(ss.compat_search(query('wp:smart:',{}),'wp:smart:',None,None))
    assert not r['search_complete'] and r['retry_same_page'] and r['next_before_uid'] is None


def test_uidvalidity_mismatch(fixtures):
    with pytest.raises(HTTPException) as e:asyncio.run(ss.compat_search(query('wp:smart:',{},expected_uidvalidity='43'),'wp:smart:',None,None))
    assert e.value.status_code==409


def test_full_text_bound(fixtures):
    _,n,_,_,_,_=ss.compat_params(query('wp:smart:',{'criteria':[{'field':'attachment_name','query':'.pdf'}]},limit=50),'wp:smart:')
    assert n['scan_limit']==10


def test_native_and_compat_smart_search_parity(fixtures):
    async def run():
        with patch.object(rc.auth,'check_token',return_value={'synthetic':True}):
            async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app.app),base_url=rc.auth.BASE) as client:
                payload={'criteria':[{'field':'subject','query':'ŁÓDŹ'},{'field':'subject','query':'tematu'}],'match':'any'}
                _,a=await call(client,'smart_search_messages',{'scope':'selected','folders':[FOLDER],**payload})
                _,b=await call(client,'search_messages',query('wp:smart:',payload,limit=50))
                assert a['complete'] and b['search_complete'] and a['messages']==b['messages'] and a['scanned_total']==b['scanned_total']
    asyncio.run(run())


def test_compat_attachment_name_uses_existing_reader(fixtures):
    async def rpc(endpoint,request,name,args):
        if name=='list_folders':return {'folders':[{'id':FOLDER,'name':'INBOX'}]}
        assert name=='read_messages' and args['expected_uidvalidity']==UV
        return {'messages':[{'uid':uid,'attachments':[{'filename':'Decyzja.PDF'}] if uid=='2' else []} for uid in args['uids']]}
    with patch.object(ss,'rpc_call',rpc):
        r=asyncio.run(ss.compat_search(query('wp:smart:',{'criteria':[{'field':'attachment_name','query':'.pdf'}]}),'wp:smart:',None,None))
    assert r['search_complete'] and [x['uid'] for x in r['messages']]==['2']


def test_truncated_body_is_not_silently_excluded(fixtures):
    async def rpc(endpoint,request,name,args):
        if name=='list_folders':return {'folders':[{'id':FOLDER,'name':'INBOX'}]}
        return {'messages':[{'uid':uid,'body':'partial','body_truncated':True} for uid in args['uids']]}
    with patch.object(ss,'rpc_call',rpc):
        r=asyncio.run(ss.compat_search(query('wp:smart:',{'criteria':[{'field':'body','query':'missing'}]}),'wp:smart:',None,None))
    assert not r['search_complete'] and r['errors_total']==3 and not r['messages']


def test_compat_tools_list_retains_19_names_and_existing_schema(fixtures):
    from pathlib import Path
    original=json.loads((Path(__file__).resolve().parents[1]/'docs'/'TOOLS.json').read_text())
    before=next(t for t in original if t['name']=='search_messages')
    async def run():
        with patch.object(rc.auth,'check_token',return_value={'synthetic':True}):
            async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app.app),base_url=rc.auth.BASE) as client:
                r=await client.post('/mcp-mail',json={'jsonrpc':'2.0','id':1,'method':'tools/list','params':{}})
                catalog=r.json()['result']['tools'];after=next(t for t in catalog if t['name']=='search_messages')
                assert len(catalog)==19 and after['inputSchema']==before['inputSchema']
                assert after['annotations']==before['annotations'] and 'wp:smart:' in after['description']
    asyncio.run(run())


def test_single_connection_for_selected_thread(monkeypatch):
    """Use actual scan/seed implementation with an instrumented IMAP fixture."""
    calls=[]
    raw={"1":b"Message-ID: <parent@example.invalid>\r\nSubject: First\r\n\r\n", "9":b"Message-ID: <sent@example.invalid>\r\nIn-Reply-To: <parent@example.invalid>\r\nSubject: Reply\r\n\r\n"}
    class Fake:
        def select(self,name,readonly=False):
            assert readonly
            calls.append(('select',name)); return 'OK',[b'1']
        def response(self,name):return name,[b'42']
        def uid(self,cmd,*args):
            calls.append((cmd,args[0]))
            if cmd=='SEARCH':return 'OK',[b'9']
            assert cmd=='FETCH' and 'BODY.PEEK' in args[1]
            return 'OK',[(f'1 (UID {u} BODY[HEADER.FIELDS]'.encode(),raw[u]) for u in args[0].split(',')]
        def logout(self):calls.append(('logout',))
        def list(self):raise AssertionError('LIST must not be required for a selected folder')
    def connect():calls.append(('connect',));return Fake()
    monkeypatch.setattr(ss,'connect',connect)
    norm=ss.normalize({'scope':'selected','folders':[SENT],'folder':FOLDER,'uid':'1','expected_uidvalidity':UV},True)
    p,seed=ss.request_page(norm,SENT,None,None,True)
    assert seed['uid']=='1' and [r['uid'] for r in p['records']]==['9']
    assert calls.count(('connect',))==calls.count(('logout',))==1
    assert ('select','"INBOX"') in calls and ('select','"Sent"') in calls


def test_selected_search_no_folder_listing(fixtures):
    async def forbidden(*args):raise AssertionError('unneeded LIST')
    with patch.object(ss,'rpc_call',forbidden):
        r=asyncio.run(ss.compat_search(query('wp:smart:',{'criteria':[{'field':'subject','query':'Łódź'}]}),'wp:smart:',None,None))
    assert r['search_complete'] and [x['uid'] for x in r['messages']]==['1']


def test_wire_name_preserves_imap_encoding():
    raw=b'&AVs-wiadomosci'
    assert ss.folder_wire_name(app.folder_id(raw))==raw.decode('ascii')


def test_noncanonical_folder_rejected():
    with pytest.raises(HTTPException):ss.folder_wire_name('f_SU5CT1g')


def test_connection_closed_on_seed_error(monkeypatch):
    calls=[]
    class Fake:
        def select(self,name,readonly=False):assert readonly; return 'OK',[]
        def response(self,name):return name,[b'43']
        def logout(self):calls.append('closed')
    monkeypatch.setattr(ss,'connect',Fake)
    norm=ss.normalize({'scope':'selected','folders':[SENT],'folder':FOLDER,'uid':'1','expected_uidvalidity':UV},True)
    with pytest.raises(HTTPException) as e:ss.request_page(norm,SENT,None,None,True)
    assert e.value.status_code==409 and calls==['closed']


@pytest.mark.parametrize('status',[401,403,409,422,429,502,503])
def test_internal_rpc_preserves_structured_status(status):
    from fastapi import Request
    from fastapi.responses import JSONResponse
    async def endpoint(_):return JSONResponse({'result':{'isError':True,'content':[{'type':'text','text':json.dumps({'status':'backend_error','http_status':status,'message':'never expose private text'})}]}})
    request=Request({'type':'http','method':'POST','path':'/mcp-mail','headers':[]})
    with pytest.raises(HTTPException) as e:asyncio.run(ss.rpc_call(endpoint,request,'list_folders',{}))
    assert e.value.status_code==status and 'private text' not in e.value.detail


def test_read_throttling_does_not_become_retryable_failure(fixtures):
    def throttled(*args):raise HTTPException(429,'synthetic limit')
    with patch.object(ss,'request_page',throttled),pytest.raises(HTTPException) as e:
        asyncio.run(ss.compat_search(query('wp:smart:',{}),'wp:smart:',None,None))
    assert e.value.status_code==429
