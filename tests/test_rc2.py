import asyncio
import json
from datetime import date
from pathlib import Path
import sys
from unittest.mock import patch
import pytest
from fastapi import HTTPException
from fastapi.responses import JSONResponse
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'src'))
import app
import release_candidate as rc
import release_readiness as rr

SCOPE={'type':'http','method':'POST','path':'/mcp-mail','headers':[]}

def run(coro):return asyncio.run(coro)

def query(name):return {'jsonrpc':'2.0','id':1,'method':'tools/call','params':{'name':name,'arguments':{'cursor':'same'}}}

@pytest.mark.parametrize('name',sorted(rc.READ_ONLY))
def test_read_allowlist(name):assert rc.eligible(query(name))

@pytest.mark.parametrize('name',['prepare_send','prepare_send_with_files','send_message','file_send_status','download_attachment','extract_archive','read_attachment','connection_test','backend_connection_test','unknown'])
def test_no_retry_non_allowlisted(name):assert not rc.eligible(query(name))

@pytest.mark.parametrize('status',[400,401,403,404,409,410,413,422,429])
def test_never_retry_non_transient(status):assert not rc.transient_response(rc.rpc_fixture(status,'rejected'))

@pytest.mark.parametrize('status',[500,502,503,504])
@pytest.mark.parametrize('kind',['backend_error','rejected','unavailable'])
def test_retry_structured_transient(status,kind):assert rc.transient_response(rc.rpc_fixture(status,kind))

def test_partial_never_retried():assert not rc.transient_response(rc.rpc_fixture(503,'partial'))

def test_untrusted_success_never_retried():assert not rc.transient_response(rc.rpc_fixture(503,'rejected',False))

def test_search_retry_same_payload():
    raw=json.dumps(query('search_messages')).encode();calls=[]
    async def endpoint(req):
        calls.append(await req.body())
        return rc.rpc_fixture(503,'rejected') if len(calls)==1 else JSONResponse({'ok':True})
    response=run(rc.invoke_read(endpoint,SCOPE,raw,True))
    assert calls==[raw,raw] and json.loads(response.body)=={'ok':True}

def test_http_exception_retried_once():
    calls=[]
    async def endpoint(req):
        calls.append(await req.body())
        raise HTTPException(503,'fixture')
    with pytest.raises(HTTPException) as e:run(rc.invoke_read(endpoint,SCOPE,b'{}',True))
    assert e.value.status_code==503 and len(calls)==2

def test_existing_transport_checks():
    r=run(rc.checks()); assert r['passed']==r['total'],r

PARENT={'uid':'1','uidvalidity':'42','message-id':'<parent@example.invalid>','in_reply_to':[],'references':[]}
CHILD={'uid':'2','uidvalidity':'42','message-id':'<child@example.invalid>','in_reply_to':['<parent@example.invalid>'],'references':[]}

def test_midnight_and_paginated_fixtures():
    calls=[]
    async def fake(endpoint,request,name,args):
        calls.append((name,args))
        assert args['since']=='2026-12-02' and args['before']=='2026-12-04'
        if name=='smart_search_messages' and 'cursor' not in args:return {'messages':[CHILD],'complete':False,'next_cursor':'next','errors':[]}
        if name=='smart_search_messages':return {'messages':[PARENT],'complete':True,'next_cursor':None,'errors':[]}
        return {'messages':[PARENT,CHILD],'complete':True,'next_cursor':None,'errors':[]}
    with patch.object(rr.smart,'rpc_call',fake):r=run(rr.fixture_thread(None,None,date(2026,12,3)))
    assert r['status']=='pass' and len(calls)==3

def test_cursor_cycle_is_partial():
    async def fake(*args):return {'messages':[],'complete':False,'next_cursor':'same','errors':[]}
    with patch.object(rr.smart,'rpc_call',fake):rows,complete,errors=run(rr.fixture_pages(None,None,'read_thread',{}))
    assert not complete and errors==1

def test_pagination_budget_is_partial():
    calls=[]
    async def fake(*args):calls.append(1);return {'messages':[],'complete':False,'next_cursor':str(len(calls)),'errors':[]}
    with patch.object(rr.smart,'rpc_call',fake):rows,complete,errors=run(rr.fixture_pages(None,None,'read_thread',{}))
    assert len(calls)==rr.FIXTURE_MAX_PAGES and not complete

def test_partial_error_not_hidden():
    calls=[]
    async def fake(*args):
        calls.append(1)
        return {'messages':[],'complete':len(calls)==2,'next_cursor':'x' if len(calls)==1 else None,'errors':[{'reason':'test'}] if len(calls)==1 else [],'errors_total':1}
    with patch.object(rr.smart,'rpc_call',fake):_,complete,errors=run(rr.fixture_pages(None,None,'read_thread',{}))
    assert not complete and errors==1

def test_missing_fixture_distinct_from_failure():
    async def fake(*args):return {'messages':[],'complete':True,'next_cursor':None,'errors':[]}
    with patch.object(rr.smart,'rpc_call',fake):r=run(rr.fixture_thread(None,None,date(2026,12,3)))
    assert r['status']=='fixture_missing'

def test_contract_route_unique():assert sum(getattr(r,'path',None)=='/mcp-mail' for r in app.app.routes)==1

def test_actual_asgi_contract_and_auth():
    import httpx
    async def scenario():
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app.app),base_url=rc.auth.BASE) as client:
            init={'jsonrpc':'2.0','id':1,'method':'initialize','params':{'protocolVersion':'2025-11-25'}}
            denied=await client.post('/mcp-mail',json=init)
            assert denied.status_code==401
            # No real access token or Redis request; isolate the authentication dependency in-process.
            with patch.object(rc.auth,'check_token',return_value={'synthetic':True}):
                res=await client.post('/mcp-mail',json=init)
                assert res.status_code==200 and res.json()['result']['serverInfo']['version']==rc.VERSION
                res=await client.post('/mcp-mail',json={'jsonrpc':'2.0','id':2,'method':'tools/list','params':{}})
                assert res.status_code==200
                tools=res.json()['result']['tools']; by={t['name']:t for t in tools}
                assert len(tools)==len(by)==19 and set(by)==rr.EXPECTED
                assert all(by[name]['annotations']['readOnlyHint'] is True for name in ('smart_search_messages','read_thread'))
                assert 'attachments' in by['prepare_send_with_files']['inputSchema']['properties']
                assert rr.contract_result({'tools':tools})['status']=='pass'
    run(scenario())
