"""Additional offline checks; no mailbox, real credentials or external I/O."""
import asyncio, json, re, subprocess
from urllib.parse import urlsplit, urlunsplit, parse_qs
import httpx, pytest
from fastapi import HTTPException
from fastapi.responses import JSONResponse
import app, mail_oauth_v05 as auth, release_candidate as rc
import large_attachment_send as large, owner_session as sessions
import mail_v052 as browser
from test_rc7_approval_e2e import world, prepare, COOKIE, redeem, proof
from test_rc11_browser_transport import RUNNER, NODE

@pytest.mark.parametrize('method,path', [('GET','/mcp-mail'),('POST','/mcp-mail'),('DELETE','/mcp-mail'),('GET','/mail/status'),('GET','/mail/recent'),('POST','/mail/messages/read'),('POST','/mail/send'),('POST','/mail/send/prepare'),('GET','/docs'),('GET','/openapi.json')])
def test_unauthenticated_boundaries(monkeypatch,method,path):
    monkeypatch.setattr(auth,'redis',lambda *args: pytest.fail('unauthenticated request reached Redis'))
    async def run():
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app.app),base_url=auth.BASE) as c:
            r=await c.request(method,path,json={})
            assert r.status_code==(401 if path=='/mcp-mail' else 404)
            if path=='/mcp-mail': assert 'no-store' in r.headers['cache-control']
    asyncio.run(run())

@pytest.mark.parametrize('kind',['unchanged','tracking_query','fragment_mutated'])
def test_url_transport_variants(world,kind):
    if not NODE:pytest.skip('Node required')
    _,smtp,copies,_=world
    async def run():
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app.app),base_url=auth.BASE,cookies={browser.COOKIE:COOKIE}) as c:
            d=await prepare(c,'mixed'); u=urlsplit(d['direct_send_url']); frag=u.fragment
            if kind=='fragment_mutated': frag=frag[:-1]+('0' if frag[-1]!='0' else '1')
            url=urlunsplit((u.scheme,u.netloc,u.path,'utm_source=chatgpt.com' if kind=='tracking_query' else '',frag))
            landing=await c.get(large.PATH,headers={'sec-fetch-user':'?1','sec-fetch-mode':'navigate','sec-fetch-dest':'document'})
            assert 'no-store' in landing.headers['cache-control'] and "frame-ancestors 'none'" in landing.headers['content-security-policy']
            js=re.search(r'<script nonce="[^"]+">(.*?)</script>',landing.text,re.S).group(1)
            result=json.loads(subprocess.run([NODE,'-e',RUNNER],input=json.dumps({'script':js,'url':url}),text=True,capture_output=True,check=True,timeout=10).stdout)
            assert len(result['requests'])==1 and result['clears']==1
            fields=parse_qs(result['requests'][0]['body'],strict_parsing=True)
            assert fields['sealed']==[frag]
            response=await c.post(large.PATH,content=result['requests'][0]['body'],headers={'content-type':'application/x-www-form-urlencoded','origin':auth.BASE,'sec-fetch-site':'same-origin'})
            assert response.status_code==(403 if kind=='fragment_mutated' else 200)
            assert len(smtp)==len(copies)==(0 if kind=='fragment_mutated' else 1)
    asyncio.run(run())

@pytest.mark.parametrize('status',[400,401,403,404,409,410,422,429,500,502,503,504])
def test_retry_attempt_count_and_classification(status):
    calls=[]; sleeps=[]
    async def endpoint(req):calls.append(await req.body()); return rc.rpc_fixture(status)
    async def sleep(value):sleeps.append(value)
    result=asyncio.run(rc.invoke_read(endpoint,{'type':'http','method':'POST','path':'/mcp-mail','headers':[]},b'fixture',True,clock=lambda:0,sleep=sleep))
    assert len(calls)==(2 if status in rc.TRANSIENT else 1)
    assert len(sleeps)==len(calls)-1
    assert rc.response_data(result)[2]['http_status']==status

@pytest.mark.parametrize('status',[500,502,503,504])
def test_write_operation_not_retried_on_transient(status):
    calls=[]
    async def endpoint(req):calls.append(await req.body()); return rc.rpc_fixture(status)
    async def sleep(value):pytest.fail('write retry attempted')
    asyncio.run(rc.invoke_read(endpoint,{'type':'http','method':'POST','path':'/mcp-mail','headers':[]},b'fixture',False,clock=lambda:0,sleep=sleep))
    assert len(calls)==1

def test_retry_budget_rejects_late_second_response():
    # Former RC20 characterization: reject a response that arrives after the retry budget.
    clock=[0];calls=[]
    async def endpoint(req):
        calls.append(await req.body()); clock[0]+=6 if len(calls)==1 else 20
        return rc.rpc_fixture(502) if len(calls)==1 else JSONResponse({'ok':True})
    async def sleep(value):clock[0]+=value
    with pytest.raises(rc.guard.DeadlineExceeded) as caught:
        asyncio.run(rc.invoke_read(endpoint,{'type':'http','method':'POST','path':'/mcp-mail','headers':[]},b'fixture',True,clock=lambda:clock[0],sleep=sleep))
    assert len(calls)==2 and clock[0]==26.5 and clock[0]>rc.RETRY_BUDGET
    assert caught.value.status_code==504

@pytest.mark.parametrize('kind',['no_session','missing_origin','cross_origin','invalid_proof','duplicate_form_field'])
def test_approval_negative_conditions(world,kind):
    _,smtp,copies,_=world
    async def run():
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app.app),base_url=auth.BASE,cookies={browser.COOKIE:COOKIE}) as c:
            d=await prepare(c,'mixed'); token=urlsplit(d['direct_send_url']).fragment;p=await proof(c)
            h={'origin':auth.BASE,'sec-fetch-site':'same-origin','content-type':'application/x-www-form-urlencoded'}
            from urllib.parse import urlencode
            body=urlencode({'sealed':token,'proof':p})
            if kind=='no_session':c.cookies.clear()
            if kind=='missing_origin':h.pop('origin')
            if kind=='cross_origin':h['origin']='https://other.example.invalid'
            if kind=='invalid_proof':body=urlencode({'sealed':token,'proof':'x'*43})
            if kind=='duplicate_form_field':body+='&proof='+p
            result=await c.post(large.PATH,content=body,headers=h)
            assert result.status_code==(400 if kind=='duplicate_form_field' else 403),result.text
            assert not smtp and not copies
    asyncio.run(run())
