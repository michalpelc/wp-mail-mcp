"""Synthetic exact-token JS to ASGI round trip; never uses a real owner session or SMTP."""
import asyncio
import json
import re
import shutil
import subprocess
from urllib.parse import urlsplit, parse_qs
import httpx
import pytest
import app
import large_attachment_send as large
import mail_oauth_v05 as auth
import mail_v052 as browser
from test_rc7_approval_e2e import world, prepare, rpc, COOKIE

NODE = shutil.which('node')
RUNNER = r'''
const vm=require('node:vm'), fs=require('node:fs');
const p=JSON.parse(fs.readFileSync(0,'utf8'));
let requests=[], listener, clears=0;
const window={close(){}};window.top=window;window.self=window;
const location=new URL(p.url);
const ctx={window,location,URLSearchParams,history:{replaceState(){clears++;location.hash='';}},
 document:{visibilityState:'visible',getElementById(){return {textContent:''}},addEventListener(n,f){listener=f}},
 fetch(path,options){requests.push({path,body:options.body.toString(),method:options.method,credentials:options.credentials});return Promise.resolve({ok:false,json:async()=>({message:'fixture only'})});}};
vm.runInNewContext(p.script,ctx);if(listener)listener();
setImmediate(()=>process.stdout.write(JSON.stringify({requests,clears})));
'''

@pytest.mark.parametrize('mode',['wp','chat','mixed'])
@pytest.mark.parametrize('tamper',[False,True])
def test_exact_browser_form_roundtrip(world,mode,tamper):
    if not NODE: pytest.skip('Node required to execute the rendered approval script')
    _, smtp, copies, _ = world
    async def run():
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app.app),base_url=auth.BASE,cookies={browser.COOKIE:COOKIE}) as c:
            draft=await prepare(c,mode)
            original=draft['direct_send_url']
            token=urlsplit(original).fragment
            url=original if not tamper else original[:-1]+('0' if original[-1]!='0' else '1')
            landing=await c.get(large.PATH,headers={'sec-fetch-user':'?1','sec-fetch-mode':'navigate','sec-fetch-dest':'document'})
            code=re.search(r'<script nonce="[^"]+">(.*?)</script>',landing.text,re.S).group(1)
            assert not smtp and not copies
            js=subprocess.run([NODE,'-e',RUNNER],input=json.dumps({'script':code,'url':url}),text=True,capture_output=True,check=True,timeout=10)
            out=json.loads(js.stdout)
            assert out['clears']==1 and len(out['requests'])==1
            request=out['requests'][0]
            assert request['path']==large.PATH and request['method']=='POST' and request['credentials']=='same-origin'
            fields=parse_qs(request['body'],strict_parsing=True)
            assert fields['sealed']==[urlsplit(url).fragment]
            assert (fields['sealed'][0]==token) is not tamper
            # Only synthetic route/client/SMTP fixtures are involved.
            result=await c.post(large.PATH,content=request['body'],headers={'content-type':'application/x-www-form-urlencoded','origin':auth.BASE,'sec-fetch-site':'same-origin'})
            assert result.status_code==(403 if tamper else 200),result.text
            if tamper:
                assert not smtp and not copies
            else:
                assert result.json()['status']=='accepted_by_smtp'
                assert len(smtp)==len(copies)==1
                status=await rpc(c,'file_send_status',{'confirmation_token':draft['confirmation_token']})
                assert status['message_sent'] is True and status['sent_copy_status']=='saved_to_sent'
    asyncio.run(run())
