"""Execute rendered one-click browser scripts against synthetic HTTP responses.
No network, no real token, no actual SMTP. Requires Node for JS execution.
"""
import json
import re
import shutil
import subprocess
import pytest
import large_attachment_send as large
import chat_file_send as legacy
import owner_send_once as once

NODE = shutil.which('node')

@pytest.mark.parametrize('render', [large.page, legacy.page, once.page_with_script])
@pytest.mark.parametrize('http_ok,state,sent,close_throws,expected_close', [
    (True,'accepted_by_smtp','saved_to_sent',False,1),
    (True,'accepted_by_smtp','already_saved',False,1),
    (True,'accepted_by_smtp','saved_to_sent',True,1),
    (True,'accepted_by_smtp','not_recorded',False,0),
    (True,'accepted_by_smtp',None,False,0),
    (True,'partially_accepted_by_smtp','saved_to_sent',False,0),
    (True,'delivery_uncertain','saved_to_sent',False,0),
    (False,'accepted_by_smtp','saved_to_sent',False,0),
    (False,'rejected','not_applicable',False,0),
])
def test_rendered_approval_script(render,http_ok,state,sent,close_throws,expected_close):
    if not NODE: pytest.skip('Node required to execute browser script')
    response=render(proof='A'*43)
    code=re.search(r'<script nonce="[^"]+">(.*?)</script>', response.body.decode(),re.S).group(1)
    assert "frame-ancestors 'none'" in response.headers['content-security-policy']
    assert 'no-store' in response.headers['cache-control']
    payload={'script':code,'ok':http_ok,'result':{'status':state,'sent_copy_status':sent,'message':'synthetic status'},'throws':close_throws}
    runner=r'''
const vm = require('node:vm'); const fs = require('node:fs');
const p=JSON.parse(fs.readFileSync(0,'utf8')); let closes=0, fetches=0, listener;
const status={textContent:''}, fallback={hidden:true};
const window={close(){closes++; if(p.throws) throw Error('browser denied');}}; window.self=window; window.top=window;
const ctx={window,location:{hash:'#'+'A'.repeat(43)+'.'+'a'.repeat(64),pathname:'/synthetic'},history:{replaceState(){}},document:{visibilityState:'visible',getElementById(n){return n==='status'?status:fallback},addEventListener(n,f){listener=f}},URLSearchParams,fetch(){fetches++;return Promise.resolve({ok:p.ok,json:async()=>p.result})}};
vm.runInNewContext(p.script,ctx); if(listener) listener();
setImmediate(()=>process.stdout.write(JSON.stringify({closes,fetches,status:status.textContent})));
'''
    result=subprocess.run([NODE,'-e',runner],input=json.dumps(payload),text=True,capture_output=True,check=True,timeout=10)
    actual=json.loads(result.stdout)
    assert actual['fetches']==1
    assert actual['closes']==expected_close
    assert actual['status']==('Message accepted by WP SMTP. Copy saved in WP Sent. Check confirmation in ChatGPT. You can close this tab.' if expected_close else 'synthetic status')
