"""Execute actual OAuth Lua source with a local Redis command model."""
import shutil
import subprocess
import pytest
import mail_oauth_v05 as auth

def test_rotation_lua_script(tmp_path):
    lua=shutil.which('lua') or shutil.which('texlua')
    if not lua:pytest.skip('Lua interpreter unavailable')
    wrapper='''
local values,ttl={},{}
redis={call=function(op,k,v,mode,seconds)
  if op=='GET' then return values[k] or false end
  if op=='EXISTS' then return values[k] and 1 or 0 end
  if op=='SET' then assert(mode=='EX');values[k]=v;ttl[k]=tonumber(seconds);return 'OK' end
  if op=='DEL' then values[k]=nil;return 1 end
  if op=='EXPIRE' then assert(values[k]);ttl[k]=tonumber(v);return 1 end
  error('unexpected operation')
end}
KEYS={'grant','access','refresh','client'}
ARGV={'exact','new_access','new_refresh','client_record','2592000'}
local rotate=function()
'''+auth.ROTATE+'''
end
values.client='client_record';values.grant='changed';assert(rotate()==0);assert(values.grant=='changed' and not values.access and not values.refresh)
values.grant='exact';values.refresh='collision';assert(rotate()==-1);assert(values.grant=='exact' and not values.access and values.refresh=='collision')
values.refresh=nil;assert(rotate()==1);assert(not values.grant and values.access=='new_access' and values.refresh=='new_refresh')
assert(ttl.access==3600 and ttl.refresh==604800 and ttl.client==2592000);assert(rotate()==0)
values.grant='exact';values.client=nil;values.access=nil;values.refresh=nil;assert(rotate()==-2);assert(values.grant=='exact' and not values.access and not values.refresh)
print('Lua rotation: 5 scenarios passed')
'''
    path=tmp_path/'rotation.lua';path.write_text(wrapper)
    r=subprocess.run([lua,str(path)],capture_output=True,text=True,timeout=10)
    assert r.returncode==0,r.stderr+r.stdout
    assert '5 scenarios passed' in r.stdout
