"""Portable configuration, origin isolation and public health metadata."""
import asyncio
import json
import os
import subprocess
import sys
from pathlib import Path
from unittest.mock import patch

import httpx
import pytest
from fastapi import Request
import app
import mail_oauth_v05 as auth
import release_candidate as rc

@pytest.mark.parametrize('value', [None, '', 'http://example.com', 'https://localhost', 'https://a.internal', 'https://127.0.0.1', 'https://example.com:443', 'https://u@example.com', 'https://example.com/path', 'https://example.com?x=1', 'https://example.com#fragment', 'https://a..example.com', 'https://-a.example.com', 'https://example.com\n', 'https://EXAMPLE.com'])
def test_invalid_origin_fails_closed(value):
    with pytest.raises(ValueError,match='WP_PUBLIC_BASE_URL'):
        auth.configured_base(value)

@pytest.mark.parametrize('value,expected', [('https://mail.example.com','https://mail.example.com'),('https://my-mail.vercel.app/','https://my-mail.vercel.app'),('https://my-mail-2.example.org','https://my-mail-2.example.org')])
def test_valid_origins(value,expected):
    assert auth.configured_base(value)==expected

@pytest.mark.parametrize('origin',['https://alpha.example.invalid','https://beta.example.invalid'])
def test_independent_installation(origin):
    src=Path(__file__).resolve().parents[1]/'src'
    env={**os.environ,'WP_PUBLIC_BASE_URL':origin,'PYTHONPATH':str(src)}
    code='import json,app,mail_oauth_v05 as a; print(json.dumps({"base":a.BASE,"host":a.HOST,"resource":a.RESOURCE,"issuer":a.ISSUER,"routes":len(app.app.routes)}))'
    result=subprocess.run([sys.executable,'-c',code],env=env,capture_output=True,text=True,timeout=20,check=True)
    actual=json.loads(result.stdout)
    assert actual['base']==origin and actual['resource']==origin+'/mcp-mail' and actual['issuer']==origin+'/oauth/mail'
    assert actual['host']==origin.removeprefix('https://') and actual['routes']>0

def test_missing_configuration_prevents_import():
    src=Path(__file__).resolve().parents[1]/'src'
    env={**os.environ,'PYTHONPATH':str(src)};env.pop('WP_PUBLIC_BASE_URL',None)
    result=subprocess.run([sys.executable,'-c','import app'],env=env,capture_output=True,text=True,timeout=20)
    assert result.returncode!=0 and 'Set WP_PUBLIC_BASE_URL' in result.stderr

def test_metadata_ignores_request_host():
    async def scenario():
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app.app),base_url='https://untrusted.example.invalid') as c:
            r=await c.get('/.well-known/oauth-protected-resource/mcp-mail',headers={'Host':'untrusted.example.invalid','X-Forwarded-Host':'other.example.invalid'})
            assert r.status_code==200
            assert r.json()['resource']==auth.RESOURCE and r.json()['authorization_servers']==[auth.ISSUER]
            assert 'untrusted.example.invalid' not in r.text and 'other.example.invalid' not in r.text
            assert 'no-store' in r.headers['cache-control']
    asyncio.run(scenario())

def test_foreign_origin_and_audience_rejected():
    import time
    record={'owner':'synthetic','exp':int(time.time())+600,'aud':'https://foreign.example.invalid/mcp-mail','iss':auth.ISSUER,'scope':auth.SCOPE}
    assert not auth.valid_access_record(record,'synthetic')
    req=Request({'type':'http','headers':[(b'origin',b'https://foreign.example.invalid'),(b'authorization',b'Bearer '+b'A'*43)]})
    with patch.object(auth,'get') as lookup:
        assert auth.check_token(req) is None
        lookup.assert_not_called()

def test_public_health_version_and_default_mode():
    async def scenario():
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app.app),base_url=auth.BASE) as c:
            res=await c.get('/')
            assert res.status_code==200 and res.json()=={'service':'wp-mail-bridge','version':rc.VERSION,'mode':'read-only'}
            assert rc.VERSION=='0.9.0-rc.5.2.3'
    asyncio.run(scenario())
