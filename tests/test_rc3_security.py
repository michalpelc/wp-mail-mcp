import asyncio
import io
import sys
import time
import warnings
import zipfile
from pathlib import Path
from unittest.mock import patch

import pytest
from fastapi import HTTPException, Request

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'src'))
import app
import mail_oauth_v05 as auth
import mail_v052 as browser
import mail_v04_core as core

OWNER = 'synthetic-owner'
TOKEN = 'A' * 43

def access_request():
    return Request({'type':'http','method':'POST','path':'/mcp-mail','headers':[(b'authorization',f'Bearer {TOKEN}'.encode())]})

def valid_access(**overrides):
    return {**{'owner':OWNER,'exp':int(time.time())+600,'aud':auth.RESOURCE,'scope':auth.SCOPE,'iss':auth.ISSUER},**overrides}

@pytest.mark.parametrize('bad',[['x'], 'invalid', 42, {'exp':float('nan')}, valid_access(exp=float('nan')), valid_access(exp=float('inf')), valid_access(exp='tomorrow'), valid_access(exp=True), valid_access(owner=['x'])])
def test_invalid_access_record_fails_closed(bad):
    with patch.object(auth,'owner_version',return_value=OWNER),patch.object(auth,'get',return_value=bad):
        assert auth.check_token(access_request()) is None

def test_invalid_json_record_fails_closed():
    with patch.object(auth,'owner_version',return_value=OWNER),patch.object(auth,'get',side_effect=ValueError('bad json')):
        assert auth.check_token(access_request()) is None

def test_redis_outage_not_reported_as_invalid_token():
    with patch.object(auth,'get',side_effect=HTTPException(503,'Storage unavailable')):
        with pytest.raises(HTTPException) as exc:auth.check_token(access_request())
    assert exc.value.status_code==503

def test_valid_access_record_preserved():
    record=valid_access()
    with patch.object(auth,'owner_version',return_value=OWNER),patch.object(auth,'get',return_value=record):
        assert auth.check_token(access_request())==record

@pytest.mark.parametrize('bad',[['x'], 'invalid', 42, {'owner':OWNER,'exp':float('inf')}, {'owner':OWNER,'exp':'tomorrow'}, {'owner':OWNER,'exp':True}])
def test_invalid_owner_session_fails_closed(bad):
    with patch.object(auth,'owner_version',return_value=OWNER):
        assert not browser.owner_session(bad)

def test_valid_owner_session_preserved():
    with patch.object(auth,'owner_version',return_value=OWNER):
        assert browser.owner_session({'owner':OWNER,'exp':int(time.time())+600})

def zip_fixture(names):
    b=io.BytesIO()
    with warnings.catch_warnings():
        warnings.simplefilter('ignore',UserWarning)
        with zipfile.ZipFile(b,'w',compression=zipfile.ZIP_DEFLATED) as z:
            for name in names:z.writestr(name,b'synthetic test data')
    return b.getvalue()

@pytest.mark.parametrize('names',[['../test.txt'],['/test.txt'],['C:/test.txt'],['a\n.txt'],['a\x7f.txt'],['a.txt','a.txt'],['a/test.txt','a\\test.txt'],['a/test.txt','a/./test.txt'],['a/test.txt','a//test.txt']])
def test_unsafe_zip_member_rejected(names):
    with pytest.raises(HTTPException) as exc:core.open_zip(zip_fixture(names))
    assert exc.value.status_code==422

@pytest.mark.parametrize('index',[-1,False,True,'0',None,5])
def test_invalid_member_index_rejected(index):
    with pytest.raises(HTTPException) as exc:core.zip_member(zip_fixture(['a.txt','b.txt']),index,None)
    assert exc.value.status_code==404

def test_normal_zip_extraction_preserved():
    name,mime,data=core.zip_member(zip_fixture(['folder/Załącznik.txt']),0,None)
    assert name=='Załącznik.txt' and mime=='text/plain' and data==b'synthetic test data'

def test_zip_bomb_ratio_limit():
    b=io.BytesIO()
    with zipfile.ZipFile(b,'w',compression=zipfile.ZIP_DEFLATED) as z:z.writestr('bomb.txt',b'A'*1_100_000)
    with pytest.raises(HTTPException) as exc:core.open_zip(b.getvalue())
    assert exc.value.status_code==413

def test_bounded_request_over_limit():
    async def stream():yield b'A'*9;yield b'BC'
    class Synthetic:
        def stream(self):return stream()
    with pytest.raises(ValueError):asyncio.run(auth.bounded(Synthetic(),10))
