"""Release diagnostics must reject malformed or contradictory results."""
import asyncio
import copy
import json
from pathlib import Path
from unittest.mock import patch
import pytest
import release_readiness as rr

CATALOG=json.loads((Path(__file__).resolve().parents[1]/'docs'/'TOOLS.json').read_text())

def valid_catalog():return {'tools':copy.deepcopy(CATALOG)}

def test_catalog_baseline():assert rr.contract_result(valid_catalog())['status']=='pass'

@pytest.mark.parametrize('bad',[None,[],{}, {'tools':{}},{'tools':None}])
def test_invalid_catalog_shape(bad):assert rr.contract_result(bad)['status']=='partial'

@pytest.mark.parametrize('mutation', ['extra','missing','duplicate','malformed','bad_annotation','bad_schema','missing_files','write_status','destructive','prepare_readonly'])
def test_contract_regression(mutation):
    c=valid_catalog(); tools=c['tools']; by={t['name']:t for t in tools}
    if mutation=='extra':tools.append({'name':'unexpected'})
    elif mutation=='missing':tools.pop()
    elif mutation=='duplicate':tools.append(copy.deepcopy(tools[0]))
    elif mutation=='malformed':tools.append(None)
    elif mutation=='bad_annotation':by['read_thread']['annotations']=[]
    elif mutation=='bad_schema':by['list_folders']['inputSchema']=None
    elif mutation=='missing_files':by['prepare_send_with_files']['inputSchema']['properties'].pop('files')
    elif mutation=='write_status':by['send_message']['annotations']['readOnlyHint']=False
    elif mutation=='destructive':by['read_message']['annotations']['destructiveHint']=True
    elif mutation=='prepare_readonly':by['prepare_send_with_files']['annotations']['readOnlyHint']=True
    assert rr.contract_result(c)['status']=='partial'

BASE={'messages':[],'errors':[],'errors_total':0,'next_cursor':None,'complete':True}
@pytest.mark.parametrize('bad',[None,[],{'messages':[]}, {**BASE,'messages':'x'}, {**BASE,'errors':{}},{**BASE,'errors_total':False},{**BASE,'errors_total':-1},{**BASE,'complete':'true'},{**BASE,'next_cursor':'x'},{**BASE,'messages':[None]},{**BASE,'messages':[{'uid':'1','uidvalidity':'42','message-id':'invalid'}]}])
def test_invalid_page_not_complete(bad):
    async def fake(*args):return bad
    with patch.object(rr.smart,'rpc_call',fake):rows,complete,errors=asyncio.run(rr.fixture_pages(None,None,'read_thread',{}))
    assert not complete and errors>0

def test_good_empty_page_is_complete():
    async def fake(*args):return BASE
    with patch.object(rr.smart,'rpc_call',fake):rows,complete,errors=asyncio.run(rr.fixture_pages(None,None,'read_thread',{}))
    assert rows==[] and complete and errors==0


def test_fixture_window_rolling(monkeypatch):
    from datetime import date
    monkeypatch.delenv('WP_DIAGNOSTIC_FIXTURE_DATE',raising=False)
    assert rr.fixture_window(date(2026,1,1))==('2025-12-31','2026-01-02')


def test_fixture_window_pinned_across_rollover(monkeypatch):
    from datetime import date
    monkeypatch.setenv('WP_DIAGNOSTIC_FIXTURE_DATE','2025-03-01')
    assert rr.fixture_window(date(2026,1,1))==('2025-03-01','2025-03-02')


@pytest.mark.parametrize('bad',['2025-02-30','2025-1-01','9999-12-31','junk'])
def test_invalid_fixture_date_fails_closed(monkeypatch,bad):
    monkeypatch.setenv('WP_DIAGNOSTIC_FIXTURE_DATE',bad)
    with patch.object(rr,'fixture_pages') as pages:
        result=asyncio.run(rr.fixture_thread(None,None))
    assert result['status']=='configuration_invalid' and result['errors']==1
    pages.assert_not_called()
