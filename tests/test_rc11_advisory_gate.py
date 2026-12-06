"""All OSV responses are fixtures; tests never contact the network."""
import sys
from pathlib import Path
import pytest
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'scripts'))
from check_advisories import load_pins,scan

PINS={'synthetic-a':'1.0','synthetic-b':'2.0'}

def test_exact_runtime_pin_count():
    assert len(load_pins(Path(__file__).resolve().parents[1]/'src'/'requirements.txt'))==34

def test_no_matches_only_after_complete():
    r=scan(PINS,lambda q:{'results':[{},{}]})
    assert r['status']=='NO_MATCHES' and r['completed']==2

def test_pagination_and_matches():
    def query(q):
        if len(q)==2:
            return {'results':[{'vulns':[{'id':'TEST-1'}],'next_page_token':'next'},{}]}
        assert q==[{'package':{'ecosystem':'PyPI','name':'synthetic-a'},'version':'1.0','page_token':'next'}]
        return {'results':[{'vulns':[{'id':'TEST-2'},{'id':'TEST-1'}]}]}
    r=scan(PINS,query)
    assert r['status']=='MATCHES' and r['completed']==2
    assert r['packages'][0]['advisory_ids']==['TEST-1','TEST-2']

@pytest.mark.parametrize('reply',[{}, {'results':[]}, {'results':[{},None]}, {'results':[{'vulns':'bad'},{}]}, {'results':[{'vulns':[{}]},{}]}, {'results':[{'next_page_token':''},{}]}, {'results':[{'error':'unknown'},{}]}])
def test_malformed_not_green(reply):
    assert scan(PINS,lambda q:reply)['status']=='INCOMPLETE'

def test_network_failure():
    def fail(q): raise OSError('synthetic failure')
    assert scan(PINS,fail)['status']=='INCOMPLETE'

def test_repeated_page_token():
    assert scan(PINS,lambda q:{'results':[{'next_page_token':'same'} for _ in q]})['status']=='INCOMPLETE'

def test_duplicate_pin(tmp_path):
    p=tmp_path/'pins.txt';p.write_text('Some_Pkg==1\nsome-pkg==1\n')
    with pytest.raises(ValueError):load_pins(p)
