"""Query public OSV for exact runtime pins. No mailbox, secret or deployment access.
Exit 0 = complete query with no matches; 1 = complete with matches; 2 = incomplete.
Results are advisory matches, not a guarantee of security. No automatic upgrades.
"""
from __future__ import annotations
import argparse
from datetime import datetime, timezone
import json
from pathlib import Path
import re
import urllib.request

from check_runtime import PIN

URL = 'https://api.osv.dev/v1/querybatch'
MAX_ROUNDS = 40
MAX_RESPONSE = 8 * 1024 * 1024


def load_pins(path):
    pins={}
    for number,line in enumerate(path.read_text(encoding='utf-8').splitlines(),1):
        value=line.partition('#')[0].strip()
        if not value: continue
        match=PIN.fullmatch(value)
        if not match: raise ValueError(f'Invalid pin on line {number}')
        name,version=match.groups()
        name=re.sub(r'[-_.]+','-',name).lower()
        if name in pins: raise ValueError('Duplicate package pin')
        pins[name]=version
    if not pins: raise ValueError('No pins')
    return pins


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self,*args,**kwargs):
        return None


def post(queries):
    req=urllib.request.Request(URL,data=json.dumps({'queries':queries}).encode(),headers={'Content-Type':'application/json','Accept':'application/json'},method='POST')
    # No redirect and no ambient proxy credentials; fixed public endpoint only.
    opener=urllib.request.build_opener(NoRedirect(),urllib.request.ProxyHandler({}))
    with opener.open(req,timeout=30) as response:
        raw=response.read(MAX_RESPONSE+1)
    if len(raw)>MAX_RESPONSE: raise ValueError('OSV response too large')
    return json.loads(raw)


def scan(pins,query=post):
    findings={name:set() for name in pins}; completed=set(); seen={name:set() for name in pins}
    pending={name:None for name in pins}
    error=None
    try:
        for _ in range(MAX_ROUNDS):
            if not pending: break
            names=list(pending)
            batch=[{'package':{'ecosystem':'PyPI','name':name},'version':pins[name],**({'page_token':pending[name]} if pending[name] else {})} for name in names]
            reply=query(batch)
            results=reply.get('results') if isinstance(reply,dict) else None
            if not isinstance(results,list) or len(results)!=len(names): raise ValueError('Invalid OSV result count')
            next_pending={}
            for name,result in zip(names,results):
                if not isinstance(result,dict) or set(result)-{'vulns','next_page_token'}: raise ValueError('Invalid OSV result')
                vulns=result.get('vulns',[])
                if not isinstance(vulns,list): raise ValueError('Invalid OSV advisory list')
                for vuln in vulns:
                    if not isinstance(vuln,dict) or not isinstance(vuln.get('id'),str) or not vuln['id'].strip(): raise ValueError('Missing OSV advisory ID')
                    findings[name].add(vuln['id'])
                token=result.get('next_page_token')
                if token is not None:
                    if not isinstance(token,str) or not token or token in seen[name]: raise ValueError('Invalid or repeated OSV page token')
                    seen[name].add(token);next_pending[name]=token
                else: completed.add(name)
            pending=next_pending
        if pending: raise ValueError('Pagination limit exceeded')
    except Exception as exc:
        # Avoid dumping response bodies, headers or URLs to logs.
        error=type(exc).__name__
    matches=sum(len(v) for v in findings.values())
    return {'status': 'INCOMPLETE' if error or len(completed)!=len(pins) else ('MATCHES' if matches else 'NO_MATCHES'),
            'timestamp_utc':datetime.now(timezone.utc).isoformat(),'source':URL,'pins':len(pins),'completed':len(completed),'error_type':error,
            'packages':[{'name':name,'version':version,'complete':name in completed,'advisory_ids':sorted(findings[name])} for name,version in sorted(pins.items())]}


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--requirements',type=Path,default=Path(__file__).resolve().parents[1]/'src'/'requirements.txt')
    args=parser.parse_args()
    try: result=scan(load_pins(args.requirements))
    except (OSError,ValueError) as exc: result={'status':'INCOMPLETE','error_type':type(exc).__name__}
    print(json.dumps(result,indent=2))
    return {'NO_MATCHES':0,'MATCHES':1,'INCOMPLETE':2}[result['status']]

if __name__=='__main__': raise SystemExit(main())
