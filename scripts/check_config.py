"""Local preflight: validate configuration shape without printing values or making network requests."""
import os
import re
import sys
from pathlib import Path
from urllib.parse import urlsplit

def main():
    errors=[]
    sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'src'))
    try:
        import mail_oauth_v05 as auth
        auth.configured_base(os.environ.get('WP_PUBLIC_BASE_URL'))
    except (ImportError,ValueError):
        errors.append('WP_PUBLIC_BASE_URL or required runtime dependencies')
    for key in ('WP_EMAIL','WP_APP_PASSWORD','WP_MAIL_REDIS_KV_REST_API_TOKEN'):
        if not os.environ.get(key):errors.append(key)
    for key in ('WP_BRIDGE_TOKEN','WP_SEND_SIGNING_KEY'):
        if len(os.environ.get(key,''))<32:errors.append(key)
    if not re.fullmatch(r'[a-f0-9]{64}',os.environ.get('MCP_OWNER_KEY_HASH','')):errors.append('MCP_OWNER_KEY_HASH')
    try:
        p=urlsplit(os.environ.get('WP_MAIL_REDIS_KV_REST_API_URL',''))
        if (p.scheme!='https' or not p.hostname or not p.hostname.endswith('.upstash.io') or p.netloc not in (p.hostname,p.hostname+':443') or p.path not in ('','/') or p.query or p.fragment):raise ValueError
    except (TypeError,ValueError):errors.append('WP_MAIL_REDIS_KV_REST_API_URL')
    if os.environ.get('WP_SEND_ENABLED','false')!='false':errors.append('WP_SEND_ENABLED must be false')
    if os.environ.get('WP_OWNER_APPROVED_SEND_ENABLED','false') not in ('true','false'):errors.append('WP_OWNER_APPROVED_SEND_ENABLED must be true or false')
    if errors:
        for field in errors:print('INVALID or missing: '+field)
        return 1
    print('Configuration shape OK (no network verification performed).')
    return 0

if __name__=='__main__':raise SystemExit(main())
