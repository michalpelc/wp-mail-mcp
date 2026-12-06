"""Upstash REST storage only. No test OAuth or public MCP endpoints."""
import os,json
import read_guard as guard
from urllib.error import URLError
from urllib.parse import urlsplit
from urllib.request import Request,build_opener,HTTPRedirectHandler,ProxyHandler
from fastapi import HTTPException
class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self,*a,**kw):return None
def redis(*args):
    url=os.getenv("WP_MAIL_REDIS_KV_REST_API_URL","")
    secret=os.getenv("WP_MAIL_REDIS_KV_REST_API_TOKEN","")
    try:
        p=urlsplit(url)
        if (p.scheme!="https" or not p.hostname or not p.hostname.endswith(".upstash.io")
                or p.netloc not in (p.hostname,p.hostname+":443") or p.port not in (None,443)
                or p.username or p.password or p.query or p.fragment or p.path not in ("","/") or not secret):
            raise ValueError()
        req=Request(url.rstrip("/"),data=json.dumps(args).encode(),headers={"Authorization":"Bearer "+secret,"Content-Type":"application/json"},method="POST")
        # Do not forward credentials through environment-configured proxies.
        with build_opener(ProxyHandler({}),NoRedirect()).open(req,timeout=guard.remaining(10)) as r:
            raw=r.read(8000001)
        guard.checkpoint()
        if len(raw)>8000000:raise ValueError()
        d=json.loads(raw)
        if not isinstance(d,dict) or "error" in d or "result" not in d:raise ValueError()
        return d["result"]
    except guard.DeadlineExceeded:raise
    except Exception as exc:
        timed_out=isinstance(exc,TimeoutError) or isinstance(exc,URLError) and isinstance(exc.reason,TimeoutError)
        guard.event("redis","transport_timeout" if timed_out else "storage_unavailable","storage",status=503)
        raise HTTPException(503,"Storage unavailable") from None
