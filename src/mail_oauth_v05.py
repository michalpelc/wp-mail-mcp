"""Vercel-hosted single-owner read-only OAuth. Separate audience and Redis namespace."""
import os, re, json, time, secrets, hashlib, hmac, html, base64, ipaddress
from urllib.parse import urlencode, parse_qs, urlsplit
from contextlib import contextmanager
from contextvars import ContextVar
from fastapi import Request
from fastapi.responses import JSONResponse, HTMLResponse, RedirectResponse, Response
from mcp_oauth import redis

def configured_base(value):
    """Use a trusted configuration value, never a request Host header."""
    try:
        if not isinstance(value,str) or not re.fullmatch(r"https://[a-z0-9.-]+/?",value):raise ValueError
        parsed=urlsplit(value); host=parsed.hostname or ""
        labels=host.split(".")
        if len(host)>253 or len(labels)<2 or not re.fullmatch(r"[a-z][a-z0-9-]*",labels[-1]):raise ValueError
        if not all(re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?",x) for x in labels):raise ValueError
        if labels[-1] in ("localhost","local","internal"):raise ValueError
        if parsed.netloc!=host or parsed.path not in ("","/"):raise ValueError
        return "https://"+host
    except (ValueError,TypeError):
        raise ValueError("Set WP_PUBLIC_BASE_URL to the stable HTTPS origin of this installation") from None

BASE=configured_base(os.environ.get("WP_PUBLIC_BASE_URL"))
HOST=urlsplit(BASE).hostname
ISSUER=BASE+"/oauth/mail"
RESOURCE=BASE+"/mcp-mail"
CALLBACK="https://chatgpt.com/connector_platform_oauth_redirect"
SCOPE="mail.read"
PREFIX="wp:mail-oauth:v2:"
METADATA=BASE+"/.well-known/oauth-protected-resource/mcp-mail"
CSP="default-src 'none'; style-src 'unsafe-inline'; form-action 'self' "+CALLBACK+"; frame-ancestors 'none'; base-uri 'none'"
NO={"Cache-Control":"no-store","Referrer-Policy":"no-referrer","X-Content-Type-Options":"nosniff"}
TOKEN_RE=r"[A-Za-z0-9_-]{43}"
CLIENT_TTL=30*86400
def sha(s): return hashlib.sha256(s.encode("utf-8")).hexdigest()
def b64sha(s): return base64.urlsafe_b64encode(hashlib.sha256(s.encode("ascii")).digest()).decode().rstrip("=")
def same(a,b):
    if not isinstance(a,str) or not isinstance(b,str):return False
    try:return hmac.compare_digest(a.encode(),b.encode())
    except UnicodeError:return False
def token(): return secrets.token_urlsafe(32)
_DIAGNOSTIC_STORAGE=ContextVar("wp_oauth_diagnostic_storage", default=None)

def storage(kind,key):
    diagnostic=_DIAGNOSTIC_STORAGE.get()
    if diagnostic is None:return PREFIX+kind+":"+key
    name=diagnostic["prefix"]+kind+":"+key
    diagnostic["keys"].add(name)
    return name
def put(kind,key,value,ttl):
    if redis("SET",storage(kind,key),json.dumps(value,separators=(",",":")),"NX","EX",ttl)!="OK":
        raise RuntimeError("OAuth storage collision")
def rawget(kind,key): return redis("GET",storage(kind,key))
def get(kind,key,consume=False):
    v=redis("GETDEL" if consume else "GET",storage(kind,key))
    return decode_record(v)
def decode_record(raw):
    if not isinstance(raw,(str,bytes)):return None
    try:
        value=json.loads(raw)
        return value if isinstance(value,dict) else None
    except (ValueError,TypeError,UnicodeError):return None

def rate(bucket,n,window):
    script="local v=redis.call('INCR',KEYS[1]); if v==1 then redis.call('EXPIRE',KEYS[1],ARGV[1]) end; return v"
    return int(redis("EVAL",script,1,storage("rate",bucket),window))<=n
def trusted_source(request):
    """Use platform-controlled ingress metadata only on Vercel; no raw IP in Redis."""
    if os.getenv("VERCEL") != "1": return None
    key=os.environ.get("WP_BRIDGE_TOKEN", "")
    if len(key)<32: return None
    try:
        raw=request.headers.get("x-vercel-forwarded-for", "")
        if len(raw)>64: return None
        ip=ipaddress.ip_address(raw)
        if not ip.is_global: return None
        # Group IPv6 privacy addresses in the same /64.
        source=str(ipaddress.ip_network((ip,64),strict=False).network_address) if ip.version==6 else str(ip)
        return hmac.new(key.encode(), ("wp-rate-source:"+source).encode(), hashlib.sha256).hexdigest()
    except (ValueError,TypeError):return None

def public_rate(request,bucket,global_limit,source_limit,window,client=None,client_limit=None):
    source=trusted_source(request)
    if source and not rate(bucket+":src:"+source,source_limit,window):return False
    if client and client_limit and not rate(bucket+":client:"+sha(client),client_limit,window):return False
    return rate(bucket,global_limit,window)

def owner_version():
    h=os.environ.get("MCP_OWNER_KEY_HASH","").strip().lower()
    bridge=os.environ.get("WP_BRIDGE_TOKEN","")
    if not re.fullmatch(r"[a-f0-9]{64}",h) or len(bridge)<32: return None
    return sha(h+":"+sha(bridge))
def verify_owner(key,bridge):
    if not owner_version() or not isinstance(key,str) or not isinstance(bridge,str): return False
    if not re.fullmatch(r"[a-fA-F0-9]{64}",key) or not 1<=len(bridge)<=1024: return False
    return same(sha(key),os.environ["MCP_OWNER_KEY_HASH"].strip().lower()) & same(sha(bridge),sha(os.environ["WP_BRIDGE_TOKEN"]))
async def bounded(request,limit=131072):
    buf=bytearray()
    async for b in request.stream():
        if len(b)>limit-len(buf): raise ValueError("request_too_large")
        buf.extend(b)
    return bytes(buf)
async def form(request):
    if request.headers.get("content-type","").split(";")[0].strip().lower()!="application/x-www-form-urlencoded": raise ValueError("invalid_content_type")
    data=parse_qs((await bounded(request,8192)).decode("utf-8"),keep_blank_values=True,strict_parsing=True,max_num_fields=20)
    if any(len(x)!=1 for x in data.values()): raise ValueError("duplicate_parameter")
    return {k:v[0] for k,v in data.items()}
async def body_json(request,limit=131072):
    if request.headers.get("content-type","").split(";")[0].strip().lower()!="application/json": raise ValueError("invalid_content_type")
    return json.loads(await bounded(request,limit))
def err(error,status=400):
    return JSONResponse({"error":error},status_code=status,headers=NO)
def auth_error():
    return JSONResponse({"error":"invalid_token"},status_code=401,headers={**NO,"WWW-Authenticate":'Bearer resource_metadata="'+METADATA+'", scope="'+SCOPE+'"'})
def safe_origin(request): return request.headers.get("origin") in (None,BASE,"https://chatgpt.com")
# Authorization is cached only within the outer MCP request. The context is
# bound to the exact ASGI scope, cleared even on cancellation, and never shared
# between separate requests. Never cache failures or raw bearer credentials.
_AUTH_REQUEST = ContextVar("wp_mcp_auth_request", default=None)

@contextmanager
def request_auth_scope(request):
    context = {"scope": request.scope, "entry": None}
    token = _AUTH_REQUEST.set(context)
    try:
        yield
    finally:
        context.clear()
        _AUTH_REQUEST.reset(token)

def valid_access_record(record,owner):
    return (valid_owner_record(record,owner) and record.get("aud")==RESOURCE
            and record.get("scope")==SCOPE and record.get("iss")==ISSUER)

def check_token(request):
    if not safe_origin(request): return None
    m=re.fullmatch(r"Bearer ([A-Za-z0-9_-]{43})",request.headers.get("authorization",""),re.I)
    if not m: return None
    digest=sha(m.group(1))
    context=_AUTH_REQUEST.get()
    if context is not None and context.get("scope") is not request.scope:
        context=None
    entry=context.get("entry") if context is not None else None
    if entry is not None and same(entry[0],digest):
        # Do not let a request outlive its grant or an owner key change.
        v=entry[1]
        if not valid_access_record(v,owner_version()):return None
        return dict(v)
    try:
        v=get("access",digest)
    except (ValueError,TypeError):
        return None
    if not valid_access_record(v,owner_version()):return None
    if context is not None:
        context["entry"]=(digest,dict(v))
    return v

def valid_owner_record(record,owner):
    return (isinstance(record,dict) and isinstance(owner,str) and bool(owner)
            and isinstance(record.get("owner"),str) and same(record["owner"],owner)
            and type(record.get("exp")) is int and record["exp"]>time.time())
def page(title,body,extra_headers=None):
    return HTMLResponse("<!doctype html><html lang='pl'><meta charset='utf-8'><meta name='viewport' content='width=device-width, initial-scale=1'><title>"+html.escape(title)+"</title><body style='font:16px system-ui;max-width:720px;margin:48px auto;padding:16px;line-height:1.55'>"+body+"</body></html>",headers={**NO,"Content-Security-Policy":CSP,"Referrer-Policy":"strict-origin","X-Frame-Options":"DENY",**(extra_headers or {})})
def credentials_fields():
    return """<label>Klucz właściciela OAuth<br><input type="password" name="owner_key" required autocomplete="off" maxlength="64" style="width:100%;padding:10px;box-sizing:border-box"></label><p><label>Istniejący klucz backendu (WP_BRIDGE_TOKEN)<br><input type="password" name="bridge_token" required autocomplete="off" maxlength="1024" style="width:100%;padding:10px;box-sizing:border-box"></label></p>"""
def client_record(cid):
    if not isinstance(cid,str) or not re.fullmatch(r"wp_mail_[A-Za-z0-9_-]{43}",cid):return None
    raw=rawget("client",sha(cid))
    record=decode_record(raw)
    return raw if record and record.get("redirect")==CALLBACK else None
def client_ok(cid):
    return client_record(cid) is not None
def as_metadata():
    return JSONResponse({"issuer":ISSUER,"authorization_endpoint":ISSUER+"/authorize","token_endpoint":ISSUER+"/token","registration_endpoint":ISSUER+"/register","response_types_supported":["code"],"grant_types_supported":["authorization_code","refresh_token"],"code_challenge_methods_supported":["S256"],"token_endpoint_auth_methods_supported":["none"],"scopes_supported":[SCOPE]},headers=NO)
def resource_metadata():
    return JSONResponse({"resource":RESOURCE,"authorization_servers":[ISSUER],"scopes_supported":[SCOPE],"bearer_methods_supported":["header"]},headers=NO)
async def register_client(request:Request):
    try:
        d=await body_json(request,16384)
        if not isinstance(d,dict) or d.get("redirect_uris")!=[CALLBACK] or d.get("token_endpoint_auth_method","none")!="none": return err("invalid_client_metadata")
        grants=d.get("grant_types",["authorization_code"])
        if not isinstance(grants,list) or "authorization_code" not in grants or any(x not in ("authorization_code","refresh_token") for x in grants) or d.get("response_types",["code"])!=["code"]: return err("invalid_client_metadata")
        if not public_rate(request,"register",60,10,600): return err("temporarily_unavailable",429)
        cid="wp_mail_"+token()
        put("client",sha(cid),{"redirect":CALLBACK},CLIENT_TTL)
        return JSONResponse({"client_id":cid,"client_id_issued_at":int(time.time()),"redirect_uris":[CALLBACK],"token_endpoint_auth_method":"none","grant_types":["authorization_code","refresh_token"],"response_types":["code"],"scope":SCOPE},status_code=201,headers=NO)
    except (ValueError,TypeError,UnicodeError): return err("invalid_client_metadata")
def authorize(request:Request):
    q=request.query_params
    if any(len(q.getlist(k))!=1 for k in q): return err("invalid_request")
    cid=q.get("client_id",""); state=q.get("state",""); cc=q.get("code_challenge","")
    if q.get("redirect_uri")!=CALLBACK or not client_ok(cid): return err("invalid_client")
    if q.get("response_type")!="code" or q.get("resource")!=RESOURCE or q.get("scope",SCOPE)!=SCOPE or q.get("code_challenge_method")!="S256" or not re.fullmatch(TOKEN_RE,cc) or not 1<=len(state)<=2048: return err("invalid_request")
    if not owner_version(): return err("temporarily_unavailable",503)
    if not public_rate(request,"authorize",40,12,600,client=cid,client_limit=8): return err("temporarily_unavailable",429)
    flow=token(); proof=token()
    put("flow",sha(flow),{"client":cid,"state":state,"challenge":cc,"proof":sha(proof)},600)
    return page("WP Poczta – Vercel","<h1>WP Poczta – Vercel</h1><p>Autoryzujesz ChatGPT do odczytu prywatnej skrzynki WP, w tym wiadomości i załączników. Narzędzia mogą przygotować wiadomość do wysłania; wysyłka wymaga odrębnej autoryzacji właściciela w przeglądarce. Kasowanie wiadomości jest wyłączone. Sesja testowa mcp.test nie ma tych uprawnień.</p><form method='post' action='/oauth/mail/approve'><input type='hidden' name='flow' value='"+flow+"'><input type='hidden' name='proof' value='"+proof+"'>"+credentials_fields()+"<button type='submit' style='padding:10px 18px'>Zatwierdź dostęp do odczytu</button></form><p><small>Vercel / mail.read / v0.5.0</small></p>")
def valid_token_field(value):return isinstance(value,str) and bool(re.fullmatch(TOKEN_RE,value))
def valid_state(value):return isinstance(value,str) and 1<=len(value)<=2048
def valid_flow(record):
    return isinstance(record,dict) and isinstance(record.get("client"),str) and bool(re.fullmatch(r"wp_mail_[A-Za-z0-9_-]{43}",record["client"])) and valid_state(record.get("state")) and valid_token_field(record.get("challenge")) and isinstance(record.get("proof"),str) and bool(re.fullmatch(r"[a-f0-9]{64}",record["proof"]))
def valid_receipt(record):
    return isinstance(record,dict) and valid_token_field(record.get("code")) and valid_state(record.get("state")) and isinstance(record.get("proof"),str) and isinstance(record.get("owner"),str)
def receipt_response(r):
    if get("code",sha(r["code"])) is None:
        return page("WP Poczta","<h1>Autoryzacja została już wykorzystana</h1><p>Wróć do ChatGPT i sprawdź połączenie.</p>")
    return RedirectResponse(CALLBACK+"?"+urlencode({"code":r["code"],"state":r["state"],"iss":ISSUER}),status_code=303,headers=NO)
COMMIT="""if redis.call('GET',KEYS[1]) ~= ARGV[1] then return 0 end
if redis.call('EXISTS',KEYS[2])~=0 or redis.call('EXISTS',KEYS[3])~=0 then return -1 end
redis.call('SET',KEYS[2],ARGV[2],'EX',120)
redis.call('SET',KEYS[3],ARGV[3],'EX',120)
redis.call('DEL',KEYS[1]); return 1"""
async def approve(request:Request):
    if request.headers.get("origin")!=BASE: return err("invalid_origin")
    try: f=await form(request)
    except (ValueError,UnicodeError): return err("invalid_request")
    flow=f.get("flow",""); proof=f.get("proof","")
    if not re.fullmatch(TOKEN_RE,flow) or not re.fullmatch(TOKEN_RE,proof): return err("invalid_request")
    fid=sha(flow); raw=rawget("flow",fid); data=decode_record(raw)
    receipt=get("receipt",fid)
    selected=receipt or data
    if not selected or not same(selected.get("proof",""),sha(proof)): return err("invalid_or_expired_session")
    if not verify_owner(f.get("owner_key",""),f.get("bridge_token","")):
        if not public_rate(request,"owner_login",12,6,300): return err("temporarily_unavailable",429)
        print("MAIL_OAUTH approval_rejected",flush=True)
        return err("invalid_owner_credentials",403)
    ov=owner_version()
    if receipt:
        if not valid_receipt(receipt) or not same(receipt.get("owner"),ov): return err("invalid_or_expired_session")
        return receipt_response(receipt)
    if not valid_flow(data): return err("invalid_or_expired_session")
    code=token(); record={"client":data["client"],"challenge":data["challenge"],"owner":ov}
    receipt={"code":code,"state":data["state"],"proof":sha(proof),"owner":ov}
    res=redis("EVAL",COMMIT,3,storage("flow",fid),storage("code",sha(code)),storage("receipt",fid),raw,json.dumps(record,separators=(",",":")),json.dumps(receipt,separators=(",",":")))
    if res!=1:
        receipt=get("receipt",fid)
        if not valid_receipt(receipt) or not same(receipt.get("proof"),sha(proof)) or not same(receipt.get("owner"),ov): return err("invalid_or_expired_session")
    print("MAIL_OAUTH approval_success",flush=True)
    return receipt_response(receipt)
# Consume the grant and create both credentials in a single Redis transaction.
# A collision or concurrent redemption cannot leave a half-issued token pair.
ROTATE="""if redis.call('GET',KEYS[4]) ~= ARGV[4] then return -2 end
if redis.call('GET',KEYS[1]) ~= ARGV[1] then return 0 end
if redis.call('EXISTS',KEYS[2])~=0 or redis.call('EXISTS',KEYS[3])~=0 then return -1 end
redis.call('SET',KEYS[2],ARGV[2],'EX',3600)
redis.call('SET',KEYS[3],ARGV[3],'EX',604800)
redis.call('EXPIRE',KEYS[4],tonumber(ARGV[5]))
redis.call('DEL',KEYS[1]); return 1"""
def issue(cid,ov,kind,grant,raw,client_raw):
    a=token(); r=token(); data={"client":cid,"owner":ov,"aud":RESOURCE,"iss":ISSUER,"scope":SCOPE}
    access={**data,"exp":int(time.time())+3600}
    result=redis("EVAL",ROTATE,4,storage(kind,sha(grant)),storage("access",sha(a)),storage("refresh",sha(r)),storage("client",sha(cid)),raw,json.dumps(access,separators=(",",":")),json.dumps(data,separators=(",",":")),client_raw,CLIENT_TTL)
    if result==-2:return err("invalid_client",401)
    if result==0:return err("invalid_grant")
    if result!=1:return err("temporarily_unavailable",503)
    event="diagnostic_token_success" if _DIAGNOSTIC_STORAGE.get() is not None else "token_success"
    print("MAIL_OAUTH "+event+" grant_type="+("refresh_token" if kind=="refresh" else "authorization_code"),flush=True)
    return JSONResponse({"access_token":a,"token_type":"Bearer","expires_in":3600,"scope":SCOPE,"refresh_token":r},headers=NO)
async def token_exchange(request:Request):
    try: f=await form(request)
    except (ValueError,UnicodeError): return err("invalid_request")
    cid=f.get("client_id","")
    if request.headers.get("authorization"): return err("invalid_client",401)
    client_raw=client_record(cid)
    if client_raw is None:return err("invalid_client",401)
    if f.get("resource",RESOURCE)!=RESOURCE or f.get("scope",SCOPE)!=SCOPE: return err("invalid_target")
    ov=owner_version()
    if not ov: return err("temporarily_unavailable",503)
    if f.get("grant_type")=="authorization_code":
        code=f.get("code",""); verifier=f.get("code_verifier","")
        if f.get("redirect_uri")!=CALLBACK or not re.fullmatch(TOKEN_RE,code) or not re.fullmatch(r"[A-Za-z0-9._~-]{43,128}",verifier): return err("invalid_grant")
        raw=rawget("code",sha(code));v=decode_record(raw)
        if not v or v.get("client")!=cid or not same(v.get("owner",""),ov) or not same(v.get("challenge",""),b64sha(verifier)): return err("invalid_grant")
        return issue(cid,ov,"code",code,raw,client_raw)
    if f.get("grant_type")=="refresh_token":
        r=f.get("refresh_token","")
        if not re.fullmatch(TOKEN_RE,r): return err("invalid_grant")
        raw=rawget("refresh",sha(r));v=decode_record(raw)
        if not v or v.get("client")!=cid or v.get("aud")!=RESOURCE or v.get("scope")!=SCOPE or v.get("iss")!=ISSUER or not same(v.get("owner",""),ov): return err("invalid_grant")
        return issue(cid,ov,"refresh",r,raw,client_raw)
    return err("unsupported_grant_type")
async def rotation_selftest():
    """Exercise real Redis and token_exchange without touching owner grants.

    This is called only from authenticated connection diagnostics. A random
    namespace prevents any fixture credential from authenticating a real MCP
    request. No token, key name, body or credential leaves the diagnostic.
    """
    from urllib.parse import urlencode
    if _DIAGNOSTIC_STORAGE.get() is not None:
        raise RuntimeError("Nested OAuth diagnostic")
    state={"prefix":PREFIX+"diagnostic:"+token()+":", "keys":set()}
    reset=_DIAGNOSTIC_STORAGE.set(state)
    checks={}
    async def exchange(params):
        raw=urlencode(params).encode("ascii")
        sent=False
        async def receive():
            nonlocal sent
            if sent:return {"type":"http.disconnect"}
            sent=True;return {"type":"http.request","body":raw,"more_body":False}
        return await token_exchange(Request({"type":"http","method":"POST","path":"/oauth/mail/token","headers":[(b"content-type",b"application/x-www-form-urlencoded")],"query_string":b""},receive))
    try:
        ov=owner_version()
        if not ov:raise RuntimeError("Owner configuration unavailable")
        cid="wp_mail_"+token();code=token();verifier=token()
        client_key=storage("client",sha(cid))
        put("client",sha(cid),{"redirect":CALLBACK},120)
        put("code",sha(code),{"client":cid,"challenge":b64sha(verifier),"owner":ov},120)
        request={"client_id":cid,"grant_type":"authorization_code","code":code,"code_verifier":verifier,"redirect_uri":CALLBACK}
        first=await exchange(request)
        checks["authorization_code_issued"]=first.status_code==200
        if not checks["authorization_code_issued"]:raise RuntimeError("Diagnostic code exchange failed")
        pair=json.loads(first.body)
        checks["authorization_code_replay_rejected"]=(await exchange(request)).status_code==400
        checks["client_ttl_restarted"]=CLIENT_TTL-10<=int(redis("TTL",client_key))<=CLIENT_TTL
        # Shorten only the synthetic client's registration to demonstrate renewal.
        if redis("EXPIRE",client_key,60)!=1:raise RuntimeError("Diagnostic TTL setup failed")
        refresh=pair["refresh_token"]
        request={"client_id":cid,"grant_type":"refresh_token","refresh_token":refresh}
        rotated=await exchange(request)
        checks["refresh_rotated"]=rotated.status_code==200
        if not checks["refresh_rotated"]:raise RuntimeError("Diagnostic refresh failed")
        fresh=json.loads(rotated.body)
        checks["refresh_and_access_changed"]=fresh["refresh_token"]!=refresh and fresh["access_token"]!=pair["access_token"]
        checks["refresh_replay_rejected"]=(await exchange(request)).status_code==400
        checks["refresh_renewed_client_ttl"]=CLIENT_TTL-10<=int(redis("TTL",client_key))<=CLIENT_TTL
        checks["new_access_valid_inside_namespace"]=valid_access_record(get("access",sha(fresh["access_token"])),ov)
        checks["namespace_isolated"]=all(k.startswith(state["prefix"]) for k in state["keys"])
    except Exception:
        checks["diagnostic_completed"]=False
    finally:
        try:
            keys=sorted(k for k in state["keys"] if k.startswith(state["prefix"]))
            if keys:redis("DEL",*keys)
            checks["synthetic_keys_removed"]=all(redis("GET",k) is None for k in keys)
        except Exception:
            checks["synthetic_keys_removed"]=False
        finally:_DIAGNOSTIC_STORAGE.reset(reset)
    return {"checks":checks,"passed":sum(v is True for v in checks.values()),"total":len(checks),"scope":"isolated_synthetic_redis_namespace"}


def register(app):
    app.add_api_route("/.well-known/oauth-protected-resource/mcp-mail",resource_metadata,methods=["GET"])
    app.add_api_route("/.well-known/oauth-authorization-server/oauth/mail",as_metadata,methods=["GET"])
    app.add_api_route("/oauth/mail/.well-known/oauth-authorization-server",as_metadata,methods=["GET"])
    app.add_api_route("/oauth/mail/register",register_client,methods=["POST"])
    app.add_api_route("/oauth/mail/authorize",authorize,methods=["GET"])
    app.add_api_route("/oauth/mail/approve",approve,methods=["POST"])
    app.add_api_route("/oauth/mail/token",token_exchange,methods=["POST"])
