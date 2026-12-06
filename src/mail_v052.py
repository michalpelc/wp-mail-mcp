"""Vercel-only WP Poczta v0.5.2. No Sites/Work bridge, test MCP or test OAuth routes."""
import os,json,re,time,hmac,hashlib,base64,html,logging,smtplib
from contextvars import ContextVar
from urllib.parse import urlencode,parse_qs,urlsplit
from fastapi import Request,Depends,HTTPException
from fastapi.responses import JSONResponse,RedirectResponse,Response
from cryptography.fernet import Fernet,InvalidToken
import mail_oauth_v05 as auth
import mail_mcp_v05 as mail
import mail_v04_core as core

VERSION="0.5.2"
COOKIE="__Host-wp_session"
SESSION_TTL=8*3600
TICKET_TTL=600
INTERNAL=ContextVar("wp_internal_dispatch",default=False)
# Never log internal query parameters, passwords, credentials or download tokens.
logging.getLogger("httpx").setLevel(logging.WARNING)
logging.getLogger("httpcore").setLevel(logging.WARNING)

def safe_next(v):
    return v if isinstance(v,str) and (v=="/panel" or re.fullmatch(r"/download/[A-Za-z0-9_-]{43}",v)) else "/panel"

def owner_session(v):
    return auth.valid_owner_record(v,auth.owner_version())

def session(request):
    s=request.cookies.get(COOKIE,"")
    if not re.fullmatch(auth.TOKEN_RE,s):return None
    try:
        d=auth.get("browser",auth.sha(s))
    except (ValueError,TypeError):
        return None
    from owner_session import valid_browser_record
    return d if valid_browser_record(d) else None

def cookie_set(response):
    s=auth.token()
    auth.put("browser",auth.sha(s),{"owner":auth.owner_version(),"exp":int(time.time())+SESSION_TTL},SESSION_TTL)
    response.set_cookie(COOKIE,s,max_age=SESSION_TTL,secure=True,httponly=True,samesite="lax",path="/")
    return response

def login_redirect(path):
    return RedirectResponse("/panel?"+urlencode({"next":safe_next(path)}),status_code=303,headers=auth.NO)

def cryptor(ticket):
    # Domain-separated key derived from the existing server-only bridge credential.
    key=hmac.new(os.environ["WP_BRIDGE_TOKEN"].encode(),("wp-download-password-v1:"+ticket).encode(),hashlib.sha256).digest()
    return Fernet(base64.urlsafe_b64encode(key))

def seal_password(ticket,pw):
    if not isinstance(pw,str) or not 1<=len(pw)<=1024:raise ValueError("Invalid archive password length")
    return cryptor(ticket).encrypt(pw.encode()).decode()

def unseal_password(ticket,value):
    return cryptor(ticket).decrypt(value.encode(),ttl=TICKET_TTL).decode()

def metadata():
    return JSONResponse({"issuer":auth.ISSUER,"authorization_endpoint":auth.ISSUER+"/authorize","token_endpoint":auth.ISSUER+"/token","registration_endpoint":auth.ISSUER+"/register","response_types_supported":["code"],"grant_types_supported":["authorization_code","refresh_token"],"code_challenge_methods_supported":["S256"],"token_endpoint_auth_methods_supported":["none"],"scopes_supported":[auth.SCOPE],"authorization_response_iss_parameter_supported":True},headers=auth.NO)

def configure_redis():
    for key,source in (("WP_SEND_REDIS_URL","WP_MAIL_REDIS_KV_REST_API_URL"),("WP_SEND_REDIS_TOKEN","WP_MAIL_REDIS_KV_REST_API_TOKEN")):
        if os.getenv(source) and not os.getenv(key):os.environ[key]=os.environ[source]

def diagnostics():
    from app import credentials,TLS
    d={"smtp_enabled":False,"signing_key_configured":len(os.getenv("WP_SEND_SIGNING_KEY",""))>=32,"redis_configured":bool(os.getenv("WP_SEND_REDIS_URL") and os.getenv("WP_SEND_REDIS_TOKEN")),"redis_atomic_claim":False,"redis_duplicate_blocked":False,"smtp_authenticated":False,"message_sent":False}
    try:
        nonce=auth.token();core.claim_nonce(nonce);d["redis_atomic_claim"]=True
        try:core.claim_nonce(nonce)
        except HTTPException as e:d["redis_duplicate_blocked"]=e.status_code in (409,410)
    except Exception:pass
    try:
        u,p=credentials()
        with smtplib.SMTP_SSL("smtp.wp.pl",465,context=TLS,timeout=10) as smtp:
            smtp.login(u,p);d["smtp_authenticated"]=True
    except Exception:pass
    return d

def swap(app,path,method,handler):
    matches=[r for r in app.router.routes if getattr(r,"path",None)==path and method in (getattr(r,"methods",None) or set())]
    if len(matches)!=1:raise RuntimeError("Unexpected route configuration: "+path)
    app.router.routes.remove(matches[0])
    app.add_api_route(path,handler,methods=[method],include_in_schema=False)
    return matches[0].endpoint

async def internal_call(original,app,method,path,args=None):
    if path in ("/mail/send","/mail/send/prepare"):return {"status":"disabled"},False
    flag=INTERNAL.set(True)
    try:return await original(app,method,path,args)
    finally:INTERNAL.reset(flag)

def small_selftest():
    # Executed only by authenticated connection_test, never changes mailbox.
    tests={}
    tests["local_redirect"]=safe_next("/panel")=="/panel"
    tests["external_redirect_rejected"]=safe_next("https://example.invalid") == "/panel"
    tests["protocol_relative_redirect_rejected"]=safe_next("//example.invalid") == "/panel"
    tests["path_traversal_rejected"]=safe_next("/download/../panel")=="/panel"
    tests["valid_download_path"]=safe_next("/download/"+"a"*43)=="/download/"+"a"*43
    tests["expired_session_rejected"]=not owner_session({"owner":auth.owner_version(),"exp":0})
    tests["wrong_owner_rejected"]=not owner_session({"owner":"wrong","exp":int(time.time())+60})
    tests["current_owner_session"]=owner_session({"owner":auth.owner_version(),"exp":int(time.time())+60})
    ticket=auth.token()
    enc=seal_password(ticket,"synthetic-test-password")
    tests["password_encrypted"]=enc!="synthetic-test-password" and "synthetic-test-password" not in enc
    tests["password_roundtrip"]=unseal_password(ticket,enc)=="synthetic-test-password"
    try:unseal_password(auth.token(),enc);tests["cross_ticket_decrypt_rejected"]=False
    except InvalidToken:tests["cross_ticket_decrypt_rejected"]=True
    try:unseal_password(ticket,enc[:-10]+"A"*10);tests["tampering_rejected"]=False
    except InvalidToken:tests["tampering_rejected"]=True
    r=Response();r.set_cookie(COOKIE,"synthetic",max_age=SESSION_TTL,secure=True,httponly=True,samesite="lax",path="/")
    header=r.headers["set-cookie"].lower()
    tests["cookie_flags"]=all(x in header for x in ("httponly","secure","samesite=lax","path=/","max-age=28800")) and "domain=" not in header
    tests["no_internal_context_by_default"]=not INTERNAL.get()
    return tests

def register(app,authorize):
    configure_redis()
    core.register(app,authorize)
    app.add_api_route("/mail/send/diagnostics",diagnostics,methods=["POST"],dependencies=[Depends(authorize)])
    # Keep the already-tested tool schema / transport, but replace its browser UI.
    mail.register_panel=lambda _app:None
    original_internal=mail.internal
    async def gated_internal(a,m,p,args=None):return await internal_call(original_internal,a,m,p,args)
    mail.internal=gated_internal
    mail.register(app)
    swap(app,"/.well-known/oauth-authorization-server/oauth/mail","GET",metadata)
    swap(app,"/oauth/mail/.well-known/oauth-authorization-server","GET",metadata)

    routes=[r for r in app.router.routes if getattr(r,"path",None)=="/mcp-mail"]
    if len(routes)!=1:raise RuntimeError("Unexpected MCP route")
    original_mcp=routes[0].endpoint
    app.router.routes.remove(routes[0])

    async def mcp(request:Request):
        if request.method!="POST":return await original_mcp(request)
        if not auth.check_token(request):return auth.auth_error()
        try:
            raw=await auth.bounded(request,250000)
            q=json.loads(raw)
        except (ValueError,UnicodeError):return mail.rpc_error(None,-32700,"Invalid JSON")
        params=q.get("params",{}) if isinstance(q,dict) else {}
        call=q.get("method")=="tools/call" if isinstance(q,dict) else False
        name=params.get("name") if isinstance(params,dict) and call else None
        args=params.get("arguments",{}) if isinstance(params,dict) else {}
        if name=="extract_archive" and isinstance(args,dict) and not args.get("password"):
            # Detect password requirement without exposing document data or guessing.
            ref={k:args[k] for k in ("folder","expected_uidvalidity","uid","index") if k in args}
            if all(k in ref for k in ("expected_uidvalidity","uid","index")):
                d,ok=await mail.internal(app,"POST","/mail/attachment/zip/list",ref)
                if ok and isinstance(d,dict):
                    member=[x for i,x in enumerate(d.get("members",[])) if isinstance(x,dict) and x.get("member_index",i)==args.get("member_index")]
                    if member and member[0].get("encrypted"):
                        return mail.rpc(q.get("id"),mail.text_result({"status":"password_required","password_type":"zip","message":"Ask the user in chat for this archive password; do not guess. Retry extract_archive with password."}))
        sent=False
        async def receive():
            nonlocal sent
            if not sent:
                sent=True
                return {"type":"http.request","body":raw,"more_body":False}
            return {"type":"http.disconnect"}
        response=await original_mcp(Request(request.scope,receive))
        if not isinstance(q,dict) or not call or response.status_code!=200:return response
        try:
            envelope=json.loads(response.body)
            content=envelope["result"]["content"]
            result=json.loads(content[0]["text"])
        except (KeyError,IndexError,TypeError,ValueError,AttributeError):return response
        if name=="connection_test" and result.get("status")=="VERCEL_MCP_MAIL_OK":
            checks=small_selftest()
            result.update({"version":VERSION,"browser_session_hours":8,"legacy_rest_external":False,"selftest":checks,"selftest_passed":sum(checks.values()),"selftest_total":len(checks)})
            return mail.rpc(q.get("id"),mail.text_result(result,not all(checks.values())))
        if name in ("download_attachment","extract_archive") and isinstance(result,dict) and isinstance(result.get("download_url"),str):
            url=urlsplit(result["download_url"])
            ticket=url.path.rsplit("/",1)[-1]
            if url.scheme!="https" or url.netloc!=auth.HOST or not re.fullmatch(auth.TOKEN_RE,ticket):return mail.rpc(q.get("id"),mail.text_result({"status":"invalid_download_ticket"},True))
            rec=auth.get("download",auth.sha(ticket))
            if not rec:return mail.rpc(q.get("id"),mail.text_result({"status":"expired_download_ticket"},True))
            if name=="extract_archive" and isinstance(args,dict) and args.get("password"):
                rec["encrypted_archive_password"]=seal_password(ticket,args["password"])
                key=auth.storage("download",auth.sha(ticket))
                # Never extend a ticket beyond its original TTL.
                ttl=int(auth.redis("TTL",key))
                if ttl<=0 or auth.redis("SET",key,json.dumps(rec,separators=(",",":")),"XX","EX",min(ttl,TICKET_TTL))!="OK":
                    return mail.rpc(q.get("id"),mail.text_result({"status":"expired_download_ticket"},True))
            result["delivery"]="Vercel browser session; automatic verified download. First login only if no active browser session. File passwords are handled in chat."
            return mail.rpc(q.get("id"),mail.text_result(result))
        return response

    app.add_api_route("/mcp-mail",mcp,methods=["POST","GET","DELETE"],include_in_schema=False)

    @app.middleware("http")
    async def external_boundary(request,call_next):
        # Security decisions must use the actual ASGI router path, not a URL
        # reconstructed from untrusted Host or request-target data.
        path=request.scope.get("path", "")
        if (path=="/mail" or path.startswith("/mail/")) and not INTERNAL.get():
            return auth.err("not_found",404)
        response=await call_next(request)
        if request.method=="POST" and path=="/oauth/mail/approve" and response.status_code==303:
            loc=response.headers.get("location","")
            u=urlsplit(loc)
            if u.scheme=="https" and u.netloc=="chatgpt.com" and u.path=="/connector_platform_oauth_redirect" and "code" in parse_qs(u.query):
                cookie_set(response)
        return response

    async def panel(request:Request):
        nxt=safe_next(request.query_params.get("next","/panel"))
        if session(request):
            if nxt!="/panel":return RedirectResponse(nxt,status_code=303,headers=auth.NO)
            st,ok=await mail.internal(app,"GET","/mail/status")
            d,dok=await mail.internal(app,"POST","/mail/send/diagnostics",{})
            data={"version":VERSION,"environment":"production","mcp":auth.RESOURCE,"sites_dependency":False,"work_dependency":False,"mail_status":mail.clean(st),"mail_status_ok":ok,"diagnostics":mail.clean(d),"diagnostics_ok":dok,"mcp_sending_enabled":False}
            return auth.page("WP Poczta – panel Vercel","<h1>WP Poczta – Vercel</h1><p>Aktywna sesja właściciela (maks. 8 godzin). Pobieranie plików nie wymaga ponownego wpisywania kluczy.</p><pre style='white-space:pre-wrap;background:#f1f5f9;padding:16px'>"+html.escape(json.dumps(data,ensure_ascii=False,indent=2))+"</pre><form method='post' action='/logout'><button>Wyloguj</button></form>")
        proof=auth.token()
        auth.put("panel",auth.sha(proof),{"next":nxt},600)
        return auth.page("WP Poczta – logowanie","<h1>WP Poczta – Vercel</h1><p>Zaloguj się jednokrotnie. Sesja działa przez 8 godzin w tej przeglądarce; nie przechowujemy kluczy w niej.</p><form method='post' action='/panel'><input type='hidden' name='proof' value='"+proof+"'>"+auth.credentials_fields()+"<button type='submit'>Zaloguj</button></form>")

    async def panel_login(request:Request):
        if request.headers.get("origin")!=auth.BASE:return auth.err("invalid_origin",403)
        try:f=await auth.form(request)
        except (ValueError,UnicodeError):return auth.err("invalid_request")
        from owner_session import panel_proof_ttl, claim_panel_proof
        proof=f.get("proof","")
        if not panel_proof_ttl(proof):return auth.err("expired_session")
        if not auth.verify_owner(f.get("owner_key",""),f.get("bridge_token","")):
            if not auth.public_rate(request,"panel_login",12,6,300):return auth.err("temporarily_unavailable",429)
            return auth.err("invalid_owner_credentials",403)
        if not claim_panel_proof(proof):return auth.err("expired_session")
        return cookie_set(RedirectResponse("/panel",status_code=303,headers=auth.NO))

    async def logout(request:Request):
        if request.headers.get("origin")!=auth.BASE:return auth.err("invalid_origin",403)
        s=request.cookies.get(COOKIE,"")
        if re.fullmatch(auth.TOKEN_RE,s):auth.redis("DEL",auth.storage("browser",auth.sha(s)))
        r=RedirectResponse("/panel",status_code=303,headers=auth.NO)
        r.delete_cookie(COOKIE,path="/",secure=True,httponly=True,samesite="lax")
        return r

    def download_page(ticket:str,request:Request):
        if not re.fullmatch(auth.TOKEN_RE,ticket):return auth.err("invalid_ticket",404)
        if not session(request):return login_redirect("/download/"+ticket)
        rec=auth.get("download",auth.sha(ticket))
        if not rec or not auth.same(rec.get("owner",""),auth.owner_version()):return auth.err("expired_ticket",404)
        nonce=auth.token()
        script="""<script nonce='NONCE'>
        const out=document.getElementById('status'),button=document.getElementById('download');
        async function run(){button.disabled=true;let offset=0,parts=[],total=null,hash=null,name='attachment';
        try {do{out.textContent='Pobieranie: '+offset+' bajtów';
          const r=await fetch(location.pathname+'/chunk',{method:'POST',credentials:'same-origin',headers:{'Content-Type':'application/json'},body:JSON.stringify({offset})});
          const d=await r.json();if(!r.ok||typeof d.data!=='string')throw Error(d.error||'Błąd pobierania');
          const a=Uint8Array.from(atob(d.data),c=>c.charCodeAt(0));
          if(total===null){total=d.total;hash=d.sha256;name=d.filename||name;}
          if(d.total!==total||d.sha256!==hash||d.offset!==offset||(!a.length&&total!==0)||offset+a.length>total||total>20000000)throw Error('Niespójne dane');
          parts.push(a);offset+=a.length;
        }while(offset<total);
        const all=new Uint8Array(total);let pos=0;for(const p of parts){all.set(p,pos);pos+=p.length;}
        const digest=Array.from(new Uint8Array(await crypto.subtle.digest('SHA-256',all)),x=>x.toString(16).padStart(2,'0')).join('');
        if(digest!==hash)throw Error('Niezgodny SHA-256');
        const url=URL.createObjectURL(new Blob([all],{type:'application/octet-stream'}));
        const a=document.createElement('a');a.href=url;a.download=name.replace(/[\\\\/]/g,'_');document.body.appendChild(a);a.click();a.remove();setTimeout(()=>URL.revokeObjectURL(url),60000);
        out.textContent='Pobrano. SHA-256 potwierdzony.';
        }catch(e){out.textContent='Nie pobrano: '+e.message;}finally{button.disabled=false;}
        }
        button.addEventListener('click',run);run();
        </script>""".replace("NONCE",nonce)
        csp="default-src 'none'; script-src 'nonce-"+nonce+"'; style-src 'unsafe-inline'; connect-src 'self'; form-action 'none'; frame-ancestors 'none'; base-uri 'none'"
        return auth.page("Pobierz załącznik","<h1>Pobieranie załącznika</h1><p>Aktywna sesja właściciela. Bez ponownego wpisywania kluczy.</p><p id='status'>Rozpoczynam pobieranie…</p><button id='download'>Pobierz ponownie</button><p><a href='/panel'>Panel</a></p>"+script,{"Content-Security-Policy":csp})

    async def download_chunk(ticket:str,request:Request):
        if request.headers.get("origin")!=auth.BASE:return auth.err("invalid_origin",403)
        if not session(request):return auth.err("session_expired",401)
        if not re.fullmatch(auth.TOKEN_RE,ticket):return auth.err("invalid_ticket",404)
        try:d=await auth.body_json(request,1024)
        except (ValueError,UnicodeError):return auth.err("invalid_request")
        if not isinstance(d,dict) or set(d)!={"offset"}:return auth.err("invalid_request")
        offset=d.get("offset")
        if type(offset)!=int or not 0<=offset<20000000:return auth.err("invalid_offset")
        rec=auth.get("download",auth.sha(ticket))
        if not rec or not auth.same(rec.get("owner",""),auth.owner_version()):return auth.err("expired_ticket",404)
        if not auth.rate("download:"+auth.sha(ticket),60,600):return auth.err("too_many_requests",429)
        args={**rec["args"],"offset":offset,"length":1000000}
        path="/mail/attachment/chunk"
        if rec["kind"]=="extract_archive":
            path="/mail/attachment/zip/chunk"
            if rec.get("encrypted_archive_password"):
                try:args["password"]=unseal_password(ticket,rec["encrypted_archive_password"])
                except (InvalidToken,UnicodeError):return auth.err("ticket_password_expired",409)
        obj,ok=await mail.internal(app,"POST",path,args)
        if not ok or not isinstance(obj,dict):return auth.err("attachment_unavailable",400)
        b=mail.byte_data(obj);total=obj.get("size_bytes");sha=obj.get("sha256")
        if b is None or type(total)!=int or not 0<=total<=20000000 or not isinstance(sha,str) or not re.fullmatch(r"[a-f0-9]{64}",sha) or not 0<=len(b)<=1000000 or offset+len(b)>total or (not b and total!=0):return auth.err("invalid_chunk_response",502)
        return JSONResponse({"data":base64.b64encode(b).decode(),"total":total,"offset":offset,"sha256":sha,"filename":str(obj.get("filename","attachment"))[:255]},headers=auth.NO)

    app.add_api_route("/panel",panel,methods=["GET"],include_in_schema=False)
    app.add_api_route("/panel",panel_login,methods=["POST"],include_in_schema=False)
    app.add_api_route("/logout",logout,methods=["POST"],include_in_schema=False)
    app.add_api_route("/download/{ticket}",download_page,methods=["GET"],include_in_schema=False)
    app.add_api_route("/download/{ticket}/chunk",download_chunk,methods=["POST"],include_in_schema=False)
