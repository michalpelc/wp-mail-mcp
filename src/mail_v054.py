"""v0.5.4 direct-download UX: one-use capability in URL fragment; verified attachment response."""
import hashlib,hmac,html,json,os,re,time
from urllib.parse import quote,parse_qs,urlsplit
from fastapi import Request
from fastapi.responses import HTMLResponse,Response,StreamingResponse
import mail_v053 as prev
import mail_v052 as stable
import mail_oauth_v05 as auth
import mail_mcp_v05 as mail

VERSION="0.5.4"
TTL=300
MAX_BYTES=20000000
CHUNK=1000000
KIND="direct-file-v1"
SHA_RE=r"[a-f0-9]{64}"
NO={**auth.NO,"Cache-Control":"no-store, private, max-age=0","Pragma":"no-cache","X-Robots-Tag":"noindex, nofollow, noarchive","X-Content-Type-Options":"nosniff"}

def requires_owner_session():
    value=os.getenv("WP_DOWNLOAD_REQUIRE_OWNER_SESSION","true")
    if value not in ("true","false"):
        raise ValueError("Invalid WP_DOWNLOAD_REQUIRE_OWNER_SESSION")
    return value=="true"


def delivery_message():
    policy=("Requires an active owner dashboard session; sign in once if needed, then reopen the link." if requires_owner_session() else "Bearer link; no dashboard login required.")
    return "Single-use private link, valid 5 minutes. "+policy+" Do not share. Password supplied in chat is reused only for this file."


def valid_cap(cap):
    return isinstance(cap,str) and re.fullmatch(auth.TOKEN_RE,cap) is not None

def valid_metadata(size,digest):
    return type(size)==int and 0<=size<=MAX_BYTES and isinstance(digest,str) and re.fullmatch(SHA_RE,digest) is not None

def valid_record(rec):
    return isinstance(rec,dict) and stable.owner_session({"owner":rec.get("owner",""),"exp":rec.get("exp",0)}) and valid_metadata(rec.get("size"),rec.get("sha256")) and rec.get("path") in ("/mail/attachment/chunk","/mail/attachment/zip/chunk") and isinstance(rec.get("args"),dict)

def make_record(name,args,result,cap):
    size=result.get("size_bytes");digest=result.get("sha256")
    if not valid_metadata(size,digest):return None
    ref={k:args[k] for k in ("folder","expected_uidvalidity","uid","index") if k in args}
    if not all(k in ref for k in ("expected_uidvalidity","uid","index")):return None
    ref["folder"]=ref.get("folder","INBOX")
    if not re.fullmatch(r"(INBOX|f_[A-Za-z0-9_-]{1,400})",str(ref["folder"])) or not re.fullmatch(r"\d{1,40}",str(ref["expected_uidvalidity"])) or not re.fullmatch(r"[1-9][0-9]{0,9}",str(ref["uid"])) or type(ref["index"])!=int or not 0<=ref["index"]<=10000:return None
    path="/mail/attachment/chunk"
    rec={"owner":auth.owner_version(),"exp":int(time.time())+TTL,"args":ref,"size":size,"sha256":digest,"filename":str(result.get("filename") or "attachment")[:255]}
    if name=="extract_archive":
        path="/mail/attachment/zip/chunk"
        m=args.get("member_index")
        if type(m)!=int or not 0<=m<=99:return None
        ref["member_index"]=m
        if args.get("password"):rec["sealed_password"]=stable.seal_password(cap,args["password"])
        if args.get("member_password"):rec["sealed_member_password"]=stable.seal_password(cap,args["member_password"])
    rec["path"]=path
    return rec

def disposition(filename):
    s=re.sub(r"[\x00-\x1f\x7f/\\]", "_",str(filename))[:255].strip(" .") or "attachment"
    fallback=re.sub(r"[^A-Za-z0-9._ -]","_",s)[:150].strip(" .") or "attachment"
    return 'attachment; filename="'+fallback+'"; filename*=UTF-8\'\''+quote(s,safe="")

def payload_ok(data,total,offset,size,digest,expected_digest):
    return isinstance(data,bytes) and type(total)==int and total==size and isinstance(digest,str) and hmac.compare_digest(digest,expected_digest) and 0<=len(data)<=CHUNK and offset+len(data)<=size and (len(data)>0 or size==0)

def landing():
    nonce=auth.token()
    script="""<script nonce="NONCE">
    (()=>{const s=document.getElementById('status');let started=false;
    function start(){if(started||document.visibilityState==='hidden')return;
    const token=location.hash.slice(1);
    if(!/^[A-Za-z0-9_-]{43}$/.test(token)){s.textContent='Link jest nieprawidłowy lub już wykorzystany. Poproś w czacie o nowy.';return;}
    started=true;history.replaceState(null,'',location.pathname);
    s.textContent='Pobieranie pliku… Jeżeli przeglądarka nie pobierze pliku, poproś w czacie o nowy link.';
    const f=document.createElement('form');f.method='POST';f.action='/fetch-file';
    const i=document.createElement('input');i.type='hidden';i.name='capability';i.value=token;f.appendChild(i);document.body.appendChild(f);f.submit();i.remove();f.remove();}
    document.addEventListener('visibilitychange',start);start();})();
    </script>""".replace("NONCE",nonce)
    csp="default-src 'none'; script-src 'nonce-"+nonce+"'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'"
    return HTMLResponse("<!doctype html><html lang='pl'><head><meta charset='utf-8'><meta name='viewport' content='width=device-width, initial-scale=1'><title>Pobieranie</title></head><body style='font-family:system-ui;max-width:640px;margin:12vh auto;padding:16px'><p id='status'>Rozpoczynam pobieranie…</p><noscript>Włącz JavaScript i otwórz nowy link z czatu.</noscript>"+script+"</body></html>",headers={**NO,"Content-Security-Policy":csp,"Referrer-Policy":"strict-origin","X-Frame-Options":"DENY"})

def fail(code,status):
    return Response({"invalid_origin":"Niedozwolone żądanie.","expired":"Link wygasł lub został już wykorzystany. Poproś w czacie o nowy.","unavailable":"Nie udało się pobrać pliku. Poproś w czacie o nowy link.","integrity":"Weryfikacja integralności pliku nie powiodła się. Poproś w czacie o nowy link."}.get(code,"Nieprawidłowy link."),status_code=status,media_type="text/plain",headers=NO)

async def redeem(app,request):
    # No capability in request URL or logging; browser sends it only in POST body.
    if request.headers.get("origin")!=auth.BASE:return fail("invalid_origin",403)
    if request.headers.get("sec-fetch-site","same-origin")!="same-origin":return fail("invalid_origin",403)
    if request.headers.get("content-type","").split(";")[0]!="application/x-www-form-urlencoded":return fail("invalid",400)
    try:
        raw=await auth.bounded(request,1024)
        q=parse_qs(raw.decode("ascii"),strict_parsing=True,max_num_fields=1)
        if set(q)!={"capability"} or len(q["capability"])!=1:return fail("invalid",400)
        cap=q["capability"][0]
    except (ValueError,UnicodeError):return fail("invalid",400)
    if not valid_cap(cap):return fail("invalid",404)
    # GETDEL atomic claim: no replay, including simultaneous clicks.
    rec=auth.get(KIND,auth.sha(cap),True)
    if not valid_record(rec):return fail("expired",410)
    args=dict(rec["args"])
    try:
        if rec.get("sealed_password"):args["password"]=stable.unseal_password(cap,rec["sealed_password"])
        if rec.get("sealed_member_password"):args["member_password"]=stable.unseal_password(cap,rec["sealed_member_password"])
    except Exception:return fail("unavailable",400)
    size=rec["size"];sha=rec["sha256"];pos=0;parts=[];digest=hashlib.sha256()
    # Read bounded chunks through private in-process API. Never persist content.
    # Fully verify before returning even the first byte to the browser.
    while True:
        obj,ok=await mail.internal(app,"POST",rec["path"],{**args,"offset":pos,"length":CHUNK})
        if not ok or not isinstance(obj,dict):return fail("unavailable",502)
        b=mail.byte_data(obj)
        if not payload_ok(b,obj.get("size_bytes"),pos,size,obj.get("sha256"),sha):return fail("integrity",502)
        parts.append(b);digest.update(b);pos+=len(b)
        if pos==size:break
        if len(parts)>MAX_BYTES//CHUNK+2:return fail("unavailable",502)
    if not hmac.compare_digest(digest.hexdigest(),sha):return fail("integrity",502)
    print("MAIL_DIRECT_DOWNLOAD verified",flush=True)
    return StreamingResponse(iter(parts),media_type="application/octet-stream",headers={**NO,"Content-Disposition":disposition(rec["filename"]),"Content-Length":str(size),"Content-Security-Policy":"default-src 'none'; sandbox","X-Frame-Options":"DENY"})

def checks():
    cap=auth.token();raw=b"synthetic test";sha=hashlib.sha256(raw).hexdigest()
    a={"folder":"INBOX","expected_uidvalidity":"1","uid":"1","index":0,"member_index":0,"password":"synthetic"}
    rec=make_record("extract_archive",a,{"size_bytes":len(raw),"sha256":sha,"filename":"test.pdf"},cap)
    before=valid_record(rec)
    auth.put(KIND,auth.sha(cap),rec,30)
    first=auth.get(KIND,auth.sha(cap),True)
    second=auth.get(KIND,auth.sha(cap),True)
    try:
        result={
         "valid_capability":valid_cap(cap),
         "malformed_capability_rejected":not valid_cap("../"+cap),
         "negative_size_rejected":not valid_metadata(-1,sha),
         "oversize_rejected":not valid_metadata(MAX_BYTES+1,sha),
         "invalid_digest_rejected":not valid_metadata(1,"bad"),
         "valid_record":before,
         "wrong_owner_rejected":not valid_record({**rec,"owner":"wrong"}),
         "expired_record_rejected":not valid_record({**rec,"exp":0}),
         "atomic_claim_first":first==rec,
         "atomic_claim_replay_rejected":second is None,
         "secret_encrypted":"synthetic" not in json.dumps(rec) and stable.unseal_password(cap,rec["sealed_password"])=="synthetic",
         "valid_chunk":payload_ok(raw,len(raw),0,len(raw),sha,sha),
         "mismatched_chunk_rejected":not payload_ok(raw,len(raw),0,len(raw),"0"*64,sha),
         "overflow_rejected":not payload_ok(raw,len(raw),1,len(raw),sha,sha),
         "header_injection_rejected":"\r" not in disposition("test\r\nx: y.pdf") and "\n" not in disposition("test\r\nx: y.pdf"),
         "attachment_disposition":disposition("załącznik.pdf").startswith("attachment;") and "filename*=UTF-8" in disposition("załącznik.pdf"),
         "no_capability_in_landing":cap.encode() not in landing().body,
         "landing_no_cache":"no-store" in landing().headers["cache-control"],
        }
        return result
    finally:auth.redis("DEL",auth.storage(KIND,auth.sha(cap)))

def register(app,authorize):
    prev.VERSION=VERSION
    prev.register(app,authorize)
    matches=[r for r in app.router.routes if getattr(r,"path",None)=="/mcp-mail"]
    if len(matches)!=1:raise RuntimeError("Unexpected MCP route")
    endpoint=matches[0].endpoint
    app.router.routes.remove(matches[0])
    async def mcp(request:Request):
        if request.method!="POST":return await endpoint(request)
        if not auth.check_token(request):return auth.auth_error()
        try:
            raw=await auth.bounded(request,250000);q=json.loads(raw)
        except (ValueError,UnicodeError):return mail.rpc_error(None,-32700,"Invalid JSON")
        sent=False
        async def receive():
            nonlocal sent
            if not sent:
                sent=True;return {"type":"http.request","body":raw,"more_body":False}
            return {"type":"http.disconnect"}
        response=await endpoint(Request(request.scope,receive))
        if not isinstance(q,dict) or q.get("method")!="tools/call" or response.status_code!=200:return response
        p=q.get("params",{});name=p.get("name") if isinstance(p,dict) else None
        args=p.get("arguments",{}) if isinstance(p,dict) else {}
        try:
            envelope=json.loads(response.body);result=json.loads(envelope["result"]["content"][0]["text"])
        except (KeyError,IndexError,TypeError,ValueError,AttributeError):return response
        if not isinstance(result,dict):return response
        if name=="connection_test" and result.get("status")=="VERCEL_MCP_MAIL_OK":
            c=checks();result.update({"direct_download":True,"download_link_ttl_seconds":TTL,"download_selftest":c,"download_selftest_passed":sum(c.values()),"download_selftest_total":len(c)})
            return mail.rpc(q.get("id"),mail.text_result(result,not all(c.values()) or result.get("selftest_passed")!=result.get("selftest_total") or result.get("attachment_selftest_passed")!=result.get("attachment_selftest_total")))
        if name not in ("download_attachment","extract_archive") or not isinstance(result.get("download_url"),str) or not isinstance(args,dict):return response
        cap=auth.token();rec=make_record(name,args,result,cap)
        if not rec:return mail.rpc(q.get("id"),mail.text_result({"status":"download_not_available","message":"File size or metadata outside supported bounds."},True))
        auth.put(KIND,auth.sha(cap),rec,TTL)
        old=urlsplit(result["download_url"])
        if old.netloc==auth.HOST and old.path.startswith("/download/"):
            oldcap=old.path.rsplit("/",1)[-1]
            if valid_cap(oldcap):auth.redis("DEL",auth.storage("download",auth.sha(oldcap)))
        result.update({"download_url":auth.BASE+"/fetch-file#"+cap,"delivery":delivery_message(),"expires_in":TTL})
        return mail.rpc(q.get("id"),mail.text_result(result))
    app.add_api_route("/mcp-mail",mcp,methods=["POST","GET","DELETE"],include_in_schema=False)
    # Retire prior browser-login download routes. Panel still requires auth.
    for route in list(app.router.routes):
        if getattr(route,"path",None) in ("/download/{ticket}","/download/{ticket}/chunk"):app.router.routes.remove(route)
    app.add_api_route("/fetch-file",landing,methods=["GET"],include_in_schema=False)
    async def post_file(request:Request):return await redeem(app,request)
    app.add_api_route("/fetch-file",post_file,methods=["POST"],include_in_schema=False)
