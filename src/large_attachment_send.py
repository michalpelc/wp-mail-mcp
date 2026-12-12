"""v0.6.9 large-attachment pipeline.

Preview reads the exact file bytes as a bounded stream and stores only an
owner-bound digest in Redis. On an explicitly approved browser click all
files are fetched again, checked, and MIME-encoded to an unlinked temporary
file. Only the verified complete MIME stream is submitted over SMTP TLS.
No persistent attachment storage, no redirect following, no automatic retry.
"""
from __future__ import annotations
import read_guard as guard

import base64
import contextvars
import hashlib
import hmac
import html
import json
import os
import re
import smtplib
import tempfile
import time
import zlib
from email import policy
from email.message import EmailMessage
from urllib.parse import parse_qs, urlsplit

import httpx
from cryptography.fernet import InvalidToken
from fastapi import HTTPException, Request
from starlette.concurrency import run_in_threadpool

import chat_file_send as legacy
import english_ui as ui
import file_input_compat as compat
import mail_oauth_v05 as auth
import owner_send as sending
import owner_send_once as once

VERSION="0.6.9"
PATH="/send-files-v2"
PURPOSE="chat-file-smtp-v2"
TTL=300
MAX_FILES=20
MAX_RAW=100_000_000
MAX_BODY=50_000
MAX_TOKEN=48_000
MAX_UNSEALED=220_000
CHUNK=57*2048
DEFAULT_WIRE=100_000_000
TOKEN_RE=r"[A-Za-z0-9_=-]{1,48000}\.[a-f0-9]{64}"
ORIGINAL_URL=compat.validate_url
ORIGINAL_RATE=auth.rate
DIAGNOSTIC_SCOPE=contextvars.ContextVar("attachment_diagnostic_scope",default="")

def scoped_rate(kind,limit,seconds):
    scope=DIAGNOSTIC_SCOPE.get()
    if scope and kind in ("chat-file-prepare","chat-file-confirm","single-click-confirm","chat-file-navigation","single-click-navigation"):
        kind=kind+"-diag-"+scope
    return ORIGINAL_RATE(kind,limit,seconds)

def safe_url(value):
    try:
        return ORIGINAL_URL(value)
    except HTTPException as exc:
        # A diagnostic exposes only a normalized storage-account hostname,
        # not signed URLs, paths, query strings, IDs, or file contents.
        if isinstance(value,str):
            try:
                p=urlsplit(value); host=p.hostname or ""
                if re.fullmatch(r"[a-z0-9]{3,24}\.blob\.core\.windows\.net",host):
                    if host!=compat.AZURE_HOST:
                        raise HTTPException(422,"Unapproved Azure delivery hostname: "+host) from None
                    raise HTTPException(422,"Known Azure hostname; signed read-only URL validation failed") from None
            except ValueError:
                pass
        raise exc from None

def install():
    compat.VERSION=VERSION
    compat.validate_url=safe_url
    auth.rate=scoped_rate

def configured_wire():
    raw=os.getenv("WP_OUTGOING_MAX_WIRE_BYTES",str(DEFAULT_WIRE))
    try: value=int(raw)
    except ValueError: value=DEFAULT_WIRE
    return max(1_000_000,min(DEFAULT_WIRE,value))

def effective_wire(advertised=None):
    cap=configured_wire()
    if type(advertised) is int and advertised>0:
        cap=min(cap,advertised)
    return cap

def encoded_bytes(n):
    if type(n) is not int or n<0: raise ValueError("Invalid byte count")
    chars=4*((n+2)//3)
    return chars+2*((chars+75)//76)

def normalize(value):
    if not isinstance(value,dict) or set(value)-{"to","cc","bcc","subject","body","files"} or not {"to","subject","body","files"}<=set(value):
        raise HTTPException(422,"Invalid attachment draft")
    body=value["body"]
    if not isinstance(body,str) or not body.strip() or "\0" in body:
        raise HTTPException(422,"Invalid message body")
    try:
        if len(body.encode("utf-8"))>MAX_BODY: raise ValueError
    except (ValueError,UnicodeError):
        raise HTTPException(413,"Message body exceeds 50000 UTF-8 bytes") from None
    # Retain all established recipient/subject/header validation; expand only
    # the attachment message body. Do not change the plain-send validator.
    draft=sending.normalize({**{k:v for k,v in value.items() if k not in ("files","body")},"body":"Attachment message"})
    draft["body"]=body
    return draft

def mime_prefix(draft,nonce,sender,boundary):
    msg,recipients=sending.make_message(draft,nonce,sender)
    msg.make_mixed()
    msg.set_boundary(boundary)
    wire=msg.as_bytes(policy=policy.SMTP)
    ending=("--"+boundary+"--\r\n").encode("ascii")
    if not wire.endswith(ending): raise HTTPException(503,"MIME assembly failed")
    return wire[:-len(ending)],recipients,ending

def part_header(ref,boundary):
    part=EmailMessage(policy=policy.SMTP)
    part.set_type(ref["mime_type"])
    part["Content-Transfer-Encoding"]="base64"
    part.add_header("Content-Disposition","attachment",filename=ref["file_name"])
    return ("--"+boundary+"\r\n").encode("ascii")+part.as_bytes(policy=policy.SMTP).split(b"\r\n\r\n",1)[0]+b"\r\n\r\n"

def estimate_wire(draft,nonce,sender,refs):
    boundary="wp-"+nonce
    prefix,_,ending=mime_prefix(draft,nonce,sender,boundary)
    return len(prefix)+len(ending)+sum(len(part_header(r,boundary))+encoded_bytes(r["size_bytes"]) for r in refs)

def stream_file(ref,budget,sink=None,client=None,deadline=None):
    compat.validate_url(ref["download_url"])
    if type(budget) is not int or not 0<=budget<=MAX_RAW: raise HTTPException(413,"Invalid attachment budget")
    deadline=deadline or time.monotonic()+80
    owned=client is None
    if owned: client=httpx.Client(timeout=httpx.Timeout(12,connect=5),follow_redirects=False,trust_env=False)
    digest=hashlib.sha256(); count=0
    try:
        with client.stream("GET",ref["download_url"],headers={"Accept-Encoding":"identity"}) as response:
            if response.status_code!=200: raise HTTPException(424,"Temporary ChatGPT file unavailable or expired")
            if response.headers.get("content-encoding","identity").lower()!="identity":
                raise HTTPException(422,"Unsupported content encoding")
            declared=response.headers.get("content-length")
            if declared is not None and (not declared.isascii() or not declared.isdigit() or int(declared)>budget):
                raise HTTPException(413,"Attachment exceeds the remaining size budget")
            for chunk in response.iter_raw(chunk_size=CHUNK):
                if time.monotonic()>deadline: raise HTTPException(504,"Attachment processing deadline exceeded")
                count+=len(chunk)
                if count>budget: raise HTTPException(413,"Attachment exceeds the remaining size budget")
                digest.update(chunk)
                if sink is not None: sink(chunk)
            if declared is not None and count!=int(declared):
                raise HTTPException(424,"Incomplete attachment transfer")
        return count,digest.hexdigest()
    except HTTPException: raise
    except Exception: raise HTTPException(424,"Temporary ChatGPT file retrieval failed") from None
    finally:
        if owned: client.close()

def manifest(inputs,draft,nonce,sender,cap,fetch=stream_file):
    if not isinstance(inputs,list) or not 1<=len(inputs)<=MAX_FILES:
        raise HTTPException(422,"Select between 1 and 20 ChatGPT files")
    seen=set(); result=[]; total=0; deadline=time.monotonic()+80
    for value in inputs:
        ref=legacy.validate_file(value)
        if ref["file_id"] in seen: raise HTTPException(422,"Duplicate file selection")
        seen.add(ref["file_id"])
        # Base64 wire budget is enforced before downloading an oversized file.
        fixed=estimate_wire(draft,nonce,sender,result+[{**ref,"size_bytes":0}])
        if fixed>cap: raise HTTPException(413,"Message headers exceed SMTP size budget")
        lo,hi=0,MAX_RAW-total
        while lo<hi:
            mid=(lo+hi+1)//2
            if encoded_bytes(mid)<=cap-fixed: lo=mid
            else: hi=mid-1
        size,sha=fetch(ref,lo,deadline=deadline)
        if type(size) is not int or not 0<=size<=lo or not re.fullmatch(r"[a-f0-9]{64}",sha):
            raise HTTPException(413,"Invalid attachment size or integrity")
        total+=size
        result.append({**ref,"size_bytes":size,"sha256":sha})
    if estimate_wire(draft,nonce,sender,result)>cap:
        raise HTTPException(413,"Encoded email exceeds SMTP size budget")
    return result

def fingerprint(record):
    return sending.fingerprint(record)

def seal(record):
    raw=sending.canonical(record)
    if len(raw)>MAX_UNSEALED: raise HTTPException(413,"Attachment reference manifest too large")
    token=sending.cipher().encrypt(zlib.compress(raw,level=6)).decode()
    if len(token)>MAX_TOKEN: raise HTTPException(413,"Approval link is too large; send fewer files")
    return token

def unseal(value):
    if not isinstance(value,str) or not re.fullmatch(TOKEN_RE,value):
        guard.event("approval","invalid_format","unseal",status=400)
        raise HTTPException(400,"Invalid attachment approval link")
    token,sig=value.rsplit(".",1)
    if not hmac.compare_digest(sig,once.signature(token)):
        guard.event("approval","invalid_signature","unseal",status=403)
        raise HTTPException(403,"Invalid attachment approval signature")
    try:
        compressed=sending.cipher().decrypt(token.encode(),ttl=TTL)
        dec=zlib.decompressobj()
        raw=dec.decompress(compressed,MAX_UNSEALED+1)
        if len(raw)>MAX_UNSEALED or not dec.eof or dec.unused_data or dec.unconsumed_tail: raise ValueError
        record=json.loads(raw)
        if set(record)!={"draft","files","owner","nonce","exp","purpose","wire_cap"} or record["purpose"]!=PURPOSE:
            raise ValueError
        if not auth.same(record["owner"],auth.owner_version()) or not re.fullmatch(auth.TOKEN_RE,record["nonce"]) or type(record["exp"]) is not int or record["exp"]<=time.time(): raise ValueError
        if type(record["wire_cap"]) is not int or not 0<record["wire_cap"]<=DEFAULT_WIRE: raise ValueError
        refs=record["files"]
        if not isinstance(refs,list) or not 1<=len(refs)<=MAX_FILES: raise ValueError
        if normalize({**record["draft"],"files":refs})!=record["draft"]: raise ValueError
        seen=set(); total=0
        for item in refs:
            if set(item)!={"file_id","file_name","mime_type","download_url","size_bytes","sha256"}: raise ValueError
            checked=legacy.validate_file({k:item[k] for k in legacy.FILE_SCHEMA["properties"]})
            if any(checked[k]!=item[k] for k in checked) or item["file_id"] in seen: raise ValueError
            seen.add(item["file_id"])
            if type(item["size_bytes"]) is not int or item["size_bytes"]<0 or not re.fullmatch(r"[a-f0-9]{64}",item["sha256"]): raise ValueError
            total+=item["size_bytes"]
        if total>MAX_RAW: raise ValueError
        return record
    except (ValueError,TypeError,KeyError,AttributeError,InvalidToken,zlib.error,HTTPException) as exc:
        guard.event("approval","invalid_or_expired_cipher" if isinstance(exc,InvalidToken) else "invalid_record","unseal",status=410)
        raise HTTPException(410,"Attachment approval expired or invalid") from None

def prepare(value,fetch=stream_file,limit_probe=legacy.smtp_limit,credentials=None):
    if not sending.enabled(): raise HTTPException(403,"Owner-approved SMTP is disabled")
    draft=normalize(value)
    if not auth.rate("chat-file-prepare",10,300): raise HTTPException(429,"Too many attachment drafts")
    if credentials is None:
        from app import credentials
    sender,_=credentials()
    smtp=limit_probe()
    if not smtp.get("authenticated"): raise HTTPException(503,"SMTP unavailable")
    cap=effective_wire(smtp.get("advertised_size_bytes"))
    nonce=auth.token()
    refs=manifest(value["files"],draft,nonce,sender,cap,fetch)
    record={"draft":draft,"files":refs,"owner":auth.owner_version(),"nonce":nonce,"exp":int(time.time())+TTL,"purpose":PURPOSE,"wire_cap":cap}
    token=seal(record)
    auth.put(legacy.PENDING,auth.sha(nonce),{"owner":record["owner"],"digest":fingerprint(record),"exp":record["exp"]},TTL)
    return {"status":"awaiting_owner_approval","message_sent":False,
            "direct_send_url":auth.BASE+PATH+"#"+once.direct_token(token),
            "confirmation_token":nonce,"expires_in_seconds":TTL,
            "preview":{**draft,"chat_attachments":legacy.public_files(refs)},
            "total_attachment_bytes":sum(r["size_bytes"] for r in refs),
            "estimated_mime_bytes":estimate_wire(draft,nonce,sender,refs),
            "effective_smtp_wire_cap_bytes":cap,
            "smtp_advertised_size_bytes":smtp.get("advertised_size_bytes"),
            "message":"Show exact recipients, subject, body, attachment names, sizes and hashes in chat. Do not open the link yourself. The user must click Send Message. No email has been sent."}

def pending(record):
    current=auth.get(legacy.PENDING,auth.sha(record["nonce"]))
    if not auth.valid_owner_record(current,auth.owner_version()) or not auth.same(current.get("digest",""),fingerprint(record)):
        guard.event("approval","pending_mismatch","pending",status=410)
        raise HTTPException(410,"Attachment approval expired or already used")
    return current

def set_result(record,state,refused=None):
    value={"owner":auth.owner_version(),"status":state,"digest":fingerprint(record),"refused_recipient_count":refused}
    if auth.redis("SET",auth.storage(legacy.RESULT,auth.sha(record["nonce"])),json.dumps(value,separators=(",",":")),"EX",900)!="OK":
        raise HTTPException(503,"Delivery status unavailable; do not retry")

class Encoder:
    def __init__(self,out):
        self.out=out;self.tail=b""
    def write(self,chunk):
        block=self.tail+chunk
        complete=len(block)//57*57
        self.tail=block[complete:]
        if complete:
            coded=base64.b64encode(block[:complete])
            self.out.write(b"\r\n".join(coded[i:i+76] for i in range(0,len(coded),76))+b"\r\n")
    def finish(self):
        if self.tail: self.out.write(base64.b64encode(self.tail)+b"\r\n")
        self.tail=b""

def build_wire(record,sender,out,fetch=stream_file):
    cap=min(record["wire_cap"],configured_wire())
    boundary="wp-"+record["nonce"]
    prefix,recipients,ending=mime_prefix(record["draft"],record["nonce"],sender,boundary)
    if estimate_wire(record["draft"],record["nonce"],sender,record["files"])>cap:
        raise HTTPException(413,"Encoded email exceeds SMTP size budget")
    out.write(prefix);deadline=time.monotonic()+80
    for ref in record["files"]:
        out.write(part_header(ref,boundary))
        encoder=Encoder(out)
        size,sha=fetch(ref,ref["size_bytes"],sink=encoder.write,deadline=deadline)
        if size!=ref["size_bytes"] or not hmac.compare_digest(sha,ref["sha256"]):
            raise HTTPException(409,"Attachment changed after preview")
        encoder.finish()
        if out.tell()>cap: raise HTTPException(413,"Encoded email exceeds SMTP size budget")
    out.write(ending);size=out.tell()
    if size>cap: raise HTTPException(413,"Encoded email exceeds SMTP size budget")
    out.seek(0)
    return recipients,size

def smtp_transport(sender,password,recipients,stream,size):
    from app import TLS
    with smtplib.SMTP_SSL("smtp.wp.pl",465,context=TLS,timeout=25) as smtp:
        smtp.login(sender,password)
        advertised=smtp.esmtp_features.get("size","")
        if advertised.isdigit() and int(advertised)>0 and size>int(advertised):
            return "message_too_large",0
        opts=["size="+str(size)] if smtp.has_extn("size") else []
        code,_=smtp.mail(sender,options=opts)
        if code!=250: return "rejected_by_smtp",len(recipients)
        refused=0
        for addr in recipients:
            code,_=smtp.rcpt(addr)
            if code not in (250,251): refused+=1
        if refused==len(recipients): return "rejected_by_smtp",refused
        code,_=smtp.docmd("DATA")
        if code!=354: return "rejected_by_smtp",len(recipients)
        # Each line is already canonical CRLF; dot-stuff exactly once.
        # Bounded batches avoid smtplib.sendmail's full-message copies.
        stream.seek(0)
        deadline=time.monotonic()+100
        while True:
            if time.monotonic()>deadline: raise TimeoutError("SMTP transfer deadline")
            lines=stream.readlines(128*1024)
            if not lines: break
            smtp.send(b"".join((b"."+line) if line.startswith(b".") else line for line in lines))
        smtp.send(b".\r\n")
        code,_=smtp.getreply()
        if code!=250: return "rejected_by_smtp",len(recipients)
        return ("partially_accepted_by_smtp" if refused else "accepted_by_smtp"),refused

def send_once(record,fetch=stream_file,transport=smtp_transport,credentials=None):
    expected=pending(record)
    if auth.get(legacy.PENDING,auth.sha(record["nonce"]),True)!=expected:
        raise HTTPException(410,"Attachment approval already used")
    set_result(record,"delivery_in_progress")
    if credentials is None:
        from app import credentials
    # Anonymous temporary file: removed automatically on close, never uploaded
    # to persistent storage. SMTP is not opened until every file is verified.
    try:
        with tempfile.TemporaryFile(mode="w+b") as out:
            try:
                sender,password=credentials()
                recipients,size=build_wire(record,sender,out,fetch)
            except HTTPException as exc:
                state="message_too_large" if exc.status_code==413 else "attachment_unavailable"
                set_result(record,state);return state
            except Exception:
                set_result(record,"attachment_unavailable");return "attachment_unavailable"
            try:
                state,refused=transport(sender,password,recipients,out,size)
            except Exception:
                set_result(record,"delivery_uncertain");return "delivery_uncertain"
            set_result(record,state,refused)
            return state
    except HTTPException: raise
    except Exception:
        set_result(record,"delivery_uncertain");return "delivery_uncertain"

def status(value):
    result=legacy.status(value)
    if result["status"] in ("rejected_by_smtp","attachment_unavailable","message_too_large"):
        result["message_sent"]=False
    return result

def page(proof="",reason="Preparing delivery..."):
    nonce=auth.token()
    script="""<script nonce="NONCE">
(() => {
    const proof='PROOF', token=location.hash.slice(1), status=document.getElementById('status');
    let started=false;
    function start(){
      if(started || !proof || document.visibilityState!=='visible' || window.top!==window.self) return;
      if(!/^[A-Za-z0-9_=-]{1,48000}\\.[a-f0-9]{64}$/.test(token)){status.textContent='Invalid or expired link. Request a new draft.';return;}
      started=true;history.replaceState(null,'',location.pathname);
      status.textContent='Verifying attachments and sending message...';
      fetch('/send-files-v2',{method:'POST',credentials:'same-origin',cache:'no-store',headers:{'Content-Type':'application/x-www-form-urlencoded'},body:new URLSearchParams({sealed:token,proof})})
        .then(async r=>{const x=await r.json();finishDelivery(r,x)})
        .catch(()=>{status.textContent='Delivery status is uncertain. Check your mailbox before trying again.'});
    }
DELIVERY_RESULT_HANDLER
    document.addEventListener('visibilitychange',start);start();
})();
</script>""".replace("NONCE",nonce).replace("PROOF",proof).replace("DELIVERY_RESULT_HANDLER", ui.DELIVERY_RESULT_HANDLER)
    csp="default-src 'none'; script-src 'nonce-"+nonce+"'; connect-src 'self'; style-src 'unsafe-inline'; frame-ancestors 'none'; base-uri 'none'"
    return ui.page("WP Mail — attachment delivery","<p id='status' role='status'>"+html.escape(reason)+"</p><p><a href='/panel'>Owner dashboard</a></p><noscript>JavaScript required. No message sent.</noscript>"+script,csp=csp)

async def landing(request:Request):
    import send_policy
    if not send_policy.one_click(): return page(reason="Owner-approved SMTP is disabled.")
    if not once.user_navigation(request): return page(reason="No explicit browser click detected. No message sent.")
    try:
        sid=once.session_id(request)
        if not auth.rate("chat-file-navigation",20,300): raise HTTPException(429,"Too many send requests")
        proof=await run_in_threadpool(once.issue_proof,sid)
        return page(proof)
    except HTTPException as exc: return page(reason=str(exc.detail)+". No message sent.")
    except Exception: return page(reason="Could not start delivery. No message sent.")

async def redeem(request:Request,delivery=send_once):
    try:
        if not sending.enabled(): raise HTTPException(403,"Owner-approved SMTP is disabled")
        if request.headers.get("origin")!=auth.BASE or request.headers.get("sec-fetch-site")!="same-origin":
            raise HTTPException(403,"Same-origin browser request required")
        if request.headers.get("content-type","").split(";",1)[0]!="application/x-www-form-urlencoded": raise HTTPException(400,"Invalid content type")
        try:
            raw=await auth.bounded(request,60_000)
            values=parse_qs(raw.decode("ascii"),strict_parsing=True,max_num_fields=2)
            if set(values)!={"sealed","proof"} or any(len(v)!=1 for v in values.values()): raise ValueError
            data={k:v[0] for k,v in values.items()}
        except (ValueError,UnicodeError): raise HTTPException(400,"Invalid approval request") from None
        sid=once.session_id(request)
        record=unseal(data["sealed"]);pending(record)
        import send_policy
        if send_policy.manual_review():
            import attachment_review
            attachment_review.consume(data["proof"], sid, record)
        else:
            once.consume_proof(data["proof"],sid)
        if not auth.rate("chat-file-confirm",10,300): raise HTTPException(429,"Too many send requests")
        state=await run_in_threadpool(delivery,record)
        if state=="accepted_by_smtp": return once.result(state,"Message with verified attachments accepted by WP SMTP. You can close this tab.")
        if state in ("attachment_unavailable","message_too_large","rejected_by_smtp"):
            return once.result(state,"No message sent. File unavailable, too large, or SMTP rejected it. Check the draft.",422)
        return once.result(state,"Delivery partial or uncertain. Check the mailbox before trying again.",502)
    except HTTPException as exc: return once.result("rejected",str(exc.detail),exc.status_code)
    except Exception: return once.result("delivery_status_unknown","Delivery status uncertain. Check before retrying.",503)

def tool_descriptions():
    result=legacy.tool_descriptions()
    tool=result[0]
    tool["inputSchema"]["properties"]["files"]["maxItems"]=MAX_FILES
    tool["inputSchema"]["properties"]["body"]["maxLength"]=MAX_BODY
    tool["description"]="Prepare a user-requested email with up to 20 selected ChatGPT files, subject to the actual encoded MIME size budget and SMTP limit. File inputs must come from the host, never infer URLs. Show exact recipients, subject, body, attachment names, sizes, and hashes; present Send Message link. Never open it yourself. Preparing does not send."
    return result

async def selftest():
    from email.parser import BytesParser
    from http.cookies import SimpleCookie
    import owner_session as sessions
    checks={};fixtures=[]
    tiny=b"Exact test attachment\r\n"+bytes(range(256))*3
    inputs=[{"file_id":"/opaque/test-"+str(i),"file_name":"Załącznik "+str(i)+".bin","mime_type":"application/octet-stream","download_url":"https://files.oaiusercontent.com/synthetic/"+str(i)} for i in range(20)]
    args={"to":["fixture@example.invalid"],"cc":[],"bcc":["blind@example.invalid"],"subject":"Synthetic attachment regression","body":"Test body\n.line starting with dot","files":inputs}
    def fake_fetch(ref,budget,sink=None,deadline=None):
        if len(tiny)>budget: raise HTTPException(413,"Fixture size")
        if sink:
            for i in range(0,len(tiny),31): sink(tiny[i:i+31])
        return len(tiny),hashlib.sha256(tiny).hexdigest()
    def probe(): return {"authenticated":True,"advertised_size_bytes":None}
    def creds(): return ("sender@example.invalid","synthetic")
    def track(created):
        nonce=created["confirmation_token"]
        fixtures.extend([(legacy.PENDING,nonce),(legacy.RESULT,nonce)])
        return created["direct_send_url"].split("#",1)[1]
    created=prepare(args,fake_fetch,probe,creds);signed=track(created);record=unseal(signed)
    try:
        checks["twenty_unique_files"]=len(record["files"])==20 and len(created["preview"]["chat_attachments"])==20
        checks["native_fileparams_unchanged"]=tool_descriptions()[0]["_meta"]["openai/fileParams"]==["files"]
        checks["new_file_count_schema"]=tool_descriptions()[0]["inputSchema"]["properties"]["files"]["maxItems"]==20
        checks["body_50000_bytes"]=len(normalize({**args,"body":"x"*50000})["body"])==50000
        checks["advertised_limit_respected"]=effective_wire(12_000_000)<=12_000_000 and effective_wire(200_000_000)==configured_wire()
        checks["base64_wire_exact_small"]=encoded_bytes(57)==78 and encoded_bytes(58)==84 and encoded_bytes(0)==0
        checks["hundred_mb_raw_not_same_as_wire"]=encoded_bytes(100_000_000)>100_000_000
        checks["preview_not_sent"]=not created["message_sent"] and status({"confirmation_token":record["nonce"]})["status"]=="awaiting_owner_approval"
        raw=auth.redis("GET",auth.storage(legacy.PENDING,auth.sha(record["nonce"])))
        checks["redis_only_digest_metadata"]="Test body" not in raw and "oaiusercontent" not in raw and "Załącznik" not in raw
        checks["preview_does_not_expose_signed_source"]="download_url" not in json.dumps(created["preview"])
        for name,value in (("too_many_files", {**args,"files":inputs+[inputs[0]]}),("duplicate_files",{**args,"files":[inputs[0],inputs[0]]}),("oversized_body",{**args,"body":"x"*50001})):
            try:
                if name=="oversized_body": normalize(value)
                else: manifest(value["files"],record["draft"],record["nonce"],creds()[0],record["wire_cap"],fake_fetch)
                checks[name]=False
            except HTTPException: checks[name]=True
        with tempfile.TemporaryFile(mode="w+b") as f:
            recipients,size=build_wire(record,creds()[0],f,fake_fetch)
            parsed=BytesParser(policy=policy.default).parse(f)
            parts=list(parsed.iter_attachments())
            checks["exact_mime_estimate"]=size==created["estimated_mime_bytes"]
            checks["twenty_part_mime_roundtrip"]=len(parts)==20 and all(p.get_payload(decode=True)==tiny for p in parts)
            checks["unicode_filename_exact"]=parts[0].get_filename()==inputs[0]["file_name"]
            checks["bcc_envelope_only"]=parsed["Bcc"] is None and "blind@example.invalid" in recipients
            checks["crlf_mime"]=b"\r\n" in mime_prefix(record["draft"],record["nonce"],creds()[0],"wp-"+record["nonce"])[0]
        # Large synthetic payload is streamed to disk without allocating the
        # whole raw attachment or encoded message in RAM. Exact wire length
        # and incremental SHA-256 are checked against independent arithmetic.
        large_size=min(70_000_000,(configured_wire()-100_000)*73//100)
        block=b"A"*CHUNK
        digest=hashlib.sha256();left=large_size
        while left:
            n=min(left,len(block));digest.update(block[:n]);left-=n
        large_ref={**legacy.validate_file(inputs[0]),"size_bytes":large_size,"sha256":digest.hexdigest()}
        big={**record,"files":[large_ref]}
        def large_fetch(ref,budget,sink=None,deadline=None):
            if large_size>budget: raise HTTPException(413,"Large fixture exceeds budget")
            h=hashlib.sha256();left=large_size
            while left:
                n=min(left,len(block));data=block[:n];h.update(data)
                if sink:sink(data)
                left-=n
            return large_size,h.hexdigest()
        with tempfile.TemporaryFile(mode="w+b") as f:
            _,large_wire=build_wire(big,creds()[0],f,large_fetch)
            f.seek(0,2)
            checks["large_stream_exact_length"]=f.tell()==large_wire==estimate_wire(big["draft"],big["nonce"],creds()[0],big["files"])
            checks["large_stream_within_wire_budget"]=large_wire<=configured_wire()
        try:
            manifest([inputs[0]],record["draft"],record["nonce"],creds()[0],1000,large_fetch)
            checks["oversize_rejected_before_fetch"]=False
        except HTTPException as e:checks["oversize_rejected_before_fetch"]=e.status_code==413
        try:unseal(signed[:-1]+("0" if signed[-1]!="0" else "1"));checks["signed_manifest_tamper"]=False
        except HTTPException:checks["signed_manifest_tamper"]=True
        calls=[]
        def transport(sender,password,addresses,out,size):
            wire=out.read();calls.append(wire)
            return "accepted_by_smtp",0
        def fake_delivery(value):return send_once(value,fake_fetch,transport,creds)
        response=sessions.create_session(__import__("fastapi.responses",fromlist=["Response"]).Response())
        cookie=SimpleCookie();cookie.load(response.headers["set-cookie"]);sid=cookie[legacy.browser.COOKIE].value
        fixtures.append(("browser",sid))
        proof=once.issue_proof(auth.sha(sid));fixtures.append((once.PROOF_KIND,proof))
        headers={"origin":auth.BASE,"sec-fetch-site":"same-origin"}
        async def submit(token,cap,p,hdr=headers):
            return await redeem(once.check_request(PATH,"POST",token,{"sealed":cap,"proof":p},hdr),fake_delivery)
        checks["missing_session_blocked"]=(await submit("",signed,proof)).status_code==403
        checks["cross_origin_blocked"]=(await submit(sid,signed,proof,{"origin":"https://example.invalid","sec-fetch-site":"cross-site"})).status_code==403
        checks["no_send_before_click"]=not calls
        checks["one_click_stream_delivery"]=(await submit(sid,signed,proof)).status_code==200 and len(calls)==1
        checks["smtp_status_accepted"]=status({"confirmation_token":record["nonce"]})["status"]=="accepted_by_smtp"
        checks["no_replay"]=(await submit(sid,signed,proof)).status_code==410 and len(calls)==1
        checks["no_duplicate_confirmation"]=b"Send message</button>" not in page(proof).body
        broken=prepare({**args,"files":inputs[:1]},fake_fetch,probe,creds);broken_record=unseal(track(broken))
        def changed(ref,budget,sink=None,deadline=None):
            data=b"Z"*len(tiny)
            if sink:sink(data)
            return len(data),hashlib.sha256(data).hexdigest()
        checks["modified_large_or_small_file_never_sent"]=send_once(broken_record,changed,transport,creds)=="attachment_unavailable" and len(calls)==1
        checks["failure_status_explicit"]=status({"confirmation_token":broken_record["nonce"]})["message_sent"] is False
        return {"checks":checks,"passed":sum(checks.values()),"total":len(checks),"large_fixture_raw_bytes":large_size,"large_fixture_mime_bytes":large_wire}
    finally:
        for kind,token in fixtures:auth.redis("DEL",auth.storage(kind,auth.sha(token)))
