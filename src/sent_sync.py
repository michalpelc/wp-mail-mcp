"""v0.7.1: archive SMTP-accepted messages in the owner's WP Sent mailbox.

Only authenticated browser delivery requests can enter the archive context.
No deletion, movement, flag updates, retries, or independent IMAP-write tool.
Persist only short-lived outcome metadata, never message bytes or credentials.
"""
from __future__ import annotations
import contextvars
import hashlib
import imaplib
import io
import json
import re
import smtplib
import time
from email import policy
from email.parser import BytesHeaderParser
from email.utils import getaddresses
from fastapi import Request
from fastapi.responses import JSONResponse
from starlette.concurrency import run_in_threadpool
import mail_oauth_v05 as auth
import mail_mcp_v05 as mail
import owner_send as sending
import owner_send_once as once
import owner_session as sessions
import chat_file_send as legacy
import large_attachment_send as large
import release_070 as previous

VERSION="0.7.1"
FOLDER="Sent"
META="sent-copy-v1"
TTL=900
MAX_WIRE=140_000_000
BLOCK=128*1024
SCOPE=contextvars.ContextVar("sent_copy_delivery_scope",default=None)
ORIGINAL_SMTP=smtplib.SMTP_SSL
ORIGINAL_MAKE=sending.make_message
# A stable Message-ID is required before any write.
ID_RE=re.compile(r"<[!-~]{1,250}>")

def read_headers(stream):
    stream.seek(0)
    lines=[];n=0
    while True:
        line=stream.readline(65537)
        n+=len(line)
        if n>131072 or not line:raise ValueError("Invalid MIME headers")
        if line in (b"\r\n",b"\n"):break
        lines.append(line)
    stream.seek(0)
    return BytesHeaderParser(policy=policy.default).parsebytes(b"".join(lines)+b"\r\n")

def identity(stream):
    hdr=read_headers(stream)
    values=hdr.get_all("Message-ID",[])
    if len(values)!=1:raise ValueError("Exactly one Message-ID required")
    value=str(values[0]).strip()
    if not ID_RE.fullmatch(value) or any(c in value for c in ('"','\\','<','>') if c not in '<>') or "<" in value[1:-1] or ">" in value[1:-1]:
        raise ValueError("Invalid Message-ID")
    return value

def bcc_prefix(stream,bcc):
    # The transmitted wire must not expose Bcc. Add the owner's approved Bcc
    # only to the private Sent copy if the original header is absent.
    if not bcc or read_headers(stream).get("Bcc") is not None:return b""
    from email.message import EmailMessage
    msg=EmailMessage(policy=policy.SMTP)
    msg["Bcc"]=", ".join(bcc)
    return msg.as_bytes(policy=policy.SMTP).split(b"\r\n\r\n",1)[0]+b"\r\n"

class SentIMAP(imaplib.IMAP4_SSL):
    """Fixed mailbox, bounded synchronizing IMAP literal. No private content logs."""
    def append_stream(self,stream,size,prefix=b""):
        if self.state not in ("AUTH","SELECTED") or type(size) is not int or not 0<size<=MAX_WIRE or len(prefix)>65536:
            raise ValueError("Invalid Sent append")
        total=size+len(prefix)
        if total>MAX_WIRE:raise ValueError("Sent copy too large")
        # Clear obsolete status responses; the tagged APPEND result determines
        # success. Never attempt the command a second time after disconnect.
        for typ in ("OK","NO","BAD"):
            self.untagged_responses.pop(typ,None)
        self.literal=None
        tag=self._new_tag()
        self.send(tag+b' APPEND "Sent" (\\Seen) '+imaplib.Time2Internaldate(time.time()).encode("ascii")+b" {"+str(total).encode("ascii")+b"}\r\n")
        while self._get_response():
            if self.tagged_commands.get(tag) is not None:
                return self._command_complete("APPEND",tag)
        if prefix:self.send(prefix)
        stream.seek(0);left=size;deadline=time.monotonic()+70
        while left:
            if time.monotonic()>deadline:raise TimeoutError("Sent append deadline")
            chunk=stream.read(min(left,BLOCK))
            if not chunk:raise ValueError("Incomplete MIME stream")
            self.send(chunk);left-=len(chunk)
        self.send(b"\r\n")
        return self._command_complete("APPEND",tag)

def exists(client,mid):
    typ,data=client.uid("SEARCH",None,"HEADER","Message-ID",'"'+mid+'"')
    if typ!="OK":raise RuntimeError("Sent search unavailable")
    ids=(data[0] or b"").split() if data else []
    # Header searches may be substring matches. Confirm exact identity.
    if len(ids)>100:raise RuntimeError("Ambiguous Sent search")
    for uid in ids:
        if not re.fullmatch(rb"[1-9][0-9]{0,9}",uid):raise ValueError("Invalid UID")
        typ,parts=client.uid("FETCH",uid,"(BODY.PEEK[HEADER.FIELDS (MESSAGE-ID)])")
        if typ!="OK":raise RuntimeError("Sent identity unavailable")
        for part in parts or []:
            if isinstance(part,tuple) and isinstance(part[1],bytes):
                hdr=BytesHeaderParser(policy=policy.default).parsebytes(part[1])
                if str(hdr.get("Message-ID","")).strip()==mid:return True
    return False

def archive(stream,size,bcc,credentials=None,factory=SentIMAP):
    mid=identity(stream)
    if type(size) is not int or not 0<size<=MAX_WIRE:raise ValueError("Invalid Sent size")
    prefix=bcc_prefix(stream,bcc)
    if credentials is None:
        from app import credentials
    from app import TLS
    user,password=credentials()
    client=None
    started=False
    try:
        client=factory("imap.wp.pl",993,ssl_context=TLS,timeout=15)
        client.debug=0
        client.login(user,password)
        typ,_=client.select(FOLDER,readonly=True)
        if typ!="OK":return "sent_folder_unavailable"
        if exists(client,mid):return "already_saved"
        started=True
        typ,_=client.append_stream(stream,size,prefix)
        if typ!="OK":return "sent_copy_rejected"
        # Tagged OK confirms persistence. A later search is supplementary,
        # not a reason to append again.
        return "saved_to_sent"
    except Exception:
        return "sent_copy_uncertain" if started else "sent_copy_failed"
    finally:
        if client is not None:
            try:client.logout()
            except Exception:pass
        stream.seek(0)

def save_outcome(scope,state):
    scope["sent_copy_status"]=state
    nonce=scope.get("nonce")
    if not isinstance(nonce,str) or not re.fullmatch(auth.TOKEN_RE,nonce):return
    try:
        auth.put(META,auth.sha(nonce),{"owner":auth.owner_version(),"sent_copy_status":state},TTL)
    except Exception:
        # Never turn an accepted SMTP submission into a retryable failure.
        pass

def archive_accepted(stream,size,smtp_status,archiver=archive):
    scope=SCOPE.get()
    if scope is None or smtp_status not in ("accepted_by_smtp","partially_accepted_by_smtp"):return
    if scope.get("archive_attempted"):return
    scope["archive_attempted"]=True
    try:
        state=archiver(stream,size,scope.get("bcc",[]))
    except Exception:
        state="sent_copy_failed"
    save_outcome(scope,state)

def make_message(draft,nonce,sender,*args,**kwargs):
    msg,recipients=ORIGINAL_MAKE(draft,nonce,sender,*args,**kwargs)
    scope=SCOPE.get()
    if scope is not None:
        scope["nonce"]=nonce
        scope["bcc"]=list(draft.get("bcc",[]))
    return msg,recipients

class ArchiveSMTP(ORIGINAL_SMTP):
    def sendmail(self,from_addr,to_addrs,msg,mail_options=(),rcpt_options=()):
        # send_message delegates to sendmail. Archive only after the actual
        # server accepts DATA, never during diagnostics or preparation.
        refused=super().sendmail(from_addr,to_addrs,msg,mail_options,rcpt_options)
        scope=SCOPE.get()
        if scope is not None:
            try:
                wire=smtplib._fix_eols(msg).encode("ascii") if isinstance(msg,str) else bytes(msg)
                if not wire.endswith(b"\r\n"):wire+=b"\r\n"
                archive_accepted(io.BytesIO(wire),len(wire),"partially_accepted_by_smtp" if refused else "accepted_by_smtp")
            except Exception:
                save_outcome(scope,"sent_copy_failed")
        return refused

def streaming_transport(sender,password,recipients,stream,size):
    # The v0.7.0 stream is complete, hash-verified and already in a temporary
    # anonymous file. Reuse it for IMAP only after successful SMTP DATA.
    result=previous.smtp_transport(sender,password,recipients,stream,size)
    if result[0] in ("accepted_by_smtp","partially_accepted_by_smtp"):
        archive_accepted(stream,size,result[0])
    return result

def install():
    sending.make_message=make_message
    smtplib.SMTP_SSL=ArchiveSMTP
    original=previous.BASE_SEND_ONCE
    def base(record,fetch,transport,credentials):
        if SCOPE.get() is not None and transport is previous.smtp_transport:
            transport=streaming_transport
        return original(record,fetch,transport,credentials)
    previous.BASE_SEND_ONCE=base

def status_for(nonce,state):
    if state not in ("accepted_by_smtp","partially_accepted_by_smtp"):
        return "not_applicable" if state not in ("delivery_in_progress","delivery_uncertain") else "not_confirmed"
    try:
        rec=auth.get(META,auth.sha(nonce))
        if isinstance(rec,dict) and auth.same(rec.get("owner",""),auth.owner_version()):
            return rec.get("sent_copy_status","not_recorded")
    except Exception:pass
    return "not_recorded"

def attach_browser_routes(app):
    # Wrap only the established browser POST endpoints. Authorization,
    # same-origin checks, click proof, and single-use claims remain unchanged.
    paths=[]
    for route in list(app.router.routes):
        path=getattr(route,"path","")
        methods=getattr(route,"methods",set()) or set()
        if not path.startswith("/send") or "POST" not in methods:continue
        if methods!={"POST"}:continue
        endpoint=route.endpoint
        def factory(fn):
            async def wrapped(request:Request):
                scope={}
                token=SCOPE.set(scope)
                try:
                    response=await fn(request)
                    state=scope.get("sent_copy_status")
                    if state and isinstance(response,JSONResponse):
                        try:
                            result=json.loads(response.body)
                            if isinstance(result,dict):
                                result["sent_copy_status"]=state
                                if state in ("saved_to_sent","already_saved"):
                                    result["message"]=result.get("message","Message accepted.")+" Copy saved in WP Sent."
                                else:
                                    result["message"]=result.get("message","SMTP accepted.")+" Sent copy not confirmed. Do not resend."
                                response.body=response.render(result)
                                response.headers["content-length"]=str(len(response.body))
                        except (ValueError,TypeError,AttributeError):pass
                    return response
                finally:SCOPE.reset(token)
            return wrapped
        app.router.routes.remove(route)
        app.add_api_route(path,factory(endpoint),methods=["POST"],include_in_schema=False)
        paths.append(path)
    return paths

def synthetic_checks():
    checks={}
    raw=b"From: fixture@example.invalid\r\nTo: receiver@example.invalid\r\nMessage-ID: <synthetic-071@example.invalid>\r\nSubject: Fixture\r\n\r\nExact bytes.\r\n"
    mid="<synthetic-071@example.invalid>"
    checks["message_id_preserved"]=identity(io.BytesIO(raw))==mid
    checks["bcc_only_in_private_copy"]=bcc_prefix(io.BytesIO(raw),["hidden@example.invalid"])==b"Bcc: hidden@example.invalid\r\n" and b"Bcc:" not in raw
    checks["no_bcc_added_without_bcc"]=bcc_prefix(io.BytesIO(raw),[])==b""
    checks["no_duplicate_bcc_header"]=bcc_prefix(io.BytesIO(b"Bcc: hidden@example.invalid\r\n"+raw),["hidden@example.invalid"])==b""
    try:identity(io.BytesIO(b"Subject: missing ID\r\n\r\n"));checks["missing_message_id_blocked"]=False
    except ValueError:checks["missing_message_id_blocked"]=True
    class Fake:
        def __init__(self,mode="ok"):
            self.mode=mode;self.appended=[];self.selected=[];self.logged_out=False
        def login(self,*a):pass
        def select(self,name,readonly=False):
            self.selected.append((name,readonly))
            return ("NO",[]) if self.mode=="missing" else ("OK",[b"0"])
        def uid(self,cmd,*a):
            if cmd=="SEARCH":return "OK",[b"1"] if self.mode in ("duplicate","substring") else [b""]
            match=mid if self.mode=="duplicate" else "<not-exact@example.invalid>"
            return "OK",[(b"1",("Message-ID: "+match+"\r\n\r\n").encode())]
        def append_stream(self,stream,size,prefix):
            self.appended.append(prefix+stream.read(size))
            if self.mode=="disconnect":raise OSError("fixture")
            return ("NO",[]) if self.mode=="rejected" else ("OK",[b"APPENDUID 1 1"])
        def logout(self):self.logged_out=True
    for mode,expected in (("ok","saved_to_sent"),("duplicate","already_saved"),("substring","saved_to_sent"),("missing","sent_folder_unavailable"),("rejected","sent_copy_rejected"),("disconnect","sent_copy_uncertain")):
        fake=Fake(mode)
        result=archive(io.BytesIO(raw),len(raw),["hidden@example.invalid"],lambda:("fixture@example.invalid","synthetic"),lambda *a,**k:fake)
        checks["imap_"+mode]=result==expected and fake.logged_out and fake.selected==[("Sent",True)] and len(fake.appended)==(1 if mode in ("ok","substring","rejected","disconnect") else 0)
        if mode=="ok":checks["archived_mime_exact_with_private_bcc"]=fake.appended==[b"Bcc: hidden@example.invalid\r\n"+raw]
    # Exercise the actual streaming literal state machine without real IMAP.
    class Protocol:
        state="SELECTED";untagged_responses={};tagged_commands={b"T001":None};literal=None
        def __init__(self,reject=False):self.out=[];self.reject=reject
        def _new_tag(self):return b"T001"
        def send(self,b):self.out.append(b)
        def _get_response(self):
            if self.reject:self.tagged_commands[b"T001"]=("NO",[b"fixture"]);return b"NO"
            return None
        def _command_complete(self,*a):return ("NO",[]) if self.reject else ("OK",[])
    p=Protocol();SentIMAP.append_stream(p,io.BytesIO(raw),len(raw),b"")
    checks["literal_exact_bytes_and_length"]=p.out[0].endswith(b"{"+str(len(raw)).encode()+b"}\r\n") and b"".join(p.out[1:])==raw+b"\r\n" and b'APPEND "Sent" (\\Seen)' in p.out[0]
    p=Protocol(True);SentIMAP.append_stream(p,io.BytesIO(raw),len(raw),b"")
    checks["literal_refused_no_bytes"]=len(p.out)==1
    calls=[]
    def mock_archive(*a):calls.append(1);return "saved_to_sent"
    archive_accepted(io.BytesIO(raw),len(raw),"accepted_by_smtp",mock_archive)
    checks["no_archive_outside_browser"]=not calls
    scope={};token=SCOPE.set(scope)
    try:
        archive_accepted(io.BytesIO(raw),len(raw),"delivery_uncertain",mock_archive)
        checks["uncertain_smtp_no_append"]=not calls
        archive_accepted(io.BytesIO(raw),len(raw),"accepted_by_smtp",mock_archive)
        archive_accepted(io.BytesIO(raw),len(raw),"accepted_by_smtp",mock_archive)
        checks["accepted_smtp_single_append"]=len(calls)==1 and scope.get("sent_copy_status")=="saved_to_sent"
    finally:SCOPE.reset(token)
    scope={};token=SCOPE.set(scope)
    try:
        def broken(*a):raise OSError("fixture")
        archive_accepted(io.BytesIO(raw),len(raw),"accepted_by_smtp",broken)
        checks["imap_failure_not_raised"]=scope.get("sent_copy_status")=="sent_copy_failed"
    finally:SCOPE.reset(token)
    return {"checks":checks,"passed":sum(checks.values()),"total":len(checks)}

def register(app,authorize,stable):
    stable.register(app,authorize)
    install()
    paths=attach_browser_routes(app)
    if "/send-once" not in paths or "/send-files-v2" not in paths:raise RuntimeError("Missing established browser send routes")
    large.VERSION=VERSION;once.VERSION=VERSION;sessions.VERSION=VERSION;sending.VERSION=VERSION;legacy.VERSION=VERSION
    prior_test=large.selftest
    async def diagnostics():
        result=await prior_test()
        extra=await run_in_threadpool(synthetic_checks)
        result["checks"].update({"sent_"+k:v for k,v in extra["checks"].items()})
        result["passed"]=sum(result["checks"].values());result["total"]=len(result["checks"])
        result["sent_copy_tests"]=extra
        result["sent_archive_browser_paths"]=paths
        return result
    large.selftest=diagnostics
    routes=[r for r in app.router.routes if getattr(r,"path",None)=="/mcp-mail"]
    if len(routes)!=1:raise RuntimeError("Unexpected MCP route")
    endpoint=routes[0].endpoint;app.router.routes.remove(routes[0])
    async def mcp(request:Request):
        if request.method!="POST":return await endpoint(request)
        if not auth.check_token(request):return auth.auth_error()
        try:
            raw=await auth.bounded(request,250000);query=json.loads(raw)
        except (ValueError,UnicodeError):return mail.rpc_error(None,-32700,"Invalid JSON")
        received=False
        async def receive():
            nonlocal received
            if not received:
                received=True
                return {"type":"http.request","body":raw,"more_body":False}
            return {"type":"http.disconnect"}
        response=await endpoint(Request(request.scope,receive))
        if not isinstance(query,dict) or query.get("method")!="tools/call" or response.status_code!=200:return response
        params=query.get("params",{})
        if not isinstance(params,dict) or params.get("name") not in ("send_message","file_send_status"):return response
        try:
            envelope=json.loads(response.body)
            content=envelope["result"]["content"][0]
            data=json.loads(content["text"])
            nonce=params.get("arguments",{}).get("confirmation_token","")
            if not re.fullmatch(auth.TOKEN_RE,nonce):return response
            data["sent_copy_status"]=await run_in_threadpool(status_for,nonce,data.get("status"))
            data["sent_copy_folder"]="Sent"
            content["text"]=json.dumps(data,ensure_ascii=False,separators=(",",":"))
            return JSONResponse(envelope)
        except (ValueError,KeyError,TypeError,AttributeError):return response
    app.add_api_route("/mcp-mail",mcp,methods=["POST","GET","DELETE"],include_in_schema=False)
