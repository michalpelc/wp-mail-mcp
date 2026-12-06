"""WP Mail v0.7.0: regional ChatGPT file ingestion and streamed SMTP release gate."""
from __future__ import annotations

import hashlib
import ipaddress
import os
import re
import socket
import smtplib
import tempfile
import threading
import time
from email import policy
from urllib.parse import parse_qs, urlsplit

import httpx
from fastapi import HTTPException, Request

import attachment_release as previous
import chat_file_send as legacy
import file_input_compat as compat
import large_attachment_send as large
import mail_oauth_v05 as auth
import owner_send as sending

VERSION="0.7.0"
# Narrow service-account family observed in native ChatGPT fileParams.
# Azure's globally unique account names are at most 24 lowercase alphanumerics.
# This is a network allowlist, not proof of cryptographic file provenance.
AZURE_FAMILY=re.compile(r"oaisdmntpr[a-z0-9]{1,14}\.blob\.core\.windows\.net")
AZURE_EXACT=re.compile(r"[a-z0-9]{3,24}\.blob\.core\.windows\.net")
DEFAULT_WIRE=100_000_000
ABSOLUTE_WIRE=140_000_000
SPOOL_SLOT=threading.BoundedSemaphore(1)
BASE_PREPARE=large.prepare
BASE_SEND_ONCE=large.send_once
BASE_REDEEM=large.redeem
BASE_STREAM=large.stream_file

def strict_file_hosts():
    value=os.getenv("WP_CHAT_FILE_STRICT_HOSTS","true")
    if value not in ("true","false"):
        raise ValueError("Invalid WP_CHAT_FILE_STRICT_HOSTS")
    return value=="true"


def approved_azure(host):
    return host in previous.allowed_hosts() or (not strict_file_hosts() and bool(AZURE_FAMILY.fullmatch(host)))

def validate_url(value):
    if not isinstance(value,str) or not 1<=len(value)<=8192 or any(ord(c)<33 or ord(c)>126 for c in value) or "\\" in value:
        raise HTTPException(422,"Invalid temporary file URL")
    try:
        p=urlsplit(value);host=p.hostname or ""
        if not AZURE_EXACT.fullmatch(host):
            # In strict mode only the exact established content hostname is accepted.
            if strict_file_hosts() and host != "files.oaiusercontent.com":
                raise HTTPException(422,"Unapproved ChatGPT file delivery hostname")
            return compat.ORIGINAL_URL(value)
        if not approved_azure(host):
            raise HTTPException(422,"Unapproved Azure delivery hostname: "+host)
        if p.scheme!="https" or p.netloc not in (host,host+":443") or p.fragment or p.username is not None or p.password is not None or not p.path.startswith("/") or len(p.path.split("/"))<3:
            raise ValueError
        q=parse_qs(p.query,strict_parsing=True,max_num_fields=40)
        # Only read-only single-blob SAS URLs, never container/list/write.
        if len(q.get("sig",[]))!=1 or not q["sig"][0] or q.get("sp")!=["r"] or len(q.get("se",[]))!=1:
            raise ValueError
        if "sr" in q and q["sr"]!=["b"]:raise ValueError
        return value
    except (ValueError,TypeError):
        raise HTTPException(422,"Invalid signed read-only ChatGPT Azure file URL") from None

def public_dns(host,resolver=None):
    resolver=resolver or socket.getaddrinfo
    try:
        addresses=resolver(host,443,type=socket.SOCK_STREAM)
        ips=[ipaddress.ip_address(item[4][0].split("%",1)[0]) for item in addresses]
        if not ips or any(not x.is_global or x.is_multicast or x.is_loopback or x.is_link_local or x.is_unspecified or x.is_reserved or (x.version==6 and (x.ipv4_mapped is not None or x.sixtofour is not None or x.teredo is not None)) for x in ips):
            raise ValueError
        # Prefer IPv4 where available; do not silently fall back to another
        # resolution after the checked connection has failed.
        return tuple(sorted(set(ips),key=lambda x:(x.version,int(x))))
    except (OSError,ValueError,TypeError,IndexError):
        raise HTTPException(422,"File delivery hostname did not resolve exclusively to public addresses") from None

class PinnedFileClient:
    """One checked IP, original Host and TLS SNI; no redirects or proxy."""
    def __init__(self,client,url,ip):
        self.client=client
        self.url=httpx.URL(url)
        self.ip=str(ip)

    def stream(self,method,url,headers=None):
        if method!="GET" or httpx.URL(url)!=self.url:
            raise HTTPException(422,"Invalid pinned attachment request")
        target=self.url.copy_with(host=self.ip)
        host=self.url.host
        authority=host+":443" if urlsplit(str(url)).netloc.endswith(":443") else host
        safe_headers=httpx.Headers(headers or {})
        safe_headers["Host"]=authority
        return self.client.stream(method,target,headers=safe_headers,follow_redirects=False,
                                  extensions={"sni_hostname":host})

def secure_stream(ref,budget,sink=None,client=None,deadline=None):
    value=validate_url(ref["download_url"])
    if client is not None:
        # Explicit dependency injection is used by in-process fixture tests only.
        return BASE_STREAM(ref,budget,sink=sink,client=client,deadline=deadline)
    ips=public_dns(urlsplit(value).hostname)
    # HTTPX uses the IP for TCP, but validates the certificate against the
    # original hostname via httpcore's sni_hostname extension. A new client
    # per file prevents connection reuse across different signed origins.
    with httpx.Client(timeout=httpx.Timeout(12,connect=5),follow_redirects=False,trust_env=False) as owned:
        return BASE_STREAM(ref,budget,sink=sink,client=PinnedFileClient(owned,value,ips[0]),deadline=deadline)

def configured_wire():
    try: value=int(os.getenv("WP_OUTGOING_MAX_WIRE_BYTES",str(DEFAULT_WIRE)))
    except ValueError: value=DEFAULT_WIRE
    return max(1_000_000,min(ABSOLUTE_WIRE,value))

def mime_prefix(draft,nonce,sender,boundary):
    msg,recipients=sending.make_message(draft,nonce,sender)
    msg.make_mixed();msg.set_boundary(boundary)
    wire=msg.as_bytes(policy=policy.SMTP.clone(cte_type="7bit"))
    ending=("--"+boundary+"--\r\n").encode("ascii")
    if not wire.endswith(ending):raise HTTPException(503,"MIME assembly failed")
    return wire[:-len(ending)],recipients,ending

def smtp_transport(sender,password,recipients,stream,size,factory=None):
    """Submit an exact verified MIME file with bounded SMTP DATA chunks."""
    from app import TLS
    if factory is None: factory=smtplib.SMTP_SSL
    with factory("smtp.wp.pl",465,context=TLS,timeout=25) as smtp:
        smtp.login(sender,password)
        advertised=smtp.esmtp_features.get("size","")
        if advertised.isdigit() and int(advertised)>0 and size>int(advertised):
            return "message_too_large",0
        opts=["size="+str(size)] if smtp.has_extn("size") else []
        if not sender.isascii() or any(not r.isascii() for r in recipients):
            if not smtp.has_extn("smtputf8"):return "rejected_by_smtp",len(recipients)
            opts+=["SMTPUTF8","BODY=8BITMIME"]
        code,_=smtp.mail(sender,options=opts)
        if code!=250:return "rejected_by_smtp",len(recipients)
        refused=0
        for address in recipients:
            code,_=smtp.rcpt(address)
            if code not in (250,251):refused+=1
        if refused==len(recipients):return "rejected_by_smtp",refused
        code,_=smtp.docmd("DATA")
        if code!=354:return "rejected_by_smtp",len(recipients)
        stream.seek(0)
        deadline=time.monotonic()+100
        while True:
            if time.monotonic()>deadline:raise TimeoutError("SMTP transfer deadline")
            lines=stream.readlines(128*1024)
            if not lines:break
            smtp.send(b"".join((b"."+line) if line.startswith(b".") else line for line in lines))
        smtp.send(b".\r\n")
        code,_=smtp.getreply()
        if code!=250:return "rejected_by_smtp",len(recipients)
        return ("partially_accepted_by_smtp" if refused else "accepted_by_smtp"),refused

def prepare(value,fetch=secure_stream,limit_probe=legacy.smtp_limit,credentials=None):
    return BASE_PREPARE(value,fetch,limit_probe,credentials)

def send_once(record,fetch=secure_stream,transport=smtp_transport,credentials=None):
    # Avoid simultaneous large temporary MIME files in one function process.
    # The pending capability is not claimed on a busy response.
    if not SPOOL_SLOT.acquire(blocking=False):
        raise HTTPException(429,"Attachment delivery is busy; check status before requesting a fresh approval")
    try:return BASE_SEND_ONCE(record,fetch,transport,credentials)
    finally:SPOOL_SLOT.release()

async def redeem(request:Request,delivery=send_once):
    return await BASE_REDEEM(request,delivery)

def release_tests():
    from io import BytesIO
    from email.parser import BytesParser
    checks={}
    suffix="?sv=2024-01-01&sr=b&sp=r&se=2099-01-01T00%3A00%3A00Z&sig=synthetic"
    for region in ("northeu","ukwest","italynorth","japaneast"):
        url="https://oaisdmntpr"+region+".blob.core.windows.net/fixture/fixture.pdf"+suffix
        expected=not strict_file_hosts() or urlsplit(url).hostname in previous.allowed_hosts()
        try:checks["azure_region_"+region]=(validate_url(url)==url) and expected
        except HTTPException as e:checks["azure_region_"+region]=not expected and e.status_code==422
    valid="https://oaisdmntprnortheu.blob.core.windows.net/fixture/fixture.pdf"+suffix
    for name,bad in (
        ("unrelated_azure_account","https://unrelatedstorage.blob.core.windows.net/fixture/fixture.pdf"+suffix),
        ("prefix_spoof",valid.replace("oaisdmntpr","evil-oaisdmntpr")),
        ("suffix_spoof",valid.replace(".windows.net",".windows.net.example.invalid")),
        ("write_permission",valid.replace("sp=r","sp=rw")),
        ("list_permission",valid.replace("sp=r","sp=rl")),
        ("container_scope",valid.replace("sr=b","sr=c")),
        ("private_address","https://127.0.0.1/fixture/fixture.pdf"+suffix),
        ("userinfo",valid.replace("https://","https://user@")),
        ("nonstandard_port",valid.replace(".net/",".net:8443/")),
    ):
        try:validate_url(bad);checks["reject_"+name]=False
        except HTTPException as e:checks["reject_"+name]=e.status_code==422 and "synthetic" not in str(e.detail)
    def resolver(*args,**kwargs):return [(socket.AF_INET,socket.SOCK_STREAM,6,"",("8.8.8.8",443))]
    public_dns("fixture.example.invalid",resolver);checks["public_dns_accepted"]=True
    for ip in ("127.0.0.1","10.0.0.1","169.254.169.254","::1","fc00::1"):
        try:
            public_dns("fixture.example.invalid",lambda *a,**k:[(0,0,0,"",(ip,443))])
            checks["private_dns_"+ip]=False
        except HTTPException:checks["private_dns_"+ip]=True
    ref={"download_url":valid,"file_id":"fixture","file_name":"fixture.bin","mime_type":"application/octet-stream"}
    payload=b"synthetic streaming bytes"*17
    class Stream(httpx.SyncByteStream):
        def __init__(self,data):self.data=data
        def __iter__(self):
            for i in range(0,len(self.data),13):yield self.data[i:i+13]
    def run_http(code,headers,data,budget,sink=None):
        def handler(req):return httpx.Response(code,headers=headers,stream=Stream(data))
        with httpx.Client(transport=httpx.MockTransport(handler),follow_redirects=False) as client:
            return secure_stream(ref,budget,sink=sink,client=client)
    chunks=[]
    count,digest=run_http(200,{"content-length":str(len(payload))},payload,len(payload),chunks.append)
    checks["http_stream_exact_bytes"]=b"".join(chunks)==payload and count==len(payload) and digest==hashlib.sha256(payload).hexdigest()
    for name,code,headers,data,budget in (
        ("redirect",302,{"location":"https://example.invalid"},b"",100),
        ("expired",403,{},b"",100),
        ("declared_oversize",200,{"content-length":"500"},b"abc",3),
        ("actual_oversize",200,{},b"too much",3),
        ("incomplete",200,{"content-length":"10"},b"abc",20),
        ("compressed",200,{"content-encoding":"gzip"},b"abc",100),
    ):
        try:run_http(code,headers,data,budget);checks["http_reject_"+name]=False
        except HTTPException:checks["http_reject_"+name]=True
    wire=b"From: sender@example.invalid\r\nTo: receiver@example.invalid\r\n\r\n.leading dot\r\nplain\r\n.\r\n"
    class FakeSMTP:
        def __init__(self,cap="1000000",reject=(),data_code=354,final_code=250):
            self.esmtp_features={"size":cap};self.reject=set(reject);self.data_code=data_code;self.final_code=final_code
            self.sent=[];self.envelope=[];self.options=[];self.data_started=False
        def __enter__(self):return self
        def __exit__(self,*args):return False
        def login(self,*a):pass
        def has_extn(self,n):return n.lower() in self.esmtp_features
        def mail(self,sender,options=()):self.options=list(options);return 250,b"OK"
        def rcpt(self,address):
            self.envelope.append(address)
            return (550,b"Rejected") if address in self.reject else (250,b"OK")
        def docmd(self,name):self.data_started=True;return self.data_code,b"DATA"
        def send(self,data):self.sent.append(data)
        def getreply(self):return self.final_code,b"RESULT"
    recipients=["one@example.invalid","two@example.invalid"]
    def fake_send(fake,addresses=recipients):
        return smtp_transport("sender@example.invalid","synthetic",addresses,BytesIO(wire),len(wire),factory=lambda *a,**k:fake)
    fake=FakeSMTP()
    checks["smtp_stream_accepted"]=fake_send(fake)==("accepted_by_smtp",0)
    checks["smtp_size_option"]=fake.options==["size="+str(len(wire))]
    checks["smtp_dot_stuffing_exact"]=b"".join(fake.sent)==wire.replace(b"\r\n.",b"\r\n..")+b".\r\n"
    fake=FakeSMTP(cap="10")
    checks["smtp_lower_advertised_limit_blocks_data"]=fake_send(fake)==("message_too_large",0) and not fake.data_started and not fake.sent
    fake=FakeSMTP(reject=recipients)
    checks["smtp_all_recipients_rejected_no_data"]=fake_send(fake)==("rejected_by_smtp",2) and not fake.data_started
    fake=FakeSMTP(reject=[recipients[1]])
    checks["smtp_partial_acceptance"]=fake_send(fake)==("partially_accepted_by_smtp",1)
    fake=FakeSMTP(data_code=554)
    checks["smtp_data_refusal_no_bytes"]=fake_send(fake)==("rejected_by_smtp",2) and not fake.sent
    fake=FakeSMTP(final_code=552)
    checks["smtp_final_refusal_not_success"]=fake_send(fake)==("rejected_by_smtp",2)
    draft=previous.normalize({"to":["fixture@example.invalid"],"subject":"Próba","body":"Zażółć gęślą jaźń.\n.test","files":[{}]})
    prefix,_,ending=mime_prefix(draft,auth.token(),"sender@example.invalid","wp-test-boundary")
    parsed=BytesParser(policy=policy.default).parsebytes(prefix+ending)
    first=list(parsed.iter_parts())[0]
    checks["seven_bit_unicode_body_roundtrip"]=all(b<128 for b in prefix) and "Zażółć gęślą jaźń." in first.get_content()
    # Actual 100 MB incremental Base64 encoder check, without allocating a
    # full attachment or retaining its encoded representation.
    class CountingSink:
        def __init__(self):self.n=0
        def write(self,data):self.n+=len(data);return len(data)
    sink=CountingSink();enc=large.Encoder(sink);block=b"X"*large.CHUNK;left=100_000_000
    while left:
        n=min(left,len(block));enc.write(block[:n]);left-=n
    enc.finish()
    checks["100mb_encoder_exact_wire_length"]=sink.n==large.encoded_bytes(100_000_000)
    checks["100mb_raw_exceeds_default_mime_budget"]=sink.n>DEFAULT_WIRE
    checks["100mb_raw_within_absolute_mime_ceiling"]=sink.n<ABSOLUTE_WIRE
    checks["bounded_spool_slot"]=SPOOL_SLOT.acquire(blocking=False)
    if checks["bounded_spool_slot"]:
        try:checks["second_concurrent_spool_blocked"]=not SPOOL_SLOT.acquire(blocking=False)
        finally:SPOOL_SLOT.release()
    else:checks["second_concurrent_spool_blocked"]=False
    return {"checks":checks,"raw_encoder_fixture_bytes":100_000_000,"raw_encoder_mime_payload_bytes":sink.n}

async def diagnostic():
    result=await previous.diagnostic()
    if result["passed"]!=result["total"]:return result
    try:
        from starlette.concurrency import run_in_threadpool
        extra=await run_in_threadpool(release_tests)
        result["checks"].update(extra["checks"])
        result.update({k:v for k,v in extra.items() if k!="checks"})
        result["passed"]=sum(result["checks"].values());result["total"]=len(result["checks"])
        return result
    except Exception as exc:
        result["checks"]["release_pipeline_completed"]=False
        result["passed"]=sum(result["checks"].values());result["total"]=len(result["checks"])
        result["failure"]={"type":type(exc).__name__}
        if isinstance(exc,HTTPException):result["failure"]["http_status"]=exc.status_code
        return result

def install():
    previous.install()
    large.VERSION=VERSION
    large.safe_url=validate_url
    large.DEFAULT_WIRE=ABSOLUTE_WIRE
    large.configured_wire=configured_wire
    large.prepare=prepare
    large.send_once=send_once
    large.redeem=redeem
    large.mime_prefix=mime_prefix
    large.selftest=diagnostic
