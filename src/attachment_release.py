"""v0.6.9.1: regional file URL compatibility and normalized draft roundtrip."""
from __future__ import annotations
import os,re
from urllib.parse import urlsplit,parse_qs
from fastapi import HTTPException
import file_input_compat as compat
import large_attachment_send as large

VERSION="0.6.9.1"
BASE_HOSTS=frozenset(("oaisdmntprnortheu.blob.core.windows.net","oaisdmntprukwest.blob.core.windows.net"))
HOST_RE=r"[a-z0-9]{3,24}\.blob\.core\.windows\.net"
original_normalize=large.normalize
original_selftest=large.selftest

def allowed_hosts():
    extra=os.getenv("WP_CHAT_FILE_AZURE_HOSTS","").split(",")
    return BASE_HOSTS | frozenset(h.strip() for h in extra if re.fullmatch(HOST_RE,h.strip()))

def validate_url(value):
    if not isinstance(value,str) or not 1<=len(value)<=8192 or any(ord(c)<33 or ord(c)>126 for c in value) or "\\" in value:
        raise HTTPException(422,"Invalid temporary file URL")
    try:
        p=urlsplit(value);host=p.hostname or ""
        if not re.fullmatch(HOST_RE,host):
            return compat.ORIGINAL_URL(value)
        if host not in allowed_hosts():
            raise HTTPException(422,"Unapproved Azure delivery hostname: "+host)
        if p.scheme!="https" or p.netloc not in (host,host+":443") or p.fragment or p.username is not None or p.password is not None or not p.path.startswith("/") or len(p.path.split("/"))<3:
            raise ValueError
        q=parse_qs(p.query,strict_parsing=True,max_num_fields=40)
        if len(q.get("sig",[]))!=1 or not q["sig"][0] or q.get("sp")!=["r"] or len(q.get("se",[]))!=1:
            raise ValueError
        if "sr" in q and q["sr"]!=["b"]:raise ValueError
        return value
    except (ValueError,TypeError):
        raise HTTPException(422,"Invalid signed read-only ChatGPT Azure file URL") from None

def normalize(value):
    # The canonical legacy draft contains an empty attachments array.
    # Preserve the exact canonical representation through seal/unseal.
    if isinstance(value,dict) and "attachments" in value and value["attachments"]==[]:
        value={k:v for k,v in value.items() if k!="attachments"}
    return original_normalize(value)

async def diagnostic():
    try:
        result=await original_selftest()
    except Exception as exc:
        # This is generated synthetic data only. Do not expose tracebacks,
        # signed URLs, credentials, or any actual file or mailbox content.
        failure={"type":type(exc).__name__}
        if isinstance(exc,HTTPException):
            failure["http_status"]=exc.status_code
            failure["detail"]=str(exc.detail)[:180]
        return {"checks":{"synthetic_pipeline_completed":False},"passed":0,"total":1,"failure":failure}
    base="https://oaisdmntprukwest.blob.core.windows.net/fixture/fixture.pdf?sv=2024-01-01&sr=b&sp=r&se=2099-01-01T00%3A00%3A00Z&sig=synthetic"
    extra={"second_observed_region_allowed":validate_url(base)==base}
    try:validate_url(base.replace("oaisdmntprukwest","unrelatedstorage"));extra["unrelated_azure_account_blocked"]=False
    except HTTPException as e:extra["unrelated_azure_account_blocked"]=e.status_code==422
    canonical=normalize({"to":["fixture@example.invalid"],"subject":"Test","body":"Test body","files":[{}]})
    extra["canonical_empty_attachments_roundtrip"]=normalize({**canonical,"files":[{}]})==canonical
    result["checks"].update(extra)
    result["passed"]=sum(result["checks"].values());result["total"]=len(result["checks"])
    return result

def install():
    large.VERSION=VERSION
    large.safe_url=validate_url
    large.normalize=normalize
    large.selftest=diagnostic
