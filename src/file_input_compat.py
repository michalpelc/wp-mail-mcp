"""v0.6.8: validated ChatGPT file delivery sources."""
from __future__ import annotations
import hashlib
import mimetypes
import re
import unicodedata
from urllib.parse import urlsplit, parse_qs
from fastapi import HTTPException
import chat_file_send as files

VERSION = "0.6.8"
ORIGINAL_VALIDATE = files.validate_file
ORIGINAL_URL = files.validate_url
ID_RE = r"[^\x00-\x1f\x7f]{1,512}"
AZURE_HOST = "oaisdmntprnortheu.blob.core.windows.net"

def valid_id(ident):
    return (isinstance(ident,str) and bool(re.fullmatch(ID_RE,ident))
            and not any(unicodedata.category(c).startswith("C") for c in ident)
            and not ident.lower().startswith(("http://","https://")))

def validate_url(value):
    if not isinstance(value,str) or not 1<=len(value)<=8192:
        raise HTTPException(422,"Invalid temporary file URL")
    if any(ord(c)<33 or ord(c)>126 for c in value) or "\\" in value:
        raise HTTPException(422,"Invalid temporary file URL")
    try:
        p=urlsplit(value);host=p.hostname or ""
        if host!=AZURE_HOST:
            return ORIGINAL_URL(value)
        if p.scheme!="https" or p.netloc not in (AZURE_HOST,AZURE_HOST+":443") or p.fragment or p.username is not None or p.password is not None or not p.path.startswith("/") or len(p.path.split("/"))<3:
            raise ValueError
        q=parse_qs(p.query,strict_parsing=True,max_num_fields=40)
        # Accept a read-only signed blob URL; never accept write/list/delete SAS.
        if len(q.get("sig",[]))!=1 or not q["sig"][0] or q.get("sp")!=["r"] or len(q.get("se",[]))!=1:
            raise ValueError
        if "sr" in q and q["sr"]!=["b"]:
            raise ValueError
        return value
    except (ValueError,TypeError):
        raise HTTPException(422,"Invalid read-only ChatGPT Azure file URL") from None

def validate_file(value):
    if not isinstance(value,dict):
        raise HTTPException(422,"Invalid ChatGPT file object")
    validate_url(value.get("download_url"))
    if not valid_id(value.get("file_id")):
        raise HTTPException(422,"Invalid opaque ChatGPT file identifier")
    item=dict(value)
    if not item.get("file_name"):
        mime=item.get("mime_type")
        if mime is not None and not isinstance(mime,str):
            raise HTTPException(422,"Invalid attachment media type")
        item["file_name"]="attachment-"+hashlib.sha256(item["file_id"].encode()).hexdigest()[:16]+(mimetypes.guess_extension(mime or "") or "")
    return ORIGINAL_VALIDATE(item)

def install():
    files.VERSION=VERSION
    files.FILE_ID_RE=ID_RE
    files.validate_url=validate_url
    files.validate_file=validate_file

def selftest():
    ref={"file_id":"file_example","download_url":"https://files.oaiusercontent.com/synthetic","file_name":"Załącznik.pdf","mime_type":"application/pdf"}
    checks={}
    for name,ident in (("legacy_id","file_example"),("underscore_id","file_00000000000000000000000000000000"),("uuid_id","12345678-1234-1234-1234-123456789abc"),("qualified_id","attachment:1234"),("compound_id","conversation/file_example/original"),("path_like_id_is_opaque","/opaque/attachment reference.pdf")):
        got=validate_file({**ref,"file_id":ident})
        checks[name]=got["file_id"]==ident and got["download_url"]==ref["download_url"]
    for name,ident in (("url_not_file_id","https://example.invalid"),("control_not_file_id","file_test\r\n"),("empty_id_rejected",""),("oversized_id_rejected","f"*513)):
        try:validate_file({**ref,"file_id":ident});checks[name]=False
        except HTTPException as exc:checks[name]=exc.status_code==422
    without_name=dict(ref);del without_name["file_name"]
    without_name["file_id"]="/opaque/../file name"
    checks["safe_filename_fallback"]=bool(re.fullmatch(r"attachment-[a-f0-9]{16}\.pdf",validate_file(without_name)["file_name"]))
    base="https://"+AZURE_HOST+"/fixture/fixture.pdf"
    suffix="?sv=2024-01-01&sr=b&sp=r&se=2099-01-01T00%3A00%3A00Z&sig=synthetic"
    checks["exact_azure_host_read_only"]=validate_url(base+suffix)==base+suffix
    for name,bad in (
        ("unrelated_azure_rejected","https://anotheraccount.blob.core.windows.net/fixture/fixture.pdf"+suffix),
        ("azure_write_rejected",base+suffix.replace("sp=r","sp=rw")),
        ("azure_unsigned_rejected",base),
        ("azure_http_rejected",base.replace("https:","http:")+suffix),
        ("azure_userinfo_rejected",base.replace("https://","https://user@")+suffix),
        ("azure_port_rejected",base.replace(AZURE_HOST,AZURE_HOST+":8443")+suffix),
        ("azure_suffix_spoof_rejected",base.replace(AZURE_HOST,AZURE_HOST+".example.invalid")+suffix),
        ("azure_fragment_rejected",base+suffix+"#hidden"),
        ("azure_container_permission_rejected",base+suffix.replace("sr=b","sr=c")),
        ("azure_duplicate_signature_rejected",base+suffix+"&sig=other"),
        ("foreign_url_rejected","https://example.invalid/private?private_token=secret"),
    ):
        try:validate_url(bad);checks[name]=False
        except HTTPException as exc:checks[name]=exc.status_code==422 and "private_token" not in str(exc.detail) and "synthetic" not in str(exc.detail)
    return checks
