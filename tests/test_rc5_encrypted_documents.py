"""Synthetic encrypted fixtures; no real messages or passwords."""
import io
import pytest
from fastapi import HTTPException
from pydantic import SecretStr
import mail_v04_core as core

@pytest.mark.parametrize('password,valid',[(None,False),('wrong',False),('fixture-password',True)])
def test_aes_pdf(password,valid):
    pypdf=pytest.importorskip('pypdf')
    writer=pypdf.PdfWriter()
    writer.add_blank_page(width=100,height=100)
    writer.encrypt('fixture-password',algorithm='AES-256')
    buf=io.BytesIO();writer.write(buf)
    if valid:
        result=core.extract_text('fixture.pdf','application/pdf',buf.getvalue(),SecretStr(password),1000)
        assert result['status']=='no_text_layer_ocr_required' and result['text']==''
    else:
        with pytest.raises(HTTPException) as exc:
            core.extract_text('fixture.pdf','application/pdf',buf.getvalue(),SecretStr(password) if password else None,1000)
        assert exc.value.status_code==422

@pytest.mark.parametrize('password,valid',[(None,False),('wrong',False),('fixture-password',True)])
def test_aes_zip(password,valid):
    pyzipper=pytest.importorskip('pyzipper')
    buf=io.BytesIO()
    with pyzipper.AESZipFile(buf,'w',compression=pyzipper.ZIP_DEFLATED,encryption=pyzipper.WZ_AES) as archive:
        archive.setpassword(b'fixture-password')
        archive.writestr('folder/test.txt',b'synthetic fixture')
    if valid:
        assert core.zip_member(buf.getvalue(),0,SecretStr(password))==('test.txt','text/plain',b'synthetic fixture')
    else:
        with pytest.raises(HTTPException) as exc:
            core.zip_member(buf.getvalue(),0,SecretStr(password) if password else None)
        assert exc.value.status_code==422
