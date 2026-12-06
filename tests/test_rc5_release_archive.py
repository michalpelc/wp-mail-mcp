"""Exercise the offline manual release checker without production data."""
import hashlib
import json
from pathlib import Path
import sys
from zipfile import ZipFile, ZipInfo
import pytest
sys.path.insert(0, str(Path(__file__).resolve().parents[1]/'scripts'))
import verify_release as vr

FILES={'src/app.py':b'app', 'src/mail_v04.py':b'entry', 'src/requirements.txt':b'fixture'}

def make_archive(tmp_path, *, change=None, extra=None, edit=None):
    dest=tmp_path/'release.zip'
    manifest={'version':'0.9.0-rc.5','files':[{'file':n,'size':len(b),'sha256':hashlib.sha256(b).hexdigest()} for n,b in FILES.items()]}
    if edit:edit(manifest)
    files=dict(FILES)
    if change:change(files)
    with ZipFile(dest,'w') as archive:
        for n,b in files.items():archive.writestr(n,b)
        archive.writestr('MANIFEST.json',json.dumps(manifest))
        if extra:extra(archive)
    return dest

def test_release_verified(tmp_path):
    assert vr.verify(make_archive(tmp_path), '0.9.0-rc.5')=={'version':'0.9.0-rc.5','verified_files':3,'archive_entries':4,'runtime_files':3}

@pytest.mark.parametrize('bad',['../outside','/absolute','src/../file','src\\windows','src//empty','src/./relative','src/a:b','src/APP.py'])
def test_unsafe_or_ambiguous_path(tmp_path,bad):
    path=make_archive(tmp_path,extra=lambda z:z.writestr(bad,b'bad'))
    with pytest.raises(vr.InvalidRelease):vr.verify(path)

@pytest.mark.parametrize('change',[lambda f:f.pop('src/app.py'),lambda f:f.update({'src/app.py':b'bad'}),lambda f:f.update({'src/app.py':b'longer'}),lambda f:f.update({'extra.txt':b'not declared'})])
def test_tampering(tmp_path,change):
    with pytest.raises(vr.InvalidRelease):vr.verify(make_archive(tmp_path,change=change))

@pytest.mark.parametrize('edit',[lambda m:m['files'].append(dict(m['files'][0])),lambda m:m['files'][0].update({'sha256':'bad'}),lambda m:m['files'][0].update({'size':True}),lambda m:m['files'][0].update({'file':'../outside'}),lambda m:m.update({'version':'invalid'})])
def test_bad_manifest(tmp_path,edit):
    with pytest.raises(vr.InvalidRelease):vr.verify(make_archive(tmp_path,edit=edit))

def test_symlink_rejected(tmp_path):
    def symlink(z):
        info=ZipInfo('link');info.create_system=3;info.external_attr=0o120777<<16
        z.writestr(info,'/etc/passwd')
    with pytest.raises(vr.InvalidRelease):vr.verify(make_archive(tmp_path,extra=symlink))

def test_version_mismatch(tmp_path):
    with pytest.raises(vr.InvalidRelease):vr.verify(make_archive(tmp_path),'0.9.0-rc.4')

def test_missing_required_source(tmp_path):
    def edit(m):m['files']=[x for x in m['files'] if x['file']!='src/app.py']
    with pytest.raises(vr.InvalidRelease):vr.verify(make_archive(tmp_path,change=lambda f:f.pop('src/app.py'),edit=edit))
