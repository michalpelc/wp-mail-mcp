"""Offline ZIP verification for the manual release process. Standard library only.

Checks a manifest against every archived file, including exact path, size and
SHA-256. A successful result checks consistency, not a publisher signature.
Does not extract files, load credentials, deploy, or contact the network.
"""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import PurePosixPath
import re
import stat
import sys
import unicodedata
from zipfile import ZipFile, BadZipFile

MANIFEST = 'MANIFEST.json'
MAX_FILES = 1024
MAX_TOTAL_BYTES = 64 * 1024 * 1024
MAX_MANIFEST_BYTES = 1024 * 1024


class InvalidRelease(ValueError):
    pass


def require(condition, message):
    if not condition:
        raise InvalidRelease(message)


def safe_path(name):
    if not isinstance(name, str) or not name or len(name) > 512:
        return False
    if '\\' in name or ':' in name or any(ord(c) < 32 or ord(c) == 127 for c in name):
        return False
    if name.startswith('/') or any(p in ('', '.', '..') for p in name.split('/')):
        return False
    return PurePosixPath(name).as_posix() == name


def unique_json(pairs):
    out = {}
    for key, value in pairs:
        require(key not in out, 'Duplicate manifest JSON key')
        out[key] = value
    return out


def verify(path, expected_version=None):
    with ZipFile(path) as archive:
        entries = archive.infolist()
        require(1 <= len(entries) <= MAX_FILES, 'Invalid archive entry count')
        require(sum(x.file_size for x in entries) <= MAX_TOTAL_BYTES, 'Archive exceeds size limit')
        index = {}
        normalized = set()
        for entry in entries:
            name = entry.filename
            require(safe_path(name) and entry.orig_filename == name, 'Unsafe archive path')
            mode = (entry.external_attr >> 16) & 0xFFFF
            require(not entry.is_dir() and stat.S_IFMT(mode) in (0, stat.S_IFREG), 'Non-regular archive entry')
            require(not (entry.flag_bits & 1), 'Encrypted release entry')
            key = unicodedata.normalize('NFC', name).casefold()
            require(key not in normalized, 'Duplicate or ambiguous archive path')
            normalized.add(key)
            index[name] = entry
        require(MANIFEST in index and index[MANIFEST].file_size <= MAX_MANIFEST_BYTES, 'Missing or oversized manifest')
        manifest = json.loads(archive.read(index[MANIFEST]), object_pairs_hook=unique_json)
        require(isinstance(manifest, dict), 'Invalid manifest object')
        version = manifest.get('version')
        require(isinstance(version, str) and bool(re.fullmatch(r'\d+\.\d+\.\d+(?:-[a-zA-Z0-9.]+)?', version)), 'Invalid release version')
        require(expected_version is None or expected_version == version, 'Unexpected release version')
        files = manifest.get('files')
        require(isinstance(files, list) and 1 <= len(files) < MAX_FILES, 'Invalid manifest file list')
        declared = set()
        for record in files:
            require(isinstance(record, dict), 'Invalid manifest entry')
            name, size, expected = record.get('file'), record.get('size'), record.get('sha256')
            require(safe_path(name) and name != MANIFEST and name not in declared, 'Invalid or duplicate manifest path')
            require(name in index, 'Missing declared file')
            require(type(size) is int and size >= 0 and index[name].file_size == size, 'Declared size mismatch')
            require(isinstance(expected, str) and bool(re.fullmatch(r'[0-9a-f]{64}', expected)), 'Invalid SHA-256 entry')
            digest = hashlib.sha256()
            total = 0
            with archive.open(index[name]) as stream:
                for chunk in iter(lambda: stream.read(65536), b''):
                    total += len(chunk)
                    require(total <= size, 'Decompressed file exceeds declared size')
                    digest.update(chunk)
            require(total == size and digest.hexdigest() == expected, 'SHA-256 or size mismatch')
            declared.add(name)
        require(declared | {MANIFEST} == set(index), 'Undeclared archive entry')
        require({'src/app.py', 'src/requirements.txt', 'src/mail_v04.py'} <= declared, 'Missing runtime entry points')
        return {'version': version, 'verified_files': len(declared), 'archive_entries': len(index), 'runtime_files': sum(n.startswith('src/') for n in declared)}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('archive')
    parser.add_argument('--expected-version')
    args = parser.parse_args(argv)
    try:
        print(json.dumps(verify(args.archive, args.expected_version), sort_keys=True))
    except (InvalidRelease, BadZipFile, OSError, UnicodeError, ValueError, RuntimeError, NotImplementedError) as error:
        # Avoid echoing untrusted paths or manifest contents.
        message = str(error) if isinstance(error, InvalidRelease) else type(error).__name__
        print('Release verification failed: ' + message, file=sys.stderr)
        return 1
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
