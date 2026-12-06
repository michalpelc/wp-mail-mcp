"""Offline preflight for an independent release installation.

Checks Python 3.12 and the exact installed versions of all runtime pins.
This does not make network requests, read credentials, install packages,
verify wheel hashes, or establish that a customer's mailbox is reachable.
"""
from __future__ import annotations

import importlib.metadata as metadata
import json
from pathlib import Path
import re
import sys

PIN = re.compile(r'^([A-Za-z0-9_.-]+)(?:\[[A-Za-z0-9_,.-]+\])?==([A-Za-z0-9_.+!-]+)$')


def inspect_runtime(requirements: Path, version_info=None, lookup=metadata.version):
    if version_info is None:
        version_info = sys.version_info[:3]
    expected = {}
    for number, line in enumerate(requirements.read_text(encoding='utf-8').splitlines(), 1):
        value = line.partition('#')[0].strip()
        if not value:
            continue
        match = PIN.fullmatch(value)
        if not match:
            raise ValueError(f'Expected an exact runtime pin at line {number}')
        name, version = match.groups()
        key = re.sub(r'[-_.]+', '-', name).lower()
        if key in expected:
            raise ValueError(f'Duplicate runtime pin at line {number}')
        expected[key] = version
    if not expected:
        raise ValueError('No runtime pins')
    mismatches = []
    for name, required in sorted(expected.items()):
        try:
            actual = lookup(name)
        except metadata.PackageNotFoundError:
            actual = None
        if actual != required:
            mismatches.append({'package': name, 'expected': required, 'installed': actual})
    python_ok = tuple(version_info[:2]) == (3, 12)
    return {'status': 'PASS' if python_ok and not mismatches else 'FAIL',
            'python': '.'.join(map(str, version_info)), 'python_expected': '3.12',
            'pins_checked': len(expected), 'pin_mismatches': mismatches,
            'scope': 'offline version comparison only'}


def main():
    requirements = Path(__file__).resolve().parents[1] / 'src' / 'requirements.txt'
    try:
        result = inspect_runtime(requirements)
    except (OSError, ValueError) as exc:
        print(json.dumps({'status': 'FAIL', 'reason': str(exc)}))
        return 1
    print(json.dumps(result, indent=2))
    return 0 if result['status'] == 'PASS' else 1


if __name__ == '__main__':
    raise SystemExit(main())
