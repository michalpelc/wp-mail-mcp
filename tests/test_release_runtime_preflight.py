"""Test the manual offline verifier, never a provider connection."""
import importlib.metadata as metadata
import importlib.util
from pathlib import Path
import pytest

spec = importlib.util.spec_from_file_location('release_runtime_check', Path(__file__).resolve().parents[1] / 'scripts/check_runtime.py')
check = importlib.util.module_from_spec(spec)
spec.loader.exec_module(check)


def test_exact_versions_and_extras(tmp_path):
    p = tmp_path / 'requirements.txt'
    p.write_text('# synthetic\nFoo_Bar[crypto]==1.2.3\nother==2.0\n')
    result = check.inspect_runtime(p, (3, 12, 7), {'foo-bar': '1.2.3', 'other': '2.0'}.__getitem__)
    assert result['status'] == 'PASS' and result['pins_checked'] == 2


def test_wrong_python_and_missing_or_wrong_packages(tmp_path):
    p = tmp_path / 'requirements.txt'
    p.write_text('foo==1.0\nbar==2.0\n')
    def lookup(name):
        if name == 'foo':
            raise metadata.PackageNotFoundError(name)
        return '1.0'
    r = check.inspect_runtime(p, (3, 13, 5), lookup)
    assert r['status'] == 'FAIL'
    assert r['pin_mismatches'] == [{'package': 'bar', 'expected': '2.0', 'installed': '1.0'}, {'package': 'foo', 'expected': '1.0', 'installed': None}]


@pytest.mark.parametrize('content', ['foo>=1', 'foo==1\nFoo==2', '', '-r other.txt'])
def test_invalid_requirements_fail_closed(tmp_path, content):
    p = tmp_path / 'requirements.txt'
    p.write_text(content)
    with pytest.raises(ValueError):
        check.inspect_runtime(p, (3, 12, 0), lambda _: '1')
