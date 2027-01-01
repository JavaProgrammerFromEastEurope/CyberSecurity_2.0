import hashlib
import importlib.util
import json
from pathlib import Path
import zipfile

import pytest

P = Path(__file__).resolve().parents[1] / 'diagnostics/stage70/r7-ingress-refusal-intake/verify_archive.py'
spec = importlib.util.spec_from_file_location('r7_ingress_archive_verifier', P)
v = importlib.util.module_from_spec(spec)
spec.loader.exec_module(v)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def archive(tmp_path, *, wrong_pin=False, extra=False, unsafe=False):
    data = {v.RUNTIME_PREFIX + 'witness.py': b'fixture', 'candidate/example.py': b'pass\n'}
    data['candidate/SOURCE_SNAPSHOT.json'] = json.dumps({'witness.py': '0' * 64 if wrong_pin else sha(b'fixture')}).encode()
    data['candidate/CANDIDATE_PINS.json'] = json.dumps({'example.py': sha(b'pass\n')}).encode()
    data['MANIFEST_SHA256.json'] = json.dumps({k: sha(b) for k, b in data.items()}).encode()
    if extra:
        data['unexpected.txt'] = b'unknown'
    if unsafe:
        data['../unsafe.txt'] = b'unknown'
    path = tmp_path / 'fixture.zip'
    with zipfile.ZipFile(path, 'w') as z:
        for k, b in data.items():
            z.writestr(k, b)
    return path, sha(path.read_bytes())


def test_integrity_does_not_grant_production(tmp_path):
    path, pin = archive(tmp_path)
    assert v.verify(path, pin, (4, 1, 1)) == {
        'manifest': 4, 'runtime': 1, 'candidate': 1, 'integrity': 'PASS',
        'production': 'BLOCKED/NO-GO', 'G18': '0/6'}


def test_wrong_outer_pin_is_rejected(tmp_path):
    path, _ = archive(tmp_path)
    with pytest.raises(ValueError, match='archive SHA-256'):
        v.verify(path, '0' * 64, (4, 1, 1))


def test_wrong_runtime_pin_is_rejected(tmp_path):
    path, pin = archive(tmp_path, wrong_pin=True)
    with pytest.raises(ValueError, match='member SHA-256'):
        v.verify(path, pin, (4, 1, 1))


def test_unregistered_member_is_rejected(tmp_path):
    path, pin = archive(tmp_path, extra=True)
    with pytest.raises(ValueError, match='unregistered'):
        v.verify(path, pin, (4, 1, 1))


def test_path_traversal_is_rejected(tmp_path):
    path, pin = archive(tmp_path, unsafe=True)
    with pytest.raises(ValueError, match='unsafe ZIP path'):
        v.verify(path, pin, (4, 1, 1))
