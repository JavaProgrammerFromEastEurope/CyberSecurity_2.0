import contextlib
import hashlib
import io
import json
import stat
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest.mock import patch

import r7_preflight as r


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def blob(raw):
    return hashlib.sha1(b'blob ' + str(len(raw)).encode() + b'\0' + raw, usedforsecurity=False).hexdigest()


def pin(path):
    raw = path.read_bytes()
    return len(raw), digest(raw)


def manifest(entries):
    return json.dumps({'pins': [{'name': name, 'size': size, 'sha256': sha} for name, (size, sha) in entries]}).encode()


class Preflight(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.archive = self.root / 'a.zip'
        self.make_zip(self.archive)
        self.pin = pin(self.archive)

    def make_zip(self, path, name='file.txt', payload=b'fixture'):
        with zipfile.ZipFile(path, 'w', compression=zipfile.ZIP_STORED) as z:
            z.writestr(name, payload)

    def test_exact_203_index(self):
        raw = ''.join(f'{i}. `a{i}.zip`\n' for i in range(1, 204)).encode()
        self.assertEqual(len(r.index_names(raw, blob(raw))), 203)

    def test_index_tamper(self):
        raw = b'1. `a.zip`\n'
        with self.assertRaises(ValueError):
            r.index_names(raw + b'!', blob(raw), 1)

    def test_index_duplicate(self):
        raw = b'1. `a.zip`\n2. `a.zip`\n'
        with self.assertRaises(ValueError):
            r.index_names(raw, blob(raw), 2)

    def test_manifest_digest(self):
        raw = manifest([('a.zip', self.pin)])
        self.assertEqual(r.load_pins(raw, digest(raw), ['a.zip'], {}), {'a.zip': self.pin})
        with self.assertRaises(ValueError):
            r.load_pins(raw, '0' * 64, ['a.zip'], {})

    def test_manifest_missing(self):
        raw = manifest([('a.zip', self.pin)])
        with self.assertRaises(ValueError):
            r.load_pins(raw, digest(raw), ['a.zip', 'b.zip'], {})

    def test_manifest_duplicate(self):
        raw = manifest([('a.zip', self.pin), ('a.zip', self.pin)])
        with self.assertRaises(ValueError):
            r.load_pins(raw, digest(raw), ['a.zip'], {})

    def test_duplicate_json_key(self):
        raw = b'{"pins":[],"pins":[]}'
        with self.assertRaises(ValueError):
            r.load_pins(raw, digest(raw), [], {})

    def test_manifest_conflicting_predecessor(self):
        raw = manifest([('a.zip', self.pin)])
        with self.assertRaises(ValueError):
            r.load_pins(raw, digest(raw), ['a.zip'], {'a.zip': (0, '0' * 64)})

    def test_valid_zip(self):
        self.assertEqual(r.verify(self.archive, self.pin, 100000, 10)['status'], 'OUTER_SHA256_CRC_OK')

    def test_hash_mismatch(self):
        self.assertEqual(r.verify(self.archive, (self.pin[0], '0' * 64), 100000, 10)['status'], 'FAIL')

    def test_size_mismatch(self):
        self.assertEqual(r.verify(self.archive, (self.pin[0] + 1, self.pin[1]), 100000, 10)['status'], 'FAIL')

    def test_crc_even_when_outer_pin_matches(self):
        self.archive.write_bytes(self.archive.read_bytes().replace(b'fixture', b'fixturE'))
        result = r.verify(self.archive, pin(self.archive), 100000, 10)
        self.assertEqual(result['status'], 'FAIL')
        self.assertIn('CRC', result['reason'])

    def test_unsafe_path(self):
        self.make_zip(self.archive, '../escape')
        self.assertEqual(r.verify(self.archive, pin(self.archive), 100000, 10)['status'], 'FAIL')

    def test_duplicate_zip_member(self):
        import warnings
        with warnings.catch_warnings():
            warnings.simplefilter('ignore', UserWarning)
            with zipfile.ZipFile(self.archive, 'a') as z:
                z.writestr('file.txt', b'other')
        self.assertEqual(r.verify(self.archive, pin(self.archive), 100000, 10)['status'], 'FAIL')

    def test_symlink_member(self):
        info = zipfile.ZipInfo('link')
        info.create_system = 3
        info.external_attr = (stat.S_IFLNK | 0o777) << 16
        with zipfile.ZipFile(self.archive, 'w') as z:
            z.writestr(info, 'target')
        self.assertEqual(r.verify(self.archive, pin(self.archive), 100000, 10)['status'], 'FAIL')

    def test_symlink_archive(self):
        link = self.root / 'link.zip'
        link.symlink_to(self.archive)
        self.assertEqual(r.verify(link, self.pin, 100000, 10)['status'], 'FAIL')

    def test_resource_limit(self):
        self.assertEqual(r.verify(self.archive, self.pin, 1, 10)['status'], 'FAIL')

    def test_missing_and_unpinned(self):
        result = r.audit(['a.zip', 'b.zip'], [self.root], {}, False)
        self.assertEqual([x['status'] for x in result['rows'][:2]], ['NO_TRUSTED_PIN', 'MISSING'])
        self.assertEqual(result['status'], 'BLOCKED')

    def test_conflicting_duplicates(self):
        sub = self.root / 'sub'
        sub.mkdir()
        self.make_zip(sub / 'a.zip', payload=b'mismatch')
        result = r.audit(['a.zip'], [self.root], {'a.zip': self.pin}, True)
        self.assertEqual(result['rows'][0]['status'], 'FAIL_OR_CONFLICT')
        self.assertEqual(result['status'], 'BLOCKED')

    def test_all_outer_ok_never_production(self):
        evidence = self.root / r.EVIDENCE
        self.make_zip(evidence)
        with patch.object(r, 'EVIDENCE_PIN', pin(evidence)):
            result = r.audit(['a.zip'], [self.root], {'a.zip': self.pin}, True)
        self.assertEqual(result['status'], 'OUTER_BYTES_VERIFIED_ONLY')
        self.assertEqual(result['admission']['production'], 'BLOCKED/NO-GO')
        self.assertEqual(result['admission']['missing_proofs'], 314)

    def test_missing_evidence_blocks(self):
        result = r.audit(['a.zip'], [self.root], {'a.zip': self.pin}, True)
        self.assertEqual(result['status'], 'BLOCKED')

    def test_cli_missing_index_exit4(self):
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            rc = r.main(['--index', str(self.root / 'missing.md'), '--root', str(self.root)])
        self.assertEqual(rc, 4)
        self.assertEqual(json.loads(output.getvalue())['status'], 'BLOCKED')


if __name__ == '__main__':
    unittest.main()
