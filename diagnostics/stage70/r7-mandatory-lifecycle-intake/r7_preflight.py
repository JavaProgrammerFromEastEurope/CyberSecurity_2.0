#!/usr/bin/env python3
"""Read-only R7 archive outer-byte preflight; never a release/admission gate."""
import argparse
import hashlib
import json
import os
import re
import stat
import sys
import zipfile
import zlib
from pathlib import Path

CHECKPOINT_BLOB = '29206398336abe86661239bc3da1b8e9fe181c70'
CHECKPOINT_COUNT = 203
PREFIX = 'Stage70_R17_DAY07_R7_DAY08_MANDATORY_LIFECYCLE_'
KNOWN = {
    PREFIX + 'SOURCE.zip': (6024052, '2126bb04d0da94e981cb86bccd0713685cd9ddfa5d81143c2ce8764323f00d69'),
    PREFIX + 'QA.zip': (6658076, '7f8748fb2f3875283e051bdb74179509b2ff324e7a3ae16b30721aecee8c3409'),
    PREFIX + 'CHECKSUM.zip': (2677657, '353df8d1441f84602221be2ed6bf611961387103c54a3d55ec0d2afc82bfef6f'),
}
EVIDENCE = 'R7_DAY08_MANDATORY_LIFECYCLE_EVIDENCE.zip'
EVIDENCE_PIN = (53301940, 'bfc87cef2b22b6ed2de39b8a91dc51134040b66306127f108d9a06fa530d9545')
BLOCKED = {'production': 'BLOCKED/NO-GO', 'R2': 'HOLD', 'DAY08': 'NOT_OPENED', 'Stage71': 'NOT_OPENED', 'G18': '0/6', 'historical': '8/26 (30.77%)', 'current': '7/26 (26.92%)', 'untrusted_rows': 6739, 'missing_proofs': 314}
HEX = re.compile(r'[0-9a-f]{64}\Z')
NAME = re.compile(r'[A-Za-z0-9_.()-]+\.zip\Z')
CHUNK = 1024 * 1024


def index_names(raw, expected=CHECKPOINT_BLOB, count=CHECKPOINT_COUNT):
    blob = hashlib.sha1(b'blob ' + str(len(raw)).encode() + b'\0' + raw, usedforsecurity=False).hexdigest()
    if blob != expected:
        raise ValueError('checkpoint discovery index blob mismatch')
    rows = re.findall(r'^(\d+)\. `([^`]+\.zip)`$', raw.decode('utf-8'), re.M)
    names = [name for _, name in rows]
    if [int(n) for n, _ in rows] != list(range(1, count + 1)) or len(set(names)) != count or not all(NAME.fullmatch(n) for n in names):
        raise ValueError('checkpoint discovery index incomplete or invalid')
    return names


def unique_object(items):
    result = {}
    for key, value in items:
        if key in result:
            raise ValueError('duplicate JSON key: ' + key)
        result[key] = value
    return result


def load_pins(raw, trusted_digest, baseline, known=KNOWN):
    if not HEX.fullmatch(trusted_digest or '') or hashlib.sha256(raw).hexdigest() != trusted_digest:
        raise ValueError('manifest digest missing or mismatch')
    obj = json.loads(raw, object_pairs_hook=unique_object)
    if not isinstance(obj, dict) or set(obj) != {'pins'} or not isinstance(obj['pins'], list):
        raise ValueError('expected adapter JSON object with pins array')
    pins = {}
    for entry in obj['pins']:
        if not isinstance(entry, dict) or set(entry) != {'name', 'size', 'sha256'}:
            raise ValueError('invalid pin record')
        name, size, digest = entry['name'], entry['size'], entry['sha256']
        if not isinstance(name, str) or not NAME.fullmatch(name) or name in pins or type(size) is not int or size < 0 or not isinstance(digest, str) or not HEX.fullmatch(digest):
            raise ValueError('invalid or duplicate pin')
        pins[name] = (size, digest)
    if not set(baseline) <= set(pins):
        raise ValueError('historical pins missing from manifest')
    if any(pins.get(name) != pin for name, pin in known.items()):
        raise ValueError('manifest contradicts pinned predecessor receipts')
    if EVIDENCE in pins and pins[EVIDENCE] != EVIDENCE_PIN:
        raise ValueError('manifest contradicts evidence receipt')
    return pins


def discover(roots, names):
    wanted = set(names)
    found = {name: [] for name in names}
    errors = []
    seen = set()
    def walk_error(exc):
        errors.append(str(exc))
    for root in roots:
        root = Path(root)
        if root.is_symlink() or not root.is_dir():
            errors.append('not a non-symlink directory: ' + str(root))
            continue
        for base, dirs, files in os.walk(root, followlinks=False, onerror=walk_error):
            dirs[:] = sorted(d for d in dirs if not Path(base, d).is_symlink())
            for name in sorted(wanted.intersection(files)):
                path = Path(os.path.abspath(Path(base, name)))
                if path not in seen:
                    found[name].append(path)
                    seen.add(path)
    return found, errors


def zip_crc(stream, max_unpacked, max_members):
    with zipfile.ZipFile(stream) as archive:
        items = archive.infolist()
        if len(items) > max_members or sum(x.file_size for x in items) > max_unpacked:
            raise ValueError('ZIP resource limit exceeded')
        seen = set()
        total = 0
        for item in items:
            name = item.orig_filename
            bare = name[:-1] if name.endswith('/') else name
            parts = bare.split('/')
            mode = (item.external_attr >> 16) & 0xFFFF
            kind = stat.S_IFMT(mode)
            if (not bare or '\0' in name or '\\' in name or any(x in ('', '.', '..') for x in parts) or ':' in parts[0] or bare in seen or kind not in (0, stat.S_IFREG, stat.S_IFDIR) or (kind == stat.S_IFDIR and not item.is_dir()) or (kind == stat.S_IFREG and item.is_dir()) or item.flag_bits & 1):
                raise ValueError('unsafe, duplicate, special or encrypted ZIP member: ' + repr(name))
            seen.add(bare)
            actual = 0
            with archive.open(item) as member:
                while True:
                    data = member.read(CHUNK)
                    if not data:
                        break
                    actual += len(data)
                    total += len(data)
                    if total > max_unpacked or actual > item.file_size:
                        raise ValueError('ZIP expanded data limit exceeded')
            if actual != item.file_size:
                raise ValueError('ZIP member length mismatch')
        return len(items)


def verify(path, pin, max_unpacked, max_members):
    record = {'path': str(path), 'status': 'UNVERIFIED'}
    try:
        if not hasattr(os, 'O_NOFOLLOW'):
            raise ValueError('O_NOFOLLOW unavailable')
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(fd, 'rb') as stream:
            before = os.fstat(stream.fileno())
            if not stat.S_ISREG(before.st_mode):
                raise ValueError('not a regular file')
            record['size'] = before.st_size
            if pin is None:
                record['status'] = 'NO_TRUSTED_PIN'
                return record
            if before.st_size != pin[0]:
                raise ValueError('size mismatch')
            digest = hashlib.sha256()
            size = 0
            while True:
                data = stream.read(CHUNK)
                if not data:
                    break
                size += len(data)
                if size > pin[0]:
                    raise ValueError('file grew while reading')
                digest.update(data)
            record['sha256'] = digest.hexdigest()
            if size != pin[0] or record['sha256'] != pin[1]:
                raise ValueError('SHA-256 mismatch')
            stream.seek(0)
            record['zip_members'] = zip_crc(stream, max_unpacked, max_members)
            after = os.fstat(stream.fileno())
            current = os.stat(path, follow_symlinks=False)
            def identity(s):
                return s.st_dev, s.st_ino, s.st_size, s.st_mtime_ns, s.st_ctime_ns
            if identity(before) != identity(after) or identity(after) != identity(current):
                raise ValueError('file identity or metadata changed')
            record['status'] = 'OUTER_SHA256_CRC_OK'
    except (OSError, ValueError, RuntimeError, NotImplementedError, zipfile.BadZipFile, EOFError, zlib.error) as exc:
        record.update(status='FAIL', reason=str(exc))
    return record


def audit(names, roots, pins, manifest_authenticated, max_unpacked=2**31, max_members=100000):
    targets = list(dict.fromkeys([*names, *pins, EVIDENCE]))
    found, errors = discover(roots, targets)
    rows = []
    for name in targets:
        pin = pins.get(name, EVIDENCE_PIN if name == EVIDENCE else None)
        candidates = [verify(path, pin, max_unpacked, max_members) for path in found[name]]
        states = {c['status'] for c in candidates}
        status = 'MISSING' if not states else ('OUTER_SHA256_CRC_OK' if states == {'OUTER_SHA256_CRC_OK'} else ('NO_TRUSTED_PIN' if states == {'NO_TRUSTED_PIN'} else 'FAIL_OR_CONFLICT'))
        rows.append({'name': name, 'historical': name in names, 'status': status, 'candidates': candidates})
    baseline_ok = sum(r['historical'] and r['status'] == 'OUTER_SHA256_CRC_OK' for r in rows)
    required = [r for r in rows if r['historical'] or r['name'] in pins or r['name'] == EVIDENCE]
    ok = manifest_authenticated and not errors and all(r['status'] == 'OUTER_SHA256_CRC_OK' for r in required)
    return {'admission': BLOCKED, 'scope': 'read-only outer archive verification; no hydration, nested manifest, runtime, native or release proof', 'manifest_digest_checked': manifest_authenticated, 'historical_total': len(names), 'historical_outer_verified': baseline_ok, 'discovery_errors': errors, 'status': 'OUTER_BYTES_VERIFIED_ONLY' if ok else 'BLOCKED', 'rows': rows}


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--index', type=Path, required=True, help='exact checkpoint Markdown downloaded from pinned Git commit')
    p.add_argument('--root', type=Path, action='append', required=True)
    p.add_argument('--pins', type=Path, help='adapter JSON from independently authenticated original pin manifest')
    p.add_argument('--manifest-sha256', help='independently obtained SHA-256 of exact adapter JSON')
    p.add_argument('--max-unpacked', type=int, default=2**31)
    p.add_argument('--max-members', type=int, default=100000)
    args = p.parse_args(argv)
    try:
        names = index_names(args.index.read_bytes())
        if bool(args.pins) != bool(args.manifest_sha256) or args.max_unpacked <= 0 or args.max_members <= 0:
            raise ValueError('both manifest arguments required together; limits must be positive')
        pins = load_pins(args.pins.read_bytes(), args.manifest_sha256, names) if args.pins else KNOWN
        result = audit(names, args.root, pins, bool(args.pins), args.max_unpacked, args.max_members)
    except (OSError, ValueError, TypeError) as exc:
        result = {'admission': BLOCKED, 'status': 'BLOCKED', 'error': str(exc)}
    print(json.dumps(result, indent=2, ensure_ascii=True))
    return 0 if result['status'] == 'OUTER_BYTES_VERIFIED_ONLY' else 4


if __name__ == '__main__':
    sys.exit(main())
