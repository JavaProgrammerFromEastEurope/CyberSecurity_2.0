"""Offline integrity verification of the private R7 lab archive; not admission."""
import argparse
import hashlib
import json
from pathlib import PurePosixPath
import re
import stat
import zipfile

ARCHIVE_SHA = 'a49b87c81d60359e46d51176f05ec9363dcacf8458cd732253696984bdf90a87'
RUNTIME_PREFIX = 'r7_owner_deadline_archive_recovery/exact_runtime/'


def digest(stream):
    h = hashlib.sha256()
    for chunk in iter(lambda: stream.read(1024 * 1024), b''):
        h.update(chunk)
    return h.hexdigest()


def unique_pairs(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError('duplicate JSON key')
        result[key] = value
    return result


def safe_path(name):
    return (bool(name) and '\\' not in name and not name.startswith('/')
            and all(x not in ('', '.', '..') for x in name.split('/'))
            and str(PurePosixPath(name)) == name and ':' not in name)


def verify(path, expected_sha=ARCHIVE_SHA, counts=(651, 379, 164)):
    with open(path, 'rb') as stream:
        if digest(stream) != expected_sha:
            raise ValueError('archive SHA-256 mismatch')
        stream.seek(0)
        with zipfile.ZipFile(stream) as z:
            infos = z.infolist()
            names = [i.filename for i in infos]
            if len(names) != len(set(names)) or any(not safe_path(n) for n in names):
                raise ValueError('duplicate or unsafe ZIP path')
            if any(i.is_dir() or stat.S_IFMT(i.external_attr >> 16) not in (0, stat.S_IFREG) for i in infos):
                raise ValueError('nonregular ZIP member')
            if sum(i.file_size for i in infos) > 512 * 1024 * 1024:
                raise ValueError('uncompressed size limit')
            def check_registry(name, prefix, count, exact=False):
                pins = json.loads(z.read(name), object_pairs_hook=unique_pairs)
                if not isinstance(pins, dict) or len(pins) != count:
                    raise ValueError('registry count mismatch: ' + name)
                targets = set()
                for key, pin in pins.items():
                    if not safe_path(key) or not isinstance(pin, str) or not re.fullmatch('[0-9a-f]{64}', pin):
                        raise ValueError('invalid pin')
                    target = prefix + key
                    if target not in names:
                        raise ValueError('missing pinned member')
                    with z.open(target) as f:
                        if digest(f) != pin:
                            raise ValueError('member SHA-256 mismatch')
                    targets.add(target)
                if exact and targets != {n for n in names if n.startswith(prefix)} - {name}:
                    raise ValueError('unregistered ZIP member')
                return len(pins)
            manifest = check_registry('MANIFEST_SHA256.json', '', counts[0], True)
            runtime = check_registry('candidate/SOURCE_SNAPSHOT.json', RUNTIME_PREFIX, counts[1], True)
            candidate = check_registry('candidate/CANDIDATE_PINS.json', 'candidate/', counts[2])
            if z.testzip() is not None:
                raise ValueError('CRC mismatch')
    return {'manifest': manifest, 'runtime': runtime, 'candidate': candidate,
            'integrity': 'PASS', 'production': 'BLOCKED/NO-GO', 'G18': '0/6'}


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('archive')
    args = p.parse_args()
    try:
        print(json.dumps(verify(args.archive), sort_keys=True))
    except (OSError, ValueError, zipfile.BadZipFile, RuntimeError) as exc:
        print('INTEGRITY_BLOCKED:', exc)
        return 4
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
