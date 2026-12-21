"""Byte-exact transport of retained evidence; never a trust or admission authority."""
from __future__ import annotations
import argparse
import hashlib
import io
import json
import os
from pathlib import Path, PurePosixPath
import re
import stat
import tempfile
import zipfile
from dataclasses import dataclass

CHUNK = 8_000_000
CAP = 10_000_000
INDEX = 'RAW_TRANSPORT_INDEX.json'
ORIGINAL_NAME = 'Archive(20261201-130107).zip'

@dataclass(frozen=True)
class Pin:
    size: int
    sha256: str
    def __post_init__(self):
        require(type(self.size) is int and 0 < self.size <= 100_000_000, 'PIN_SIZE')
        require(isinstance(self.sha256, str) and re.fullmatch('[a-f0-9]{64}', self.sha256), 'PIN_SHA')

def require(condition, reason):
    if not condition:
        raise ValueError(reason)

ORIGINAL = Pin(49_213_285, '165f8040583d06dd0a6b7fa2ebc1128eafdfb9a0b4ddd1469448cb3e7a65a690')

def sha(data):
    return hashlib.sha256(data).hexdigest()

def regular(path, size=None, limit=100_000_000):
    """No symlink traversal, including ancestor components; no FIFO blocking."""
    path = Path(path).absolute()
    require('..' not in path.parts, 'PATH_TRAVERSAL')
    fd = os.open(path.anchor, os.O_RDONLY | os.O_DIRECTORY)
    try:
        for part in path.parts[1:-1]:
            child = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=fd)
            os.close(fd)
            fd = child
        leaf = os.open(path.name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=fd)
        with os.fdopen(leaf, 'rb') as stream:
            before = os.fstat(stream.fileno())
            require(stat.S_ISREG(before.st_mode) and before.st_size <= limit, 'REGULAR_SIZE')
            require(size is None or before.st_size == size, 'EXACT_SIZE')
            data = stream.read(before.st_size + 1)
            after = os.fstat(stream.fileno())
            require(len(data) == before.st_size and (before.st_size, before.st_mtime_ns, before.st_ctime_ns) == (after.st_size, after.st_mtime_ns, after.st_ctime_ns), 'FILE_CHANGED')
            return data
    finally:
        os.close(fd)

def verify(data, pin=ORIGINAL):
    require(len(data) == pin.size and sha(data) == pin.sha256, 'ORIGINAL_PIN_MISMATCH')
    with zipfile.ZipFile(io.BytesIO(data)) as archive:
        infos = archive.infolist()
        require(0 < len(infos) <= 100_000 and sum(x.file_size for x in infos) <= 1_000_000_000, 'ZIP_BOUNDS')
        require(len({x.filename for x in infos}) == len(infos), 'ZIP_DUPLICATE')
        for entry in infos:
            p = PurePosixPath(entry.filename)
            require(not p.is_absolute() and '..' not in p.parts and '\\' not in entry.filename and not stat.S_ISLNK(entry.external_attr >> 16), 'ZIP_UNSAFE')
        require(archive.testzip() is None, 'ZIP_CRC')
    return {'size': pin.size, 'sha256': pin.sha256, 'crc': 'PASS', 'classification': 'EXACT_ARCHIVE_BYTES_NOT_ATTESTATION', 'production': 'BLOCKED/NO-GO', 'installation_authorized': False}

def strict_json(data):
    def pairs(items):
        result = {}
        for k, v in items:
            require(k not in result, 'DUPLICATE_JSON_KEY')
            result[k] = v
        return result
    return json.loads(data, object_pairs_hook=pairs, parse_constant=lambda _: require(False, 'NONFINITE_JSON'))

def write_new(path, data):
    path = Path(path).absolute()
    require(path.parent.resolve() == path.parent, 'OUTPUT_PARENT_ALIAS')
    with tempfile.TemporaryDirectory(prefix='.raw-recovery-', dir=path.parent) as temp:
        p = Path(temp) / 'data'
        fd = os.open(p, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, 'wb') as stream:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        os.link(p, path)  # Atomic no-overwrite publication; no symlink following.
        fd = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)

def part_name(i):
    return f'RAW_ORIGINAL_PART_{i:03d}.zip'

def split(source, dest, pin=ORIGINAL, chunk=CHUNK):
    require(type(chunk) is int and 1 <= chunk <= CHUNK, 'CHUNK_SIZE')
    require((pin.size + chunk - 1) // chunk <= 128, 'PART_COUNT')
    data = regular(source, pin.size)
    verify(data, pin)
    dest = Path(dest).absolute()
    require(dest.parent.resolve() == dest.parent, 'OUTPUT_PARENT_ALIAS')
    dest.mkdir(mode=0o700, exist_ok=False)
    rows = []
    for i, offset in enumerate(range(0, pin.size, chunk)):
        piece = data[offset:offset + chunk]
        buffer = io.BytesIO()
        with zipfile.ZipFile(buffer, 'w', compression=zipfile.ZIP_STORED) as archive:
            archive.writestr('original.part', piece)
        blob = buffer.getvalue()
        require(len(blob) < CAP, 'PART_LIMIT')
        write_new(dest / part_name(i), blob)
        rows.append(dict(file=part_name(i), offset=offset, size=len(piece), sha256=sha(piece), zip_size=len(blob), zip_sha256=sha(blob)))
    index = dict(schema='DAY04_RAW_ORIGINAL_TRANSPORT_V1', size=pin.size, sha256=pin.sha256, chunk_size=chunk, parts=rows)
    index_bytes = (json.dumps(index, indent=2, sort_keys=True) + '\n').encode()
    write_new(dest / INDEX, index_bytes)
    return dict(parts=len(rows), index_sha256=sha(index_bytes), **verify(data, pin))

def join(source, output, index_sha256, pin=ORIGINAL):
    source = Path(source).absolute()
    raw_index = regular(source / INDEX, limit=100_000)
    require(isinstance(index_sha256, str) and re.fullmatch('[a-f0-9]{64}', index_sha256) and sha(raw_index) == index_sha256, 'INDEX_PIN')
    index = strict_json(raw_index)
    require(isinstance(index, dict) and set(index) == {'schema','size','sha256','chunk_size','parts'}, 'INDEX_SCHEMA')
    require(index['schema'] == 'DAY04_RAW_ORIGINAL_TRANSPORT_V1' and type(index['size']) is int and index['size'] == pin.size and index['sha256'] == pin.sha256, 'INDEX_ORIGINAL_PIN')
    chunk = index['chunk_size']
    require(type(chunk) is int and 1 <= chunk <= CHUNK, 'CHUNK_SIZE')
    count = (pin.size + chunk - 1) // chunk
    rows = index['parts']
    require(isinstance(rows, list) and 1 <= count <= 128 and len(rows) == count, 'PART_COUNT')
    data = bytearray()
    for i, row in enumerate(rows):
        require(isinstance(row, dict) and set(row) == {'file','offset','size','sha256','zip_size','zip_sha256'}, 'PART_SCHEMA')
        size = min(chunk, pin.size - i * chunk)
        require(row['file'] == part_name(i) and type(row['offset']) is int and row['offset'] == i * chunk and type(row['size']) is int and row['size'] == size, 'PART_ORDER')
        require(type(row['zip_size']) is int and 0 < row['zip_size'] < CAP, 'PART_LIMIT')
        blob = regular(source / part_name(i), row['zip_size'], CAP - 1)
        require(sha(blob) == row['zip_sha256'], 'PART_ZIP_PIN')
        with zipfile.ZipFile(io.BytesIO(blob)) as archive:
            infos = archive.infolist()
            require(len(infos) == 1 and infos[0].filename == 'original.part' and infos[0].file_size == size and infos[0].compress_type == zipfile.ZIP_STORED and not stat.S_ISLNK(infos[0].external_attr >> 16), 'PART_ZIP_LAYOUT')
            require(archive.testzip() is None, 'PART_CRC')
            piece = archive.read(infos[0])
        require(len(piece) == size and sha(piece) == row['sha256'], 'PART_CONTENT_PIN')
        data.extend(piece)
    data = bytes(data)
    result = verify(data, pin)
    write_new(output, data)
    return dict(parts=count, index_sha256=index_sha256, **result)

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest='mode', required=True)
    p = sub.add_parser('verify'); p.add_argument('source', type=Path)
    p = sub.add_parser('split'); p.add_argument('source', type=Path); p.add_argument('destination', type=Path)
    p = sub.add_parser('join'); p.add_argument('source', type=Path); p.add_argument('destination', type=Path); p.add_argument('--index-sha256', required=True)
    args = parser.parse_args()
    try:
        if args.mode == 'verify': result = verify(regular(args.source, ORIGINAL.size))
        elif args.mode == 'split': result = split(args.source, args.destination)
        else: result = join(args.source, args.destination, args.index_sha256)
        print(json.dumps(result, indent=2, sort_keys=True))
    except (OSError, ValueError, zipfile.BadZipFile, TypeError) as exc:
        parser.exit(4, f'BLOCKED: {type(exc).__name__}: {exc}\n')

if __name__ == '__main__':
    main()
