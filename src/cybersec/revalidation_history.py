"""Offline tamper-evident history; verification consumes one bounded snapshot.

Hash chains are not signatures. Directory flock serializes cooperating writers.
Descriptor-relative publication is not independent OS confinement or a trusted head.
"""
from __future__ import annotations

import hashlib
import json
import os
import stat
import errno
import fcntl
import secrets
import time
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from cybersec.evidence_offline import canonical, strict_json, MAX_EVIDENCE_BYTES
from cybersec.config import configured_data_dir

GENESIS = "0" * 64
MAX_PACKAGE_BYTES = 64 * 1024 * 1024


def sha256_bytes(value: bytes) -> str:
    return hashlib.sha256(value).hexdigest()


def _entry_core(entry: dict) -> dict:
    return {k: v for k, v in entry.items() if k != "entry_sha256"}


def _valid_report(report):
    return (isinstance(report, dict) and report.get("report_type") == "continuous-evidence-revalidation"
            and isinstance(report.get("generated_at"), str) and bool(report["generated_at"].strip()))


def _verify_bytes(raw: bytes, source: str) -> dict:
    errors: list[str] = []
    previous = GENESIS
    checked = 0
    try:
        if len(raw) > MAX_EVIDENCE_BYTES:
            raise ValueError("History exceeded size limit")
        # Only physical LF is a JSONL delimiter; preserve U+2028 inside JSON strings.
        entries = [strict_json(line) for line in raw.split(b"\n") if line.strip()]
        for index, entry in enumerate(entries, start=1):
            if not isinstance(entry, dict):
                errors.append(f"entry_{index}:not_object")
                break
            if type(entry.get("sequence")) is not int or entry["sequence"] != index:
                errors.append(f"entry_{index}:sequence_mismatch")
            if entry.get("previous_entry_sha256") != previous:
                errors.append(f"entry_{index}:predecessor_mismatch")
            report = entry.get("report")
            if not _valid_report(report):
                errors.append(f"entry_{index}:invalid_report_shape")
            if entry.get("report_sha256") != sha256_bytes(canonical(report)):
                errors.append(f"entry_{index}:report_hash_mismatch")
            computed = sha256_bytes(canonical(_entry_core(entry)))
            if entry.get("entry_sha256") != computed:
                errors.append(f"entry_{index}:entry_hash_mismatch")
            previous = computed
            checked += 1
    except (ValueError, RecursionError, TypeError) as exc:
        errors.append(f"history_read_error: {exc}")
    return {"report_type": "revalidation-history-verification", "valid": not errors,
            "history_path": source, "entries_checked": checked, "head_sha256": previous, "errors": errors,
            "limitations": ["A hash chain detects edits only relative to a trusted copy of its head hash.",
                            "This format does not provide author authentication; protect/export the head hash separately."]}


def verify_history_file(path: str | Path) -> dict:
    """Verify every report digest, entry digest, sequence and predecessor; no writes."""
    try:
        return _verify_bytes(_snapshot(path), str(path))
    except (OSError, ValueError) as exc:
        return {"report_type": "revalidation-history-verification", "valid": False,
                "entries_checked": 0, "errors": [f"history_read_error: {exc}"]}


LOCK_TIMEOUT=2.0
DIR_FLAGS=os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC

class PublicationUncertainError(RuntimeError):
    """Rename completed, but subsequent durability or identity check failed.
    Inspect the chain before any retry; the operation may have committed.
    """

def _absolute(path):
    p=Path(path)
    if '..' in p.parts or not p.name:
        raise ValueError("Evidence path must have a basename and no parent traversal")
    return Path(os.path.abspath(p))

def _identity(s):
    return s.st_dev,s.st_ino

def _stamp(s):
    return (_identity(s),s.st_mode,s.st_nlink,s.st_size,s.st_mtime_ns,s.st_ctime_ns)

@contextmanager
def _parent(path, *, create=False):
    """Walk every directory component using nofollow, retain the final FD."""
    p=_absolute(path)
    fd=os.open("/", DIR_FLAGS)
    try:
        for part in p.parts[1:-1]:
            try:
                child=os.open(part, DIR_FLAGS, dir_fd=fd)
            except FileNotFoundError:
                if not create:raise
                try:os.mkdir(part,0o700,dir_fd=fd)
                except FileExistsError:pass
                else:os.fsync(fd)
                child=os.open(part,DIR_FLAGS,dir_fd=fd)
            os.close(fd);fd=child
        yield p,fd
    finally:
        os.close(fd)

def _check_parent(path,fd):
    with _parent(path) as (_,current):
        if _identity(os.fstat(current))!=_identity(os.fstat(fd)):
            raise ValueError("Evidence parent identity changed")

def _entry(fd,name):
    try:s=os.stat(name,dir_fd=fd,follow_symlinks=False)
    except FileNotFoundError:return None
    if not stat.S_ISREG(s.st_mode) or s.st_nlink!=1:
        raise ValueError("Evidence entry must be a single-link regular file")
    return _stamp(s)

def _read_at(fd,name,limit):
    before=_entry(fd,name)
    if before is None:raise FileNotFoundError(name)
    if before[3]>limit:raise ValueError("Evidence input exceeded size limit")
    f=os.open(name,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC,dir_fd=fd)
    try:
        if _stamp(os.fstat(f))!=before:raise ValueError("Evidence input identity changed")
        raw=bytearray()
        while len(raw)<=limit:
            chunk=os.read(f,min(1024*1024,limit+1-len(raw)))
            if not chunk:break
            raw.extend(chunk)
        if len(raw)>limit or len(raw)!=before[3] or _stamp(os.fstat(f))!=before or _entry(fd,name)!=before:
            raise ValueError("Evidence input changed or exceeded size limit")
        return bytes(raw),before
    finally:os.close(f)

def _snapshot(path,limit=MAX_EVIDENCE_BYTES):
    with _parent(path) as (p,fd):
        raw,_=_read_at(fd,p.name,limit)
        _check_parent(p,fd)
        return raw

def _destination(path: Path, source: Path):
    # Additional library-level defense: protect configured DB and sidecars.
    path,source=_absolute(path),_absolute(source)
    db=configured_data_dir()/"cybersec.db"
    protected=(source,db,*(Path(str(db)+ext) for ext in ("-wal","-shm","-journal")))
    a=path.resolve()
    for target in protected:
        b=target.resolve()
        if a==b or a in b.parents or b in a.parents:
            raise ValueError("Evidence output overlaps its input, database or journal")
        try:
            if path.samefile(target):raise ValueError("Evidence output aliases protected file")
        except (FileNotFoundError,NotADirectoryError):pass
    try:
        with _parent(path) as (p,fd):_entry(fd,p.name)
    except FileNotFoundError:pass
    except OSError as exc:raise ValueError("Evidence destination parent invalid") from exc

@contextmanager
def _locked_parent(path,*,create=False):
    with _parent(path,create=create) as (p,fd):
        deadline=time.monotonic()+LOCK_TIMEOUT
        while True:
            try:fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB);break
            except BlockingIOError:
                if time.monotonic()>=deadline:raise TimeoutError("Evidence writer lock timeout")
                time.sleep(0.01)
        try:
            _check_parent(p,fd)
            yield p,fd
        finally:fcntl.flock(fd,fcntl.LOCK_UN)

def _publish(p,fd,content,expected):
    """Publish to the pinned directory, after descriptor and entry checks.
    Non-cooperating rename/write races are not excluded by advisory locking.
    """
    _check_parent(p,fd)
    if _entry(fd,p.name)!=expected:raise ValueError("Evidence destination changed")
    tmp="."+p.name+"."+secrets.token_hex(12)+".tmp"
    own=None;published=False
    try:
        f=os.open(tmp,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW|os.O_CLOEXEC,0o600,dir_fd=fd)
        try:
            info=os.fstat(f);own=_identity(info)
            if not stat.S_ISREG(info.st_mode) or info.st_nlink!=1 or info.st_size!=0:
                raise ValueError("Evidence temporary identity invalid")
            rest=memoryview(content)
            while rest:
                n=os.write(f,rest)
                if n<=0:raise OSError(errno.EIO,"short publication write")
                rest=rest[n:]
            os.fsync(f)
            complete=_stamp(os.fstat(f))
            if complete[3]!=len(content):raise ValueError("Evidence temporary size mismatch")
        finally:os.close(f)
        _check_parent(p,fd)
        if _entry(fd,tmp)!=complete or _entry(fd,p.name)!=expected:
            raise ValueError("Evidence publication entry changed")
        os.replace(tmp,p.name,src_dir_fd=fd,dst_dir_fd=fd)
        published=True
        try:
            # Rename can legitimately change ctime: compare identity, size and type.
            actual=_entry(fd,p.name)
            if actual is None or actual[:4]!=complete[:4]:
                raise ValueError("Evidence published identity changed")
            os.fsync(fd)
            _check_parent(p,fd)
        except (OSError,ValueError) as exc:
            raise PublicationUncertainError("Evidence publish completed but durability/identity uncertain; inspect before retry") from exc
    finally:
        if own is not None and not published:
            # Only remove the temp entry if it still denotes our inode.
            try:current=os.stat(tmp,dir_fd=fd,follow_symlinks=False)
            except FileNotFoundError:pass
            else:
                if _identity(current)==own:os.unlink(tmp,dir_fd=fd)

def append_report(history_path: str | Path, report_path: str | Path) -> dict:
    """Append to the exact snapshot verified, not a separately reread chain."""
    history, report_file = Path(history_path), Path(report_path)
    _destination(history, report_file)
    try:report = strict_json(_snapshot(report_file))
    except OSError as exc:raise ValueError("Evidence report input invalid") from exc
    if not _valid_report(report):
        raise ValueError("report must be a continuous-evidence-revalidation JSON object with generated_at")
    # Validate report before creating any destination directory. The directory
    # lock remains held from snapshot through file+directory fsync.
    try:
        with _locked_parent(history,create=True) as (p,fd):
            try:raw,expected=_read_at(fd,p.name,MAX_EVIDENCE_BYTES)
            except FileNotFoundError:
                if _entry(fd,p.name) is not None:raise ValueError("Evidence history changed")
                raw,expected=b"",None
            verification=_verify_bytes(raw,str(history))
            if not verification["valid"]:
                raise ValueError("existing history failed verification; refusing to append")
            entry={"sequence":verification["entries_checked"]+1,
                   "recorded_at":datetime.now(timezone.utc).isoformat().replace("+00:00","Z"),
                   "previous_entry_sha256":verification["head_sha256"],
                   "report_sha256":sha256_bytes(canonical(report)),"report":report}
            entry["entry_sha256"]=sha256_bytes(canonical(entry))
            content=raw+(b"\n" if raw and not raw.endswith(b"\n") else b"")+canonical(entry)+b"\n"
            if len(content)>MAX_EVIDENCE_BYTES:raise ValueError("History exceeded size limit")
            _publish(p,fd,content,expected)
    except OSError as exc:
        if isinstance(exc,TimeoutError):raise
        raise ValueError("Evidence history publication failed") from exc
    return {"appended":True,"sequence":entry["sequence"],"entry_sha256":entry["entry_sha256"],
            "report_sha256":entry["report_sha256"],"history_path":str(history)}


def export_audit_package(history_path: str | Path, output_path: str | Path) -> dict:
    """Export a valid chain using the exact same bytes for digest and payload."""
    history, destination = Path(history_path), Path(output_path)
    _destination(destination, history)
    try:
        raw = _snapshot(history)
        verification = _verify_bytes(raw, str(history))
    except (OSError, ValueError) as exc:
        return {"exported": False, "history_valid": False, "errors": [str(exc)]}
    if not verification["valid"]:
        return {"exported": False, "history_valid": False, "errors": verification["errors"]}
    package = {"format": "cybersec-revalidation-audit-package", "schema_version": 1,
               "exported_at": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
               "history_sha256": sha256_bytes(raw), "history_jsonl": raw.decode("utf-8"),
               "verification": verification,
               "limitations": ["Package integrity is not an external signature.",
                               "For strong tamper evidence, preserve the exported history/head hash independently."]}
    content = (json.dumps(package, indent=2, ensure_ascii=False, allow_nan=False) + "\n").encode()
    if len(content) > MAX_PACKAGE_BYTES:
        raise ValueError("Encoded audit package exceeded size limit")
    try:
        with _locked_parent(destination,create=True) as (p,fd):
            _publish(p,fd,content,_entry(fd,p.name))
    except OSError as exc:
        if isinstance(exc,TimeoutError):raise
        raise ValueError("Evidence package publication failed") from exc
    return {"exported": True, "output": str(destination), "history_valid": True,
            "entries_checked": verification["entries_checked"], "history_sha256": package["history_sha256"]}


def verify_audit_package(package_path: str | Path) -> dict:
    """Validate embedded history in memory, without temporary files or DB."""
    try:
        package = strict_json(_snapshot(package_path, MAX_PACKAGE_BYTES))
        if not isinstance(package, dict) or package.get("format") != "cybersec-revalidation-audit-package" or type(package.get("schema_version")) is not int or package["schema_version"] != 1:
            raise ValueError("unsupported package format or schema")
        history_text = package.get("history_jsonl")
        if not isinstance(history_text, str):
            raise ValueError("history_jsonl must be a string")
        raw = history_text.encode("utf-8")
        digest_ok = sha256_bytes(raw) == package.get("history_sha256")
        chain = _verify_bytes(raw, "embedded-history")
        reported = package.get("verification")
        fields = ("valid", "entries_checked", "head_sha256", "errors")
        claim_ok = isinstance(reported, dict) and all(k in reported and canonical(reported[k]) == canonical(chain[k]) for k in fields)
        return {"report_type": "revalidation-audit-package-verification", "valid": digest_ok and chain["valid"] and claim_ok,
                "package_history_hash_valid": digest_ok, "reported_verification_matches": claim_ok,
                "chain_verification": chain, "author_authenticated": False}
    except (OSError, ValueError, TypeError, RecursionError) as exc:
        return {"report_type": "revalidation-audit-package-verification", "valid": False, "errors": [str(exc)]}
