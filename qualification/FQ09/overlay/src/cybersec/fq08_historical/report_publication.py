"""Offline report publication in a trusted directory by cooperating POSIX writers."""
import os, tempfile, json, fcntl
from contextlib import contextmanager
from pathlib import Path
from .pdf_reports import write_pdf_report, verify_pdf_manifest

class PublicationUncertain(OSError):
    """Pointer may have committed; reconcile before retrying."""

def syncdir(p):
    fd=os.open(p,os.O_RDONLY|os.O_DIRECTORY)
    try: os.fsync(fd)
    finally: os.close(fd)

@contextmanager
def locked(root):
    with (root/'.publication.lock').open('a+b') as f:
        fcntl.flock(f,fcntl.LOCK_EX)
        yield

def current(root):
    root=Path(root)
    try:
        pointer=json.loads((root/'current.json').read_text())
        name=pointer['generation']
        if not isinstance(name,str) or not name.startswith('generation-') or Path(name).name!=name: raise ValueError('invalid generation')
        p=root/name/'report.pdf'; m=p.with_suffix('.pdf.manifest.json')
        if not verify_pdf_manifest(p,m): raise ValueError('invalid report')
        return p,m
    except (OSError,ValueError,TypeError,KeyError) as e:
        raise ValueError('invalid or unavailable current report') from e

def recover(root):
    """Revalidate and sync current; retain all unreferenced generations."""
    root=Path(root)
    with locked(root):
        p,m=current(root)
        for path in (p,m,root/'current.json'):
            with path.open('rb') as f: os.fsync(f.fileno())
        syncdir(p.parent); syncdir(root); syncdir(root.parent)
        return p,m

def publish(data, root, **kwargs):
    root=Path(root); root.mkdir(parents=True,exist_ok=True)
    with locked(root):
        if (root/'current.json').exists(): current(root)
        syncdir(root.parent)
        generation=Path(tempfile.mkdtemp(prefix='generation-',dir=root))
        p,m=write_pdf_report(data,generation/'report.pdf',**kwargs)
        if not verify_pdf_manifest(p,m): raise ValueError('invalid report')
        for path in (p,m):
            with path.open('rb') as f: os.fsync(f.fileno())
        syncdir(generation); syncdir(root)
        fd,tmp=tempfile.mkstemp(prefix='.current-',dir=root)
        try:
            with os.fdopen(fd,'w') as f:
                json.dump({'generation':generation.name},f); f.flush(); os.fsync(f.fileno())
            os.replace(tmp,root/'current.json')
            try: syncdir(root)
            except OSError as e: raise PublicationUncertain(str(generation.name)) from e
        finally:
            if os.path.exists(tmp): os.unlink(tmp)
        return p,m
