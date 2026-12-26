"""Explicit offline CLI access to exact historical FQ08 contracts, no migration."""
from .fq08_historical import accounting_consumer, accounting_reporting, native_pdf
from .fq09_paths import guard
from contextlib import ExitStack
import os, tempfile, stat, base64, json, subprocess, sys
from .fq09_vfs import mode, snapshot
from pathlib import Path

def _strict(path,profile,operation,font=None):
    with ExitStack() as stack:
        _,image,check=stack.enter_context(snapshot(path))
        font_data=None
        if font is not None:
            _,fd,_=stack.enter_context(guard(font))
            with os.fdopen(os.dup(fd),'rb') as f:raw=f.read(16*1024*1024+1)
            if not 1<=len(raw)<=16*1024*1024:raise ValueError('font limit')
            font_data=base64.b64encode(raw).decode('ascii')
        req={'image':base64.b64encode(image).decode('ascii'),'profile':profile,'operation':operation,'font':font_data}
        p=subprocess.run([sys.executable,'-B','-m','cybersec.fq09_vfs_worker'],input=json.dumps(req).encode(),capture_output=True,timeout=60)
        if p.returncode or len(p.stdout)>128*1024*1024:raise ValueError('strict historical worker denied')
        result=json.loads(p.stdout)
        if operation=='review' and profile=='persistent':
            detail=result['accounting']['detail']
            detail['approvals']={k:tuple(v) for k,v in detail['approvals'].items()}
            detail['original_receipts']=[tuple(v) for v in detail['original_receipts']]
        if operation=='render':result['pdf']=base64.b64decode(result['pdf'],validate=True)
        elif operation=='native':result=(base64.b64decode(result[0],validate=True),result[1])
        check()
        return result


def review(path, profile):
    if mode() in ('required','kernel-required'):return _strict(path,profile,'review')
    with guard(path,sqlite=True) as (p,_,check):
        result=accounting_consumer.snapshot(p,profile=profile)
        check()
        return result

def render(path,profile,*,font=None):
    if mode() in ('required','kernel-required'):return _strict(path,profile,'native' if font is not None else 'render',font)
    with ExitStack() as stack:
        p,_,check=stack.enter_context(guard(path,sqlite=True))
        if font is not None:
            fp,_,_=stack.enter_context(guard(font))
            result=native_pdf.render_native(p,profile=profile,font_path=fp)
        else:
            result=accounting_reporting.render(p,profile=profile)
        check()
        return result

def publication_exit(view):
    """Exit 0 only for a complete bound current publication; retain diagnostic JSON."""
    ops=view['operations']
    return 0 if (not view['orphans'] and ops.get(view['current'])=='BOUND_VALID'
                 and all(v in ('BOUND_VALID','CANCELLED_RETAINED') for v in ops.values())) else 1


def publication(root):
    """Read exact files from guarded descriptors; audit a private bounded snapshot.

    Shared lock protects against cooperating writers. Source directory is never
    modified. Guard checks detect persistent and common replace/restore races;
    they are not an OS-enforced guarantee against a hostile same-UID process.
    """
    import fcntl
    from .fq08_historical import publication_ledger as ledger, publication_audit
    root=Path(root)
    with ExitStack() as stack:
        _,lock,check=stack.enter_context(guard(root/'.publication.lock'))
        fcntl.flock(lock,fcntl.LOCK_SH|fcntl.LOCK_NB)
        scratch=Path(stack.enter_context(tempfile.TemporaryDirectory(prefix='fq08-audit-')))
        total=0
        def copy_regular(src,dst,limit):
            nonlocal total
            try:
                _,fd,_=stack.enter_context(guard(src))
            except FileNotFoundError:
                # Only absence is permitted; dangling symlinks are rejected by guard.
                if os.path.lexists(src): raise
                return False
            except ValueError:
                if not os.path.lexists(src): return False
                raise
            with os.fdopen(os.dup(fd),'rb') as stream: raw=stream.read(limit+1)
            total+=len(raw)
            if len(raw)>limit or total>64*1024*1024: raise ValueError('publication review size limit')
            dst.write_bytes(raw)
            return True
        copy_regular(root/'ledger.json',scratch/'ledger.json',4*1024*1024)
        copy_regular(root/'current.json',scratch/'current.json',1024*1024)
        names=sorted(p.name for p in root.glob('generation-*'))
        if len(names)>256: raise ValueError('publication generation limit')
        for name in names:
            source=root/name
            if not stat.S_ISDIR(source.lstat().st_mode): raise ValueError('unsafe generation')
            dest=scratch/name;dest.mkdir()
        state=ledger.diagnostic_state(scratch)
        for receipt in state['operations'].values():
            if receipt['status']=='CANCELLED': continue
            name=receipt['generation']; dest=scratch/name
            if not dest.is_dir(): continue
            copy_regular(root/name/'report.pdf',dest/'report.pdf',32*1024*1024)
            copy_regular(root/name/'report.pdf.manifest.json',dest/'report.pdf.manifest.json',1024*1024)
        result=publication_audit.inspect(scratch)
        check()
        return result
