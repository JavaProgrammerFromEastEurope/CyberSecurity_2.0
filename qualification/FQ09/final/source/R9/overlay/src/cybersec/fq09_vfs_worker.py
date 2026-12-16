"""Isolated historical consumer adapter; exact historical source remains unchanged."""
import base64, json, sqlite3, sys, tempfile
from pathlib import Path
from types import SimpleNamespace
from contextlib import ExitStack
from .fq09_vfs import memory_connection, MAX_BYTES


def run(request):
    from .fq08_historical import accounting_contract, canonical_credit, accounting_consumer, accounting_reporting, native_pdf
    if set(request)!={'image','profile','operation','font'} or request['profile'] not in ('canonical','persistent') or request['operation'] not in ('review','render','native'):
        raise ValueError('worker contract')
    raw=base64.b64decode(request['image'],validate=True)
    if len(raw)>MAX_BYTES:raise ValueError('image limit')
    with ExitStack() as stack:
        c=stack.enter_context(memory_connection(raw))
        # Only these two exact historical read consumers need sqlite3.connect.
        # Module-local proxies in this single-use process avoid global patching.
        token=Path('/__fq09_private_memory_image__')
        used=False
        def connect(name,*,uri=False):
            nonlocal used
            if used or not uri or name!=token.resolve().as_uri()+'?mode=ro':raise ValueError('unexpected historical SQLite open')
            used=True
            return c
        accounting_contract.sqlite3=SimpleNamespace(connect=connect)
        canonical_credit.sqlite3=SimpleNamespace(connect=connect)
        p=request['profile'];op=request['operation']
        if op=='review':result=accounting_consumer.snapshot(token,profile=p)
        elif op=='render':
            result=accounting_reporting.render(token,profile=p)
            result['pdf']=base64.b64encode(result['pdf']).decode('ascii')
        else:
            rawfont=base64.b64decode(request['font'],validate=True)
            if not 1<=len(rawfont)<=16*1024*1024:raise ValueError('font size')
            root=Path(stack.enter_context(tempfile.TemporaryDirectory(prefix='fq09-font-')))
            font=root/'font.ttf';font.write_bytes(rawfont)
            pdf,payload=native_pdf.render_native(token,profile=p,font_path=font)
            result=[base64.b64encode(pdf).decode('ascii'),payload]
        if not used:raise ValueError('historical consumer did not use private image')
        return result

if __name__=='__main__':
    try:
        request=json.loads(sys.stdin.buffer.read(112*1024*1024+1))
        print(json.dumps(run(request),ensure_ascii=True,allow_nan=False))
    except (OSError,ValueError,TypeError,KeyError,sqlite3.Error,OverflowError,RecursionError) as e:
        print(type(e).__name__,file=sys.stderr);sys.exit(1)
