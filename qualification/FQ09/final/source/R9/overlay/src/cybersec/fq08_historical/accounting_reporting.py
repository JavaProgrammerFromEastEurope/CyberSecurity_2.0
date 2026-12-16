"""Offline reports from one read-only synthetic accounting snapshot."""
import json, html, io, textwrap
from .accounting_consumer import snapshot

def bundle(path, *, profile):
    view = snapshot(path, profile=profile)
    a = view['accounting']
    d = a['detail'] if profile == 'canonical' else a['historical_claims']
    return {'schema':'FQ08-REPORTING/1','scope':view['scope'],
            'production':view['production'],'accounting':a,
            'dashboard':{'verified_local_pass':a['verified_local_pass'],
                         'historical_claims':a['historical_claims'],
                         'conflicts':d['conflicts'],
                         'missing':d['missing' if profile=='canonical' else 'missing_slots']}}

def render(path, *, profile):
    """Return JSON, escaped HTML, PDF and dashboard from the same snapshot.
    PDF uses lossless ASCII JSON escapes for non-ASCII characters, not glyphs.
    """
    from reportlab.platypus import SimpleDocTemplate, Preformatted
    from reportlab.lib.styles import ParagraphStyle
    from reportlab.lib.pagesizes import A4
    view=bundle(path,profile=profile)
    payload=json.dumps(view,sort_keys=True,ensure_ascii=True,allow_nan=False,separators=(',',':'))
    # Fixed-width chunks preserve all bytes, including long digests.
    lines='\n'.join(payload[i:i+80] for i in range(0,len(payload),80))
    buf=io.BytesIO()
    SimpleDocTemplate(buf,pagesize=A4).build([Preformatted(lines,ParagraphStyle('payload',fontName='Courier',fontSize=8,leading=10))])
    return {'json':payload,'html':'<!doctype html><meta charset="utf-8"><pre>'+html.escape(payload)+'</pre>', 'pdf':buf.getvalue(),'dashboard':view['dashboard']}
