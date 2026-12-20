"""Optional native text PDF for synthetic accounting reports; explicit font required."""
import io,json,hashlib
from pathlib import Path
from .accounting_reporting import bundle

def render_native(path, *, profile, font_path):
    from reportlab.pdfbase import pdfmetrics
    from reportlab.pdfbase.ttfonts import TTFont
    from reportlab.platypus import SimpleDocTemplate, Preformatted
    from reportlab.lib.styles import ParagraphStyle
    font_path=Path(font_path)
    name='Accounting-'+hashlib.sha256(font_path.read_bytes()).hexdigest()
    font=TTFont(name,str(font_path))
    payload=json.dumps(bundle(path,profile=profile),ensure_ascii=False,sort_keys=True,separators=(',',':'),allow_nan=False)
    if any(ord(c) not in font.face.charToGlyph for c in payload):
        raise ValueError('unsupported glyph')
    pdfmetrics.registerFont(font)
    buf=io.BytesIO()
    lines='\n'.join(payload[i:i+60] for i in range(0,len(payload),60))
    SimpleDocTemplate(buf).build([Preformatted(lines,ParagraphStyle('native',fontName=name,fontSize=8,leading=10))])
    return buf.getvalue(),payload
