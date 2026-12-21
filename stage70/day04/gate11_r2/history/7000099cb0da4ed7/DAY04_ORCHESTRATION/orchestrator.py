"""Closed admission boundary for new WP12 coordinator. No scanner execution path."""
import json,sqlite3,pathlib,os
GATE={'production':'BLOCKED/NO-GO','active_scan':'NOT_RUN','general_scanner_admission':'BLOCKED','lab_admission':'BLOCKED','day03_matrix':'1/12','day05':'NOT_OPENED','stage71':'NOT_OPENED'}
ORDER=('ZAP_AJAX_RECEIPT','NUCLEI_PARSER_RECEIPTS','NUCLEI_MARKER_RECEIPT','WATCHDOG_RECEIPT')
class Blocked(ValueError):pass

def admit(engine,operation):
    if engine not in ('ZAP','NUCLEI') or operation not in ('startup','active','fixture','resume'):
        raise Blocked('UNKNOWN_OPERATION')
    # No caller-provided override or admission from historical diagnostic receipts.
    raise Blocked('DAY03_MATRIX_INCOMPLETE; INDEPENDENT_AUTHORITY_AND_MANDATORY_METER_NOT_INTEGRATED')

def sequence(path,verified):
    """Durable ordered historical review, not live orchestration. No automatic retry."""
    if tuple(verified)!=ORDER:raise Blocked('ORDER_OR_RECEIPT_MISSING')
    for k,v in verified.items():
        if not isinstance(v,str) or len(v)!=64 or any(c not in '0123456789abcdef' for c in v):raise Blocked('DIGEST_FORMAT')
    path=pathlib.Path(path)
    if path.exists() or path.is_symlink():raise Blocked('REVIEW_ALREADY_EXISTS')
    fd=os.open(path,os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o600);os.close(fd)
    db=sqlite3.connect(path)
    try:
        db.execute('PRAGMA synchronous=FULL');db.execute('CREATE TABLE review (seq INTEGER PRIMARY KEY, phase TEXT UNIQUE, digest TEXT NOT NULL)');db.commit()
        for i,k in enumerate(ORDER,1):
            with db:db.execute('INSERT INTO review VALUES (?,?,?)',(i,k,verified[k]))
        rows=db.execute('SELECT phase,digest FROM review ORDER BY seq').fetchall()
        if rows!=list(verified.items()):raise Blocked('REVIEW_MISMATCH')
        return {'classification':'ORDERED_HISTORICAL_REVIEW_NOT_LIVE_E2E','receipts':dict(rows),'scanner_starts':0,'meter':'HISTORICAL_FIXTURE_ONLY',**GATE}
    finally:db.close()
