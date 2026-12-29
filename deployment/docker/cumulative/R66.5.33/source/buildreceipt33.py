"""Offline consistency check of manually collected diagnostic build evidence."""
import hashlib,json,re,sys
from pathlib import Path
from buildqual33 import qualify
from tarcheck33 import EXPECTED

def review(receipt, inspect, snapshot):
    if hashlib.sha256(snapshot).hexdigest()!=EXPECTED: raise ValueError('snapshot mismatch')
    if type(receipt.get('exit')) is not int or receipt['exit']!=0: raise ValueError('build exit')
    if receipt.get('snapshot_sha256')!=EXPECTED: raise ValueError('receipt snapshot mismatch')
    result=qualify(inspect)
    if receipt.get('image_id')!=result['image_id']: raise ValueError('image ID mismatch')
    return dict(result, receipt_consistency='PASS', build='REPORTED_SUCCESS', provenance='UNVERIFIED')

if __name__=='__main__':
    try:
        print(json.dumps(review(json.loads(Path(sys.argv[1]).read_text()),json.loads(Path(sys.argv[2]).read_text()),Path(sys.argv[3]).read_bytes())))
    except (OSError,ValueError,KeyError,TypeError,IndexError) as e:
        print(json.dumps({'receipt_consistency':'FAIL','error':str(e),'production':'BLOCKED/NO-GO'})); sys.exit(1)
