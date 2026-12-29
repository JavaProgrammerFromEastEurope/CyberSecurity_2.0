from hash28 import stream_sha256
import hashlib, json, pathlib, re
ROOT=pathlib.Path(__file__).resolve().parent
EXPECTED={'services': {'doctor': {'build': {'context': '.', 'network': 'none'}, 'network_mode': 'none', 'read_only': True, 'user': '10001:10001', 'cap_drop': ['ALL'], 'security_opt': ['no-new-privileges:true'], 'pids_limit': 64, 'mem_limit': '256m', 'memswap_limit': '256m', 'cpus': 1, 'init': True, 'stop_grace_period': '10s', 'restart': 'no', 'tmpfs': ['/tmp:rw,noexec,nosuid,nodev,size=16m']}}}
def check_config(config):
    if config != EXPECTED: raise ValueError("configuration drift")
def verify_blob(root, descriptor):
    digest=descriptor['digest']; size=descriptor['size']
    if not re.fullmatch(r'sha256:[0-9a-f]{64}',digest) or type(size) is not int or size<0: raise ValueError('descriptor')
    root=pathlib.Path(root).resolve(); path=root/'blobs'/'sha256'/digest[7:]
    if path.resolve()!=path or not path.is_file(): raise ValueError('blob path')
    with path.open('rb') as f:
        actual=stream_sha256(f)[0]
    if path.stat().st_size!=size or actual!=digest[7:]: raise ValueError('integrity')
    return True
if __name__=='__main__':
    check_config(json.loads((ROOT/'compose.json').read_text()))
    print('STATIC CONFIG PASS; PRODUCTION BLOCKED/NO-GO')
    raise SystemExit(2)
