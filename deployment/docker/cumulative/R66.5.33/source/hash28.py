import hashlib

def stream_sha256(stream, limit=None):
    h=hashlib.sha256(); count=0
    while True:
        chunk=stream.read(65536)
        if not chunk: break
        count+=len(chunk)
        if limit is not None and count>limit: raise ValueError('size limit')
        h.update(chunk)
    return h.hexdigest(),count
