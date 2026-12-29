import unittest,tempfile,pathlib,hashlib,gzip,os
from stream30 import layer,opened
class Streaming(unittest.TestCase):
 def test_large(self):
    with tempfile.TemporaryDirectory() as t:
        r=pathlib.Path(t).resolve(); p=r/'blobs/sha256'; p.mkdir(parents=True)
        raw=b'x'*(9*1024*1024); h=hashlib.sha256(raw).hexdigest(); (p/h).write_bytes(raw)
        d={'digest':'sha256:'+h,'size':len(raw),'mediaType':'application/vnd.oci.image.layer.v1.tar'}
        layer(r,d,'sha256:'+h)
        with self.assertRaises(ValueError): layer(r,d,'sha256:'+h,limit=1024)
 def test_gzip(self):
    with tempfile.TemporaryDirectory() as t:
        r=pathlib.Path(t).resolve(); p=r/'blobs/sha256'; p.mkdir(parents=True); raw=b'a'*100000; z=gzip.compress(raw); h=hashlib.sha256(z).hexdigest(); (p/h).write_bytes(z)
        d={'digest':'sha256:'+h,'size':len(z),'mediaType':'application/vnd.oci.image.layer.v1.tar+gzip'}
        layer(r,d,'sha256:'+hashlib.sha256(raw).hexdigest())
        with self.assertRaises(ValueError): layer(r,d,'sha256:'+'0'*64)
 def test_parent_link(self):
    with tempfile.TemporaryDirectory() as t:
        r=pathlib.Path(t).resolve(); (r/'a').symlink_to(r,target_is_directory=True)
        with self.assertRaises(ValueError):
            with opened(r,'a/x'): pass
 def test_fifo(self):
    with tempfile.TemporaryDirectory() as t:
        r=pathlib.Path(t).resolve(); os.mkfifo(r/'fifo')
        with self.assertRaises(ValueError):
            with opened(r,'fifo'): pass
