import io, hashlib, unittest
from hash28 import stream_sha256
class Streaming(unittest.TestCase):
    def test_large(self):
        data=b'x'*200000
        self.assertEqual(stream_sha256(io.BytesIO(data)),(hashlib.sha256(data).hexdigest(),len(data)))
    def test_limit(self):
        with self.assertRaises(ValueError): stream_sha256(io.BytesIO(b'abc'),2)
    def test_empty(self):
        self.assertEqual(stream_sha256(io.BytesIO(b'')),(hashlib.sha256(b'').hexdigest(),0))
