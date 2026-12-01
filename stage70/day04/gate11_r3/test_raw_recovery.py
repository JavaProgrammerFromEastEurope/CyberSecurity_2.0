import io
import json
from pathlib import Path
import tempfile
import unittest
import zipfile
import raw_recovery as r

class Transport(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(); self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name).resolve(); self.source = self.root/'source.zip'; self.parts = self.root/'parts'; self.output = self.root/'output.zip'
        b = io.BytesIO()
        with zipfile.ZipFile(b, 'w') as z: z.writestr('fixture.txt', b'fixture' * 40)
        self.data = b.getvalue(); self.source.write_bytes(self.data); self.pin = r.Pin(len(self.data), r.sha(self.data))
    def prepare(self):
        self.index_pin = r.split(self.source, self.parts, self.pin, 100)['index_sha256']; return self.index_pin
    def restore(self, pin=None): return r.join(self.parts, self.output, pin or self.index_pin, self.pin)
    def change_index(self, f):
        p = self.parts/r.INDEX; x = json.loads(p.read_bytes()); f(x); b=json.dumps(x).encode(); p.write_bytes(b); self.index_pin=r.sha(b)
    def reject(self):
        with self.assertRaises((ValueError,OSError,zipfile.BadZipFile)): self.restore()
        self.assertFalse(self.output.exists())
    def test_roundtrip(self):
        self.prepare(); x=self.restore(); self.assertEqual(self.output.read_bytes(), self.data); self.assertFalse(x['installation_authorized']); self.assertEqual(x['production'],'BLOCKED/NO-GO')
    def test_wrong_original(self):
        self.source.write_bytes(b'x'*len(self.data))
        with self.assertRaisesRegex(ValueError,'ORIGINAL_PIN'): self.prepare()
        self.assertFalse(self.parts.exists())
    def test_wrong_size(self):
        self.source.write_bytes(b'x')
        with self.assertRaisesRegex(ValueError,'EXACT_SIZE'): self.prepare()
    def test_non_original_default(self):
        with self.assertRaises(ValueError): r.verify(self.data)
    def test_wrong_index_pin(self): self.prepare(); self.index_pin='0'*64; self.reject()
    def test_missing_part(self): self.prepare(); (self.parts/r.part_name(0)).unlink(); self.reject()
    def test_part_tamper(self):
        self.prepare(); p=self.parts/r.part_name(0); b=p.read_bytes(); p.write_bytes(b[:-1]+bytes([b[-1]^1])); self.reject()
    def test_reorder(self): self.prepare(); self.change_index(lambda x:x['parts'].reverse()); self.reject()
    def test_offset(self): self.prepare(); self.change_index(lambda x:x['parts'][0].update(offset=1)); self.reject()
    def test_traversal(self): self.prepare(); self.change_index(lambda x:x['parts'][0].update(file='../outside')); self.reject()
    def test_wrong_outer_pin(self): self.prepare(); self.change_index(lambda x:x.update(sha256='0'*64)); self.reject()
    def test_wrong_part_hash(self): self.prepare(); self.change_index(lambda x:x['parts'][0].update(sha256='0'*64)); self.reject()
    def test_duplicate_keys(self):
        self.prepare(); p=self.parts/r.INDEX; b=p.read_bytes().replace(b'"schema":',b'"schema":"bogus","schema":'); p.write_bytes(b); self.index_pin=r.sha(b); self.reject()
    def test_bool_size(self): self.prepare(); self.change_index(lambda x:x['parts'][0].update(size=True)); self.reject()
    def test_extra_field(self): self.prepare(); self.change_index(lambda x:x.update(approved=True)); self.reject()
    def test_symlink_part(self):
        self.prepare(); p=self.parts/r.part_name(0); q=self.root/'target'; p.rename(q); p.symlink_to(q); self.reject()
    def test_symlink_source(self):
        target=self.root/'target'; self.source.rename(target); self.source.symlink_to(target)
        with self.assertRaises(OSError): self.prepare()
    def test_symlink_ancestor(self):
        self.prepare(); target=self.root/'real'; self.parts.rename(target); self.parts.symlink_to(target, target_is_directory=True); self.reject()
    def test_no_overwrite(self):
        self.prepare(); self.output.write_bytes(b'old')
        with self.assertRaises(FileExistsError): self.restore()
        self.assertEqual(self.output.read_bytes(),b'old')
    def test_no_existing_split_dir(self):
        self.prepare()
        with self.assertRaises(FileExistsError): self.prepare()
    def test_final_pin_even_when_all_parts_rehashed(self):
        self.prepare(); p=self.parts/r.part_name(0); piece=b'x'*100; b=io.BytesIO()
        with zipfile.ZipFile(b,'w') as z:z.writestr('original.part',piece)
        blob=b.getvalue(); p.write_bytes(blob); self.change_index(lambda x:x['parts'][0].update(sha256=r.sha(piece),zip_sha256=r.sha(blob),zip_size=len(blob))); self.reject()
    def test_wrong_zip_layout(self):
        self.prepare(); p=self.parts/r.part_name(0); b=io.BytesIO()
        with zipfile.ZipFile(b,'w') as z:z.writestr('wrong',b'x'*100)
        blob=b.getvalue(); p.write_bytes(blob); self.change_index(lambda x:x['parts'][0].update(zip_sha256=r.sha(blob),zip_size=len(blob))); self.reject()
    def test_crc_error_with_matching_pin(self):
        data=bytearray(self.data); start=data.index(b'fixturefixture'); data[start]^=1; data=bytes(data)
        with self.assertRaisesRegex(ValueError,'ZIP_CRC'):r.verify(data,r.Pin(len(data),r.sha(data)))
    def test_unsafe_zip_even_with_matching_pin(self):
        b=io.BytesIO()
        with zipfile.ZipFile(b,'w') as z:z.writestr('../escape',b'x')
        data=b.getvalue()
        with self.assertRaisesRegex(ValueError,'ZIP_UNSAFE'):r.verify(data,r.Pin(len(data),r.sha(data)))
    def test_duplicate_zip_entries(self):
        import warnings
        b=io.BytesIO()
        with warnings.catch_warnings():
            warnings.simplefilter('ignore',UserWarning)
            with zipfile.ZipFile(b,'w') as z:z.writestr('a',b'1');z.writestr('a',b'2')
        data=b.getvalue()
        with self.assertRaisesRegex(ValueError,'ZIP_DUPLICATE'):r.verify(data,r.Pin(len(data),r.sha(data)))
    def test_chunk_bounds(self):
        with self.assertRaisesRegex(ValueError,'CHUNK_SIZE'):r.split(self.source,self.parts,self.pin,r.CHUNK+1)
    def test_production_shape(self):self.assertEqual((r.ORIGINAL.size+r.CHUNK-1)//r.CHUNK,7)

if __name__=='__main__':unittest.main()
