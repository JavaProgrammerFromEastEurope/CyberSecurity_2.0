import hashlib,tempfile,unittest,zipfile
from pathlib import Path
from evidence_naming33 import publish
class Tests(unittest.TestCase):
 def test_failure(self):
  with tempfile.TemporaryDirectory() as d:
   p=publish(d,'build-local',2)
   self.assertIn('INSTALLATION_CLOSURE',p.name)
   with zipfile.ZipFile(p) as z:
    self.assertIn(b'"exit": 2',z.read('status.json')); self.assertIsNone(z.testzip())
   self.assertEqual(Path(str(p)+'.sha256').read_text().split()[0],hashlib.sha256(p.read_bytes()).hexdigest())
 def test_legacy(self):
  with tempfile.TemporaryDirectory() as d:
   old=Path(d)/'Evidence.zip'
   with zipfile.ZipFile(old,'x') as z: z.writestr('report.json','{}')
   p=publish(d,'verify',0); self.assertEqual(old.read_bytes(),p.read_bytes())
 def test_no_overwrite(self):
  with tempfile.TemporaryDirectory() as d:
   p=publish(d,'verify',0); raw=p.read_bytes()
   from unittest.mock import patch
   import datetime
   fixed=datetime.datetime.strptime(p.name.split("_")[-3],"%Y%m%dT%H%M%SZ").replace(tzinfo=datetime.timezone.utc)
   with patch('evidence_naming33.datetime.datetime') as clock:
    clock.now.return_value=fixed
    with self.assertRaises(FileExistsError): publish(d,'verify',0)
   self.assertEqual(raw,p.read_bytes())
