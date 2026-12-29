import unittest,tempfile,json,zipfile
from pathlib import Path
from unittest.mock import patch
import installclosure33 as m
class Tests(unittest.TestCase):
 def test_bad_snapshot(self):
  with tempfile.TemporaryDirectory() as d:
   p=Path(d); (p/'bad').write_bytes(b'bad'); (p/'out').mkdir()
   with patch.object(m,'guard') as g:
    self.assertEqual(m.run(p/'bad',p/'out'),1); g.assert_not_called()
   with zipfile.ZipFile(p/'out/Evidence.zip') as z: self.assertIsNone(z.testzip())
 def test_platform(self):
  with patch.object(m.platform,'system',return_value='Darwin'):
   with self.assertRaises(ValueError): m.guard()
 def test_override(self):
  with patch.object(m.platform,'system',return_value='Linux'),patch.object(m.platform,'machine',return_value='aarch64'),patch.dict(m.os.environ,{'DOCKER_HOST':'invalid'}):
   with self.assertRaises(ValueError): m.guard()
