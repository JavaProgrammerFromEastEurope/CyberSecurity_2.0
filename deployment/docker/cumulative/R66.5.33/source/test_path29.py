import pathlib,tempfile,unittest,json
from integrity import qualify,read
import test_integrity
class PathTests(unittest.TestCase):
 def test_root_alias(self):
    with tempfile.TemporaryDirectory() as t:
        base=pathlib.Path(t); actual=base/'actual'; actual.mkdir(); alias=base/'alias'; alias.symlink_to(actual,target_is_directory=True)
        fixture=test_integrity.Tests(); fixture.setUp()
        try:
            import shutil
            shutil.copytree(fixture.r,actual,dirs_exist_ok=True)
            self.assertEqual(qualify(alias,json.dumps(fixture.s).encode())['blobs'],3)
        finally: fixture.doCleanups()
 def test_internal_symlink(self):
    with tempfile.TemporaryDirectory() as t:
        root=pathlib.Path(t).resolve(); (root/'real').write_bytes(b'x'); (root/'alias').symlink_to(root/'real'); self.assertRaises(ValueError,read,root,'alias')
