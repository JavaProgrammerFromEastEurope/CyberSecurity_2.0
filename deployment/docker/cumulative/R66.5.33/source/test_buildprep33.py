import os, pathlib, tempfile, unittest
from unittest.mock import patch
from buildprep33 import prepare
ROOT=pathlib.Path(__file__).parent
class BuildPrepTests(unittest.TestCase):
    def test_arm(self):
        with tempfile.TemporaryDirectory() as d, patch.dict(os.environ,{},clear=True):
            r=prepare(ROOT,pathlib.Path(d)/'context','Linux','aarch64')
            self.assertEqual(r['build'],'NOT_RUN'); self.assertEqual(r['readiness'],'PASS')
    def test_mac_denied(self):
        with tempfile.TemporaryDirectory() as d:
            with self.assertRaises(ValueError): prepare(ROOT,pathlib.Path(d)/'context','Darwin','arm64')
    def test_x86_denied(self):
        with tempfile.TemporaryDirectory() as d:
            with self.assertRaises(ValueError): prepare(ROOT,pathlib.Path(d)/'context','Linux','x86_64')
    def test_remote_denied(self):
        with tempfile.TemporaryDirectory() as d, patch.dict(os.environ,{'DOCKER_HOST':'tcp://example.invalid:2375'}):
            with self.assertRaises(ValueError): prepare(ROOT,pathlib.Path(d)/'context','Linux','aarch64')
