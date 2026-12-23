import unittest
from unittest.mock import patch
import subprocess
import diagnostic33 as d
class Diagnostic(unittest.TestCase):
    @patch('diagnostic33.platform.system',return_value='Darwin')
    def test_platform(self,_): self.assertEqual(d.collect()['status'],'FAIL')
    @patch.dict('os.environ',{'DOCKER_HOST':'tcp://invalid'},clear=True)
    @patch('diagnostic33.platform.system',return_value='Linux')
    @patch('diagnostic33.platform.machine',return_value='aarch64')
    def test_remote(self,*_): self.assertEqual(d.collect()['commands'],[])
    @patch.dict('os.environ',{},clear=True)
    @patch('diagnostic33.platform.system',return_value='Linux')
    @patch('diagnostic33.platform.machine',return_value='aarch64')
    @patch('diagnostic33.subprocess.run',return_value=subprocess.CompletedProcess([],0,'ok',''))
    def test_inventory(self,run,*_):
        self.assertEqual(d.collect()['status'],'PASS'); self.assertEqual(run.call_count,5)
