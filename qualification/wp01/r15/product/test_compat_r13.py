"""Only the earlier cases whose product dependency changed."""
from test_contracts_r11 import NewContracts
from test_output_safety_r9 import Paths
from test_output_extended_r9 import Extended
from test_contracts_r9 import *
if __name__=='__main__':
    tests=[NewContracts('test_offline_signed_and_tamper_no_db'),
           Paths('test_history_export_input_alias'),
           Extended('test_history_append_output_input_alias')]
    site=pathlib.Path(sysconfig.get_path('purelib')).resolve()
    assert sys.prefix!=sys.base_prefix and pathlib.Path(cli.__file__).resolve().is_relative_to(site)
    before=tree(site/'cybersec');sentinel=ROOT.parent/'sentinel.txt';pin=digest(sentinel)
    r=unittest.TextTestRunner(verbosity=2).run(unittest.TestSuite(tests))
    data={'tests':r.testsRun,'failures':len(r.failures),'errors':len(r.errors),'skipped':len(r.skipped),'success':r.wasSuccessful(),'kernel':KERNEL,'blocked_events':blocked,'audit_events':audit_events,'installed_payload_unchanged':before==tree(site/'cybersec'),'outside_sentinel_unchanged':pin==digest(sentinel),'scans':0,'scope':'Three exact changed-dependency R9/R11 compatibility cases'}
    (ROOT/'result.json').write_text(json.dumps(data,indent=2))
    sys.exit(0 if r.wasSuccessful() and not blocked and not r.skipped and data['installed_payload_unchanged'] and data['outside_sentinel_unchanged'] else 1)
