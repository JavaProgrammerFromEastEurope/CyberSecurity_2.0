"""Re-run only exact historical cases whose analytics/preflight branch changed."""
from test_contracts_r9 import *
from test_output_safety_r9 import Paths
from test_contracts_r9 import Contracts
CASES=(
 (Contracts,'test_nonempty_history_and_analytics'),
 (Contracts,'test_history_reappearance_and_report'),
 (Contracts,'test_config_default_report_paths_isolated'),
 (Paths,'test_history_html_sidecar_denial'),
 (Paths,'test_fresh_home_output_collision_before_state'),
)
if __name__=='__main__':
    site=pathlib.Path(sysconfig.get_path('purelib')).resolve()
    assert sys.prefix!=sys.base_prefix and pathlib.Path(cli.__file__).resolve().is_relative_to(site)
    before=tree(site/'cybersec');sentinel=ROOT.parent/'sentinel.txt';pin=digest(sentinel)
    r=unittest.TextTestRunner(verbosity=2).run(unittest.TestSuite(cls(n) for cls,n in CASES))
    data={'tests':r.testsRun,'failures':len(r.failures),'errors':len(r.errors),'skipped':len(r.skipped),'success':r.wasSuccessful(),'test_roster':[cls.__module__+'.'+cls.__name__+'.'+n for cls,n in CASES],'kernel':KERNEL,'blocked_events':blocked,'audit_events':len(audit_events),'installed_payload_unchanged':before==tree(site/'cybersec'),'outside_sentinel_unchanged':pin==digest(sentinel),'scans':0,'scope':'Changed analytics/CLI preflight dependencies only'}
    (ROOT/'result.json').write_text(json.dumps(data,indent=2))
    sys.exit(0 if r.wasSuccessful() and not blocked and not r.skipped and data['installed_payload_unchanged'] and data['outside_sentinel_unchanged'] else 1)
