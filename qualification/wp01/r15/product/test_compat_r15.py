"""Exact earlier cases whose history or notification configuration dependency changed."""
from test_contracts_r15 import run_selected
from test_contracts_r13 import R13Contracts
from test_contracts_r11 import NewContracts
from test_output_safety_r9 import Paths
from test_output_extended_r9 import Extended
HISTORY=['test_history_two_entry_chain','test_package_verify_no_write_even_temporary','test_history_duplicate_sequence_denied','test_history_boolean_sequence_denied','test_history_export_invalid_no_output','test_history_append_invalid_no_output','test_package_false_claim_denied','test_package_wrong_schema_denied','test_package_changed_history_digest','test_history_library_output_alias_denied','test_history_report_duplicate_denied']
if __name__=='__main__':
    tests=[R13Contracts(n) for n in HISTORY]+[NewContracts('test_delivery_config_valid_no_state'),NewContracts('test_delivery_config_mismatch_no_state'),Paths('test_history_export_input_alias'),Extended('test_history_append_output_input_alias')]
    sys_exit=run_selected(tests,'15 exact historical changed-dependency tests')
    raise SystemExit(sys_exit)
