"""Stage70 V75 R21: independent, read-only mandatory AJAX lab acceptance.

Never starts ZAP, issues HTTP requests, injects operator answers or promotes an
aggregate R10 diagnostic to production. Caller-supplied status is untrusted.
A complete independent URL proof requires per-ID read-only core.view.message
records in the same trial; old R9 status counters alone cannot recreate URLs.
"""
from __future__ import annotations

import re
from urllib.parse import urlsplit

TARGET = 'http://day03-target:8080/'
MANUAL = ('READONLY','APPLY','256','384','LAB','SNAPSHOT','YES')
ROLES = ('NO_CLIENT','ONE_CLIENT','THREE_CLIENTS','WEBDRIVER')
ARMS = {'A':256,'B':384}
ALLOWED_METHODS = ('GET','HEAD','POST')


def require(condition, reason):
    if condition is not True:
        raise ValueError('R21_'+reason)


def exact_type_int(value):
    return type(value) is int


def resolve_message(record):
    """Validate a supplied read-only core.view.message-shaped trace record.

    This is validation of supplied evidence, NOT an HTTP client. Do not copy
    headers or full URLs into new audit metadata. Input contains sensitive data.
    """
    require(type(record) is dict, 'MESSAGE_RECORD_SCHEMA')
    mid = record.get('result_id')
    require((exact_type_int(mid) or type(mid) is str) and
            re.fullmatch(r'[1-9][0-9]{0,8}', str(mid)) is not None, 'MESSAGE_ID_INVALID')
    message = record.get('message')
    require(type(message) is dict, 'MESSAGE_BODY_SCHEMA')
    require(str(message.get('id')) == str(mid), 'MESSAGE_ID_MISMATCH')
    head = message.get('requestHeader')
    require(type(head) is str and 0 < len(head) <= 8192, 'REQUEST_HEADER_MISSING')
    line = head.split('\n',1)[0].rstrip('\r')
    match = re.fullmatch(r'(GET|HEAD|POST) (http://[^\s]+) HTTP/1\.[01]', line)
    require(match is not None, 'REQUEST_LINE_UNVERIFIED')
    url = match.group(2)
    try:
        parsed = urlsplit(url)
        allowed = (parsed.scheme == 'http' and parsed.hostname == 'day03-target' and
                   parsed.port == 8080 and parsed.username is None and
                   parsed.password is None and parsed.path.startswith('/') and
                   not parsed.fragment and not parsed.netloc.endswith('.') and
                   parsed.netloc == 'day03-target:8080' and
                   '\\' not in url and not any(ord(ch) < 33 for ch in url))
    except (ValueError,TypeError):
        allowed = False
    require(allowed, 'AJAX_OUT_OF_SCOPE_RESULT_REFUSED')
    return str(mid), url


def validate_trial(status, arm, replicate, message_proofs=None):
    """Return an offline contract verdict iff all required fields are present.

    Incomplete or untrusted results are rejected, including a historical
    R10 lab-pass record if raw per-ID message resolutions weren't captured.
    Do not execute this after a security STOP to force AJAX.
    """
    require(type(status) is dict, 'STATUS_SCHEMA')
    require(arm in ARMS and exact_type_int(replicate) and 1 <= replicate <= 3,
            'TRIAL_ID_INVALID')
    if status.get('overall') != 'ZAP_FOCUSED_LAB_PASS_NOT_PRODUCTION':
        raise ValueError('R21_STOP_OR_UNVERIFIED_NOT_A_LAB_PASS')
    require(status.get('target') == TARGET and status.get('active_scan') is False,
            'SCOPE_OR_ACTIVE_SCAN')
    require(status.get('day04') == 'NOT_RUN' and status.get('stage71') == 'NOT_OPENED' and
            status.get('production') == 'BLOCKED/NO-GO', 'STAGE_OR_PRODUCTION_GATE')
    require(status.get('spider') == 'PASS_100_PERCENT', 'SPIDER_NOT_COMPLETE')
    require(status.get('ajax_spider') == 'PASS_COMPLETED_FIREFOX_HEADLESS',
            'AJAX_NOT_COMPLETED')
    require(status.get('passive') == 'PASS_DRAINED_AFTER_SPIDER_AND_AJAX',
            'SECOND_PASSIVE_NOT_COMPLETE')
    checks = status.get('checks')
    require(type(checks) is dict, 'CHECKS_SCHEMA')
    for key,expected in (('api_ready','PASS'),('git_pinned','PASS'),
                         ('docker_images','PASS'),('internal_docker_network','PASS'),
                         ('zap_fixture_context','PASS_EXACT_INTERNAL_TARGET_REGEX'),
                         ('cleanup','PASS')):
        require(checks.get(key) == expected, 'REQUIRED_CHECK_'+key.upper())
    require(checks.get('ajax_browser') == 'firefox-headless', 'FIREFOX_HEADLESS_REQUIRED')
    count = checks.get('ajax_in_scope_result_count')
    require(exact_type_int(count) and count > 0, 'NO_VERIFIED_AJAX_URLS')
    require(checks.get('ajax_number_of_results') == count and
            checks.get('ajax_observed_running') is True, 'AJAX_RESULTS_OR_RUNNING_UNVERIFIED')
    ab = checks.get('v75_ab')
    require(type(ab) is dict and ab.get('status') == 'BUDGET_ENFORCED' and
            ab.get('arm') == arm and ab.get('pid_budget') == ARMS[arm] and
            ab.get('replicate') == replicate, 'BUDGET_ATTESTATION_MISMATCH')
    pid = checks.get('v75_container_pid_numeric_after')
    require(type(pid) is dict and pid.get('pids_max') == ARMS[arm] and
            pid.get('seccomp') == 2 and pid.get('no_new_privs') == 1 and
            exact_type_int(pid.get('pids_denied')) and pid['pids_denied'] >= 0,
            'PID_OR_SANDBOX_ATTESTATION_MISMATCH')
    if arm == 'B':
        require(pid['pids_denied'] == 0, 'B_POSITIVE_PID_DENIAL')
    ajax = checks.get('ajax_diagnostic')
    require(type(ajax) is dict and ajax.get('browser_selected') == 'firefox-headless'
            and ajax.get('scan_started_api') == 'PASS'
            and ajax.get('ajax_observed_running') is True
            and ajax.get('ajax_number_of_results') == count,
            'AJAX_API_START_NOT_PROOF')
    history = ajax.get('ajax_status_history')
    require(type(history) is list and 'running' in history and 'stopped' in history and
            history.index('running') < history.index('stopped'), 'AJAX_STATUS_NOT_COMPLETED')
    wd = ajax.get('real_webdriver_session_probe')
    require(type(wd) is dict and wd.get('webdriver_session_created') is True
            and wd.get('fixture_navigation_confirmed') is True
            and wd.get('failure_category') == 'NONE', 'WEBDRIVER_NOT_VERIFIED')
    lookup = ajax.get('r9_ajax_message_id_lookup')
    require(type(lookup) is dict and lookup.get('method') == 'ZAP_CORE_VIEW_MESSAGE_READONLY'
            and lookup.get('attempts') == count and lookup.get('resolved') == count,
            'R9_MESSAGE_LOOKUP_NOT_VERIFIED')
    trace = status.get('api_trace')
    require(type(trace) is list, 'API_TRACE_ABSENT')
    operations = [e.get('operation') for e in trace if type(e) is dict and e.get('result') == 'PASS']
    require('ajaxSpider.action.scan' in operations and
            'ajaxSpider.view.results' in operations, 'AJAX_API_TRACE_INCOMPLETE')
    require(operations.count('core.view.message') >= count, 'R9_API_TRACE_MESSAGE_MISSING')
    # Enforce evidence order, not mere presence of API operations. The first
    # Passive must precede AJAX, and results and message-ID lookups must follow
    # its start. The final Passive drain must follow the last message lookup.
    first_spider = operations.index('spider.action.scan') if 'spider.action.scan' in operations else -1
    first_passive = operations.index('pscan.view.recordsToScan') if 'pscan.view.recordsToScan' in operations else -1
    ajax_start = operations.index('ajaxSpider.action.scan')
    ajax_results = operations.index('ajaxSpider.view.results')
    first_msg = operations.index('core.view.message')
    require(first_spider >= 0 and first_spider < first_passive < ajax_start < ajax_results < first_msg,
            'AJAX_API_PHASE_ORDER_UNVERIFIED')
    # The *second* passive drain must follow the AJAX/results/message trace.
    last_msg = max(i for i,op in enumerate(operations) if op == 'core.view.message')
    require('pscan.view.recordsToScan' in operations[last_msg+1:],
            'SECOND_PASSIVE_TRACE_MISSING')
    if message_proofs is None:
        raise ValueError('R21_INDEPENDENT_URL_MESSAGE_PROOFS_MISSING')
    require(type(message_proofs) is list and len(message_proofs) == count,
            'MESSAGE_PROOF_COUNT_MISMATCH')
    pairs = [resolve_message(item) for item in message_proofs]
    require(len({mid for mid,url in pairs}) == count, 'REPLAYED_MESSAGE_IDS')
    require(len({url for mid,url in pairs}) == count, 'DUPLICATE_URL_EVIDENCE')
    # User-supplied JSON is not authenticated remote evidence. Offline success
    # NEVER grants lab or production admission. URLs/headers are not persisted.
    return {'admission':'OFFLINE_CONTRACT_SATISFIED_NOT_LAB_ADMISSION','arm':arm,'pid_budget':ARMS[arm],
            'replicate':replicate,'message_ids_verified':count,'url_scope':'INTERNAL_ONLY',
            'second_passive':'PASS','active_scan':False,
            'production':'BLOCKED/NO-GO','causality':'NOT_PROVEN'}


def matrix_gate(cells):
    require(type(cells) is list, 'MATRIX_SCHEMA')
    keys = set()
    expected = {(rep,arm,role) for rep in (1,2,3) for arm in ARMS for role in ROLES}
    for cell in cells:
        require(type(cell) is dict, 'MATRIX_CELL_SCHEMA')
        rep,arm,role = cell.get('replicate'),cell.get('arm'),cell.get('role')
        require(exact_type_int(rep) and rep in (1,2,3) and
                type(arm) is str and arm in ARMS and
                type(role) is str and role in ROLES, 'MATRIX_CELL_KEY_INVALID')
        key = (rep,arm,role)
        require(key not in keys, 'MATRIX_DUPLICATE_CELL')
        keys.add(key)
    missing = expected - keys
    unknown = sum(1 for c in cells if c.get('outcome') not in ('PASS','FAIL') or
                  c.get('pid_denial') == 'UNKNOWN' or
                  c.get('quiescence') not in ('DRAINED','PASS') or
                  c.get('budget_verified') is not True or
                  c.get('sandbox_verified') is not True)
    return {'required':24,'present':len(keys),'missing':len(missing),'unknown':unknown,
            'admission':'OBSERVATIONS_COMPLETE_NOT_PRODUCTION' if not missing and not unknown
            else 'BLOCKED_INCOMPLETE','production':'BLOCKED/NO-GO'}
