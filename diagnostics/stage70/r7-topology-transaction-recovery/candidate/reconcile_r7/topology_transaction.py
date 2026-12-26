"""Read-only topology transaction diagnostics. Never authorizes cleanup or admission.

Input is one original observation: ps/sysctl before, native rows/denials,
and ps/sysctl after. PID presence/absence does not prove process birth/death.
No sampling, retries, signalling, wait, or kernel atomicity claims occur here.
"""
import errno
import hashlib
import json
from collections import defaultdict


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':'),
                      allow_nan=False).encode('utf-8')


def digest(value):
    return hashlib.sha256(canonical(value)).hexdigest()


def _pid(value):
    if type(value) is int and value > 0:
        return value
    if type(value) is str and value.isascii() and value.isdecimal() and len(value) <= 10:
        number = int(value)
        if number > 0 and str(number) == value:
            return number
    raise ValueError('INVALID_PID_KEY')


def _identity(row, pid):
    if not isinstance(row, dict) or type(row.get('pid')) is not int or row['pid'] != pid:
        raise ValueError('PID_ROW_MISMATCH')
    for key in ('ppid', 'pgid'):
        if type(row.get(key)) is not int or row[key] < 0:
            raise ValueError('INVALID_TOPOLOGY_FIELD')
    if not isinstance(row.get('start'), str) or not row['start']:
        raise ValueError('MISSING_START_IDENTITY')
    # Keep start identity opaque and exact; never round native timestamp strings.
    return row


def _rows(table):
    if not isinstance(table, dict):
        raise ValueError('INVALID_ROW_MAP')
    result = {}
    for key, row in table.items():
        pid = _pid(key)
        if pid in result:
            raise ValueError('DUPLICATE_NORMALIZED_PID')
        result[pid] = _identity(row, pid)
    return result


def _denials(unknown):
    if not isinstance(unknown, list):
        raise ValueError('INVALID_DENIAL_ROSTER')
    indexed = defaultdict(list)
    unbound = []
    for row in unknown:
        if not isinstance(row, dict):
            raise ValueError('INVALID_DENIAL_RECORD')
        if type(row.get('pid')) is int and row['pid'] > 0:
            indexed[row['pid']].append(row)
        else:
            # Some legacy records describe global topology errors, not a single PID.
            unbound.append(row)
    return indexed, unbound


def _kind(a, n, b, denials):
    present = [r for r in (a, n, b) if r is not None]
    if n is not None and denials:
        return 'CONTRADICTORY_NATIVE_OBSERVATION'
    if len(denials) > 1:
        return 'MULTIPLE_NATIVE_DENIALS'
    if len({(r['start'], r.get('domain')) for r in present}) > 1:
        return 'IDENTITY_DISAGREEMENT'
    if len(present) == 3:
        pgid = len({r['pgid'] for r in present}) > 1
        ppid = len({r['ppid'] for r in present}) > 1
        if ppid and pgid:
            return 'PPID_AND_PGID_DISAGREEMENT'
        if pgid:
            return 'PGID_DISAGREEMENT'
        if ppid:
            return 'PPID_DISAGREEMENT'
        return 'STABLE_OBSERVED' if a == n == b else 'OTHER_ROW_DISAGREEMENT'
    if n is None and a is not None and a == b and len(denials) == 1:
        d = denials[0]
        if type(d.get('errno')) is int and d.get('returned') == 0:
            if d['errno'] == errno.ESRCH:
                return 'STABLE_TOPOLOGY_NATIVE_ESRCH'
            if d['errno'] == errno.EPERM:
                return 'STABLE_TOPOLOGY_NATIVE_EPERM'
        return 'STABLE_TOPOLOGY_NATIVE_DENIAL'
    if a is None and b is not None:
        return 'AFTER_ONLY_OBSERVATION'
    if a is not None and b is None:
        return 'BEFORE_ONLY_OBSERVATION'
    if not present:
        return 'NATIVE_DENIAL_WITHOUT_IDENTITY'
    return 'COVERAGE_DISAGREEMENT'


def review(native, before, after):
    """Classify the full union without promoting any observation to PASS.

    Return digests for every observation and preserve original rows separately
    in the caller's evidence. Unknown/global errors are not dropped. Invalid
    input raises; it cannot yield an admission. No caller-supplied PID filter.
    """
    if not isinstance(native, dict) or 'rows' not in native or 'unknown' not in native:
        raise ValueError('INCOMPLETE_NATIVE_OBSERVATION')
    a, n, b = _rows(before), _rows(native['rows']), _rows(after)
    denials, unbound = _denials(native['unknown'])
    result = []
    for pid in sorted(set(a) | set(n) | set(b) | set(denials)):
        x, y, z, d = a.get(pid), n.get(pid), b.get(pid), denials.get(pid, [])
        result.append(dict(pid=pid, kind=_kind(x, y, z, d),
                           before_sha256=digest(x), native_sha256=digest(y),
                           after_sha256=digest(z), denials_sha256=digest(d),
                           admission='UNVERIFIED'))
    return dict(schema='R7-TOPOLOGY-TRANSACTION-DIAGNOSTIC-v1',
                before_sha256=digest(before), native_sha256=digest(native),
                after_sha256=digest(after), rows=result,
                unbound_denials=unbound, atomic_kernel_snapshot=False,
                pid_excluded=False, global_coverage='UNCHANGED',
                authority_verified=False, admission='UNVERIFIED',
                production='BLOCKED/NO-GO')
