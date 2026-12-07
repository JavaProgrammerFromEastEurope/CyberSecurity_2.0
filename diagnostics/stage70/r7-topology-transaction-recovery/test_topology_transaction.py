import copy
import errno
import sys
import unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).parent / 'candidate'))
from reconcile_r7.topology_transaction import review, digest


def row(pid=7, ppid=2, pgid=7, start='100.000001'):
    return dict(pid=pid, ppid=ppid, pgid=pgid, start=start)


def denied(pid=7, err=errno.ESRCH):
    return dict(pid=pid, errno=err, returned=0, expected=136)


class TransactionTests(unittest.TestCase):
    def run_review(self, a, n, b, unknown=()):
        native = dict(rows=n, unknown=list(unknown))
        prior = copy.deepcopy((native, a, b))
        r = review(native, a, b)
        self.assertEqual((native, a, b), prior)
        self.assertFalse(r['pid_excluded'])
        self.assertFalse(r['atomic_kernel_snapshot'])
        self.assertFalse(r['authority_verified'])
        self.assertEqual(r['global_coverage'], 'UNCHANGED')
        self.assertEqual(r['production'], 'BLOCKED/NO-GO')
        self.assertEqual(r['admission'], 'UNVERIFIED')
        self.assertTrue(all(x['admission'] == 'UNVERIFIED' for x in r['rows']))
        self.assertEqual(r['native_sha256'], digest(native))
        return r

    def kind(self, a, n, b, unknown=()):
        return self.run_review(a, n, b, unknown)['rows'][0]['kind']

    def test_stable(self):
        self.assertEqual(self.kind({7:row()}, {7:row()}, {7:row()}), 'STABLE_OBSERVED')

    def test_esrch(self):
        self.assertEqual(self.kind({7:row()}, {}, {7:row()}, [denied()]), 'STABLE_TOPOLOGY_NATIVE_ESRCH')

    def test_eperm(self):
        self.assertEqual(self.kind({7:row()}, {}, {7:row()}, [denied(err=errno.EPERM)]), 'STABLE_TOPOLOGY_NATIVE_EPERM')

    def test_after_only(self):
        self.assertEqual(self.kind({}, {}, {7:row()}, [denied()]), 'AFTER_ONLY_OBSERVATION')

    def test_before_only(self):
        self.assertEqual(self.kind({7:row()}, {}, {}, [denied()]), 'BEFORE_ONLY_OBSERVATION')

    def test_pgid(self):
        self.assertEqual(self.kind({7:row(pgid=1)}, {7:row(pgid=1)}, {7:row()}), 'PGID_DISAGREEMENT')

    def test_ppid(self):
        self.assertEqual(self.kind({7:row()}, {7:row()}, {7:row(ppid=1)}), 'PPID_DISAGREEMENT')

    def test_both_topology_fields(self):
        self.assertEqual(self.kind({7:row()}, {7:row()}, {7:row(ppid=1,pgid=1)}), 'PPID_AND_PGID_DISAGREEMENT')

    def test_pid_reuse(self):
        self.assertEqual(self.kind({7:row()}, {}, {7:row(start='100.000002')}, [denied()]), 'IDENTITY_DISAGREEMENT')

    def test_native_only(self):
        self.assertEqual(self.kind({}, {7:row()}, {}), 'COVERAGE_DISAGREEMENT')

    def test_denial_only(self):
        self.assertEqual(self.kind({}, {}, {}, [denied()]), 'NATIVE_DENIAL_WITHOUT_IDENTITY')

    def test_contradictory(self):
        self.assertEqual(self.kind({7:row()}, {7:row()}, {7:row()}, [denied()]), 'CONTRADICTORY_NATIVE_OBSERVATION')

    def test_multiple_denials(self):
        self.assertEqual(self.kind({7:row()}, {}, {7:row()}, [denied(), denied()]), 'MULTIPLE_NATIVE_DENIALS')

    def test_unbound_retained(self):
        d={'reason':'SNAPSHOT_COVERAGE_DRIFT'}
        r=self.run_review({}, {}, {}, [d]); self.assertEqual(r['unbound_denials'], [d])

    def test_full_union(self):
        r=self.run_review({'7':row()}, {'8':row(8)}, {'9':row(9)}, [denied(10)])
        self.assertEqual([x['pid'] for x in r['rows']], [7,8,9,10])

    def test_pid_key_normalization(self):
        r=self.run_review({'7':row()}, {7:row()}, {'7':row()})
        self.assertEqual(len(r['rows']),1)

    def test_bad_pid(self):
        with self.assertRaises(ValueError): review({'rows':{},'unknown':[]},{'07':row()},{})

    def test_pid_mismatch(self):
        with self.assertRaises(ValueError): review({'rows':{},'unknown':[]},{7:row(8)},{})

    def test_duplicate_pid(self):
        with self.assertRaises(ValueError): review({'rows':{},'unknown':[]},{7:row(),'7':row()},{})

    def test_missing_native_roster(self):
        with self.assertRaises(ValueError): review({'rows':{}},{},{})

    def test_invalid_start(self):
        with self.assertRaises(ValueError): review({'rows':{},'unknown':[]},{7:row(start='')},{})

    def test_missing_native_result_not_esrch(self):
        d=denied();d['returned']=1
        self.assertEqual(self.kind({7:row()}, {}, {7:row()}, [d]), 'STABLE_TOPOLOGY_NATIVE_DENIAL')


if __name__ == '__main__': unittest.main()
