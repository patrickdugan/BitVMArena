"""Finite policy-model check and read-only audit of pinned regtest metadata."""
import argparse
import hashlib
import itertools
import json
from pathlib import Path
import sys
import unittest
from collections import Counter

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / 'pq_race_01'))
from audit import BOUND, KNOWN, Fixture, audit

# Git blob SHA-1 pins at Arena revision 2953eed03fccf30e0545f147ff4f2be35baa7dc3.
PINS = {
    'bitvm2': ('c2662147f92480e4792b074ba58f29ce42870036', 32, 32, 106, 27),
    'bitvm3': ('a6802e7e5420dc43f5b7e7691eff8b62bc373359', 96, 98, 192, 53),
    'bitvm3-iob': ('2abfd9900dfc6a72cd773b895ce39b3dd692c622', 46, 47, 90, 32),
    'bitvm3-m14': ('549f57236851bd7ac447bb595b3502830cab91c7', 8, 10, 20, 2),
    'bitvm3-setup': ('fa013c29d73391ed0909fb1353e52e39edba7015', 16, 16, 25, 6),
}
CORE = 'f79eeb94e1379986df9f7be4c78c8fc8e18dc9be64a31cbaa8acad249d3db77a'


def subsets(values):
    values = sorted(values)
    return [tuple(x) for n in range(len(values) + 1)
            for x in itertools.combinations(values, n)]


def model_report():
    routes = subsets(KNOWN)
    # For a nonconforming outcome, surviving binding guards must be false.
    truths = [frozenset(x) for x in subsets(KNOWN - BOUND)]
    counts = Counter()
    for n in (1, 2):
        for rs in itertools.combinations(routes, n):
            for complete in (False, True):
                verdict = audit(Fixture(rs, complete), False)['status']
                counts['inventories'] += 1
                counts[verdict] += 1
                permitted = False
                for truth in truths:
                    counts['nonconforming_valuations'] += 1
                    accepts = any(set(r) <= truth for r in rs)
                    permitted |= accepts
                    if verdict == 'protected':
                        counts['certified_valuations'] += 1
                        if accepts:
                            raise AssertionError('certificate soundness failure')
                if verdict == 'protected' and not complete:
                    raise AssertionError('incomplete certificate')
                if verdict == 'binding_gap' and not permitted:
                    raise AssertionError('inconsistent planted gap')
    return {'evidence_level': 'synthetic-model', 'counts': dict(counts),
            'guard_types': len(KNOWN), 'distinct_route_sets': len(routes),
            'max_routes_per_inventory': 2, 'nonconforming_guard_assignments': len(truths),
            'native_executions': 0, 'lean_kernel_executions': 0,
            'legitimate_availability': 'unmeasured'}


def git_blob(raw):
    return hashlib.sha1(b'blob ' + str(len(raw)).encode() + b'\0' + raw).hexdigest()


def checked(condition, message):
    if not condition:
        raise ValueError(message)


def native_metadata(track, raw):
    pin, count, funds, confirms, rejects = PINS[track]
    checked(git_blob(raw) == pin, 'pinned report bytes differ')
    j = json.loads(raw)
    p = j['provenance']
    checked(j['track'] == track and j['evidence_level'] == 'bitcoin-core-regtest-transactions', 'track/evidence mismatch')
    checked(p['chain'] == 'regtest' and p['p2p_network_active'] is False and p['version'] == 310100 and p['binary_sha256'] == CORE, 'provenance mismatch')
    cases = j['cases']
    checked(len(cases) == count == len({c['id'] for c in cases}), 'case count/identity mismatch')
    checked(all(c['expectation_met'] is True for c in cases), 'recorded expectation failure')
    checked(all(any(s['kind'] == 'fund' for s in c['steps']) for c in cases), 'missing recorded funding')
    steps = [s for c in cases for s in c['steps']]
    funding = [s for s in steps if s['kind'] == 'fund']
    txs = [s for s in steps if s['kind'] == 'tx']
    checked(len(funding) == funds == len({s['txid'] for s in funding}), 'funding count/identity mismatch')
    checked(all(type(s['allowed']) is bool and type(s['confirmed']) is bool for s in txs), 'invalid recorded flags')
    c = sum(s['confirmed'] for s in txs)
    # Match bitvm_corpus.track.finalize_report: block acceptance is distinct from relay policy.
    r = sum(not s['allowed'] and not s.get('block_accepted') for s in txs)
    checked(c == confirms and r == rejects, 'recount differs from pin')
    checked(j['summary'] == {'cases': count, 'confirmed_transactions': c,
                            'rejected_transactions': r, 'expectation_failures': []}, 'summary mismatch')
    return {'track': track, 'blob_sha': pin, 'cases': count, 'funding_events': funds,
            'confirmed_transactions': c, 'rejected_transactions': r,
            'evidence_level': 'pinned-recorded-regtest-metadata',
            'authorization_admission': 'UNVERIFIED'}


class Tests(unittest.TestCase):
    def test_exhaustive(self):
        c = model_report()['counts']
        self.assertEqual(c['inventories'], 4160)
        self.assertEqual(c['nonconforming_valuations'], 33280)
        self.assertEqual(c['protected'], 1596)
        self.assertEqual(c['certified_valuations'], 12768)

    def test_empty_route(self):
        self.assertEqual(audit(Fixture(((),)), False)['status'], 'binding_gap')

    def test_missing_inventory(self):
        self.assertEqual(audit(Fixture((), False), False)['status'], 'unverified')

    def test_unknown(self):
        self.assertEqual(audit(Fixture((('unknown',),)), False)['status'], 'unverified')

    def test_wrong_pin(self):
        with self.assertRaisesRegex(ValueError, 'pinned report bytes differ'):
            native_metadata('bitvm3', b'{}')


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--test', action='store_true')
    p.add_argument('--native-root', type=Path)
    a = p.parse_args()
    if a.test:
        unittest.main(argv=['verify.py', '-v'])
        return
    result = model_report()
    if a.native_root:
        result['native_metadata'] = [native_metadata(t, (a.native_root / (t + '-core31.1.json')).read_bytes()) for t in PINS]
    print(json.dumps(result, indent=2, sort_keys=True))


if __name__ == '__main__':
    main()
