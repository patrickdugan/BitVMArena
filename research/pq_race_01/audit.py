"""PQ-RACE-01: synthetic terminal-policy assurance audit; no network or keys."""
import argparse
import json
import unittest
from collections import Counter
from dataclasses import dataclass

BOUND = frozenset({'pq_bound', 'fixed_bound', 'proof_bound'})
KNOWN = BOUND | {'ecc_bound', 'proof_only', 'unknown'}
GRID = (0, 21, 292, 600, 3600)


@dataclass(frozen=True)
class Fixture:
    # Each tuple represents all guards on one alternative terminal route.
    # A *_bound guard must bind the original target, payout and successor.
    routes: tuple[tuple[str, ...], ...]
    complete: bool = True

    def __post_init__(self):
        if any(g not in KNOWN for route in self.routes for g in route):
            raise ValueError('unrecognized guard')
        if self.complete and not self.routes:
            raise ValueError('empty complete inventory')


FIXTURES = {
    'ecc_only': Fixture((('ecc_bound',),)),
    'pq_only': Fixture((('pq_bound',),)),
    'pq_and_ecc': Fixture((('pq_bound', 'ecc_bound'),)),
    'pq_or_ecc': Fixture((('pq_bound',), ('ecc_bound',))),
    'proof_only': Fixture((('proof_only',),)),
    'proof_and_fixed': Fixture((('proof_only', 'fixed_bound'),)),
    'unknown_recovery': Fixture((('pq_bound',), ('unknown',))),
    'incomplete_inventory': Fixture((('pq_bound',),), False),
    'missing_inventory': Fixture((), False),
}


def audit(fixture: Fixture, ecc_trusted: bool) -> dict:
    states = []
    for route in fixture.routes:
        guards = set(route)
        if guards & BOUND or (ecc_trusted and 'ecc_bound' in guards):
            states.append('protected')
        elif 'unknown' in guards:
            states.append('unverified')
        else:
            states.append('binding_gap')
    if 'binding_gap' in states:
        status = 'binding_gap'
    elif not fixture.complete or 'unverified' in states:
        status = 'unverified'
    else:
        status = 'protected'
    return {'status': status, 'routes': states,
            'inventory_complete': fixture.complete,
            'legitimate_availability': 'unmeasured'}


def report() -> dict:
    loss = {n: audit(f, False) for n, f in FIXTURES.items()}
    trusted = {n: audit(f, True) for n, f in FIXTURES.items()}
    cells = []
    for latency in GRID:
        for exposure in GRID:
            # Conservative equality. No transaction or chain timing model.
            statuses = {n: audit(f, exposure < latency)['status']
                        for n, f in FIXTURES.items()}
            cells.append({'assumed_loss_latency_s': latency,
                          'assumed_exposure_s': exposure,
                          'statuses': statuses})
    return {'campaign': 'PQ-RACE-01', 'evidence_level': 'synthetic-model',
            'fixture_count': len(FIXTURES), 'sweep_cells': len(cells),
            'fixture_evaluations': len(cells) * len(FIXTURES),
            'all_ecc_lost': loss, 'ecc_trusted': trusted,
            'loss_counts': dict(Counter(r['status'] for r in loss.values())),
            'trusted_counts': dict(Counter(r['status'] for r in trusted.values())),
            'sweep': cells, 'native_executions': 0, 'lean_proofs': 0}


class Tests(unittest.TestCase):
    def status(self, name, trusted=False):
        return audit(FIXTURES[name], trusted)['status']

    def test_ecc_control(self):
        self.assertEqual(self.status('ecc_only', True), 'protected')
        self.assertEqual(self.status('ecc_only'), 'binding_gap')

    def test_pq_control(self):
        self.assertEqual(self.status('pq_only'), 'protected')

    def test_and(self):
        self.assertEqual(self.status('pq_and_ecc'), 'protected')

    def test_or(self):
        self.assertEqual(self.status('pq_or_ecc'), 'binding_gap')

    def test_proof_binding(self):
        self.assertEqual(self.status('proof_only'), 'binding_gap')
        self.assertEqual(self.status('proof_and_fixed'), 'protected')
        self.assertEqual(audit(Fixture((('proof_bound',),)), False)['status'], 'protected')

    def test_unknown(self):
        for name in ('unknown_recovery', 'incomplete_inventory', 'missing_inventory'):
            self.assertEqual(self.status(name), 'unverified')
        self.assertEqual(audit(Fixture((('unknown', 'fixed_bound'),)), False)['status'], 'protected')

    def test_unconditional(self):
        self.assertEqual(audit(Fixture(((),)), False)['status'], 'binding_gap')

    def test_invalid(self):
        with self.assertRaises(ValueError):
            Fixture((('typo',),))
        with self.assertRaises(ValueError):
            Fixture(())

    def test_monotonicity(self):
        severity = {'protected': 0, 'unverified': 1, 'binding_gap': 2}
        for f in FIXTURES.values():
            self.assertLessEqual(severity[audit(f, True)['status']], severity[audit(f, False)['status']])

    def test_report(self):
        r = report()
        self.assertEqual(r['fixture_evaluations'], 225)
        self.assertEqual(r['loss_counts'], {'protected': 3, 'binding_gap': 3, 'unverified': 3})
        for c in r['sweep']:
            expected = 'protected' if c['assumed_exposure_s'] < c['assumed_loss_latency_s'] else 'binding_gap'
            self.assertEqual(c['statuses']['ecc_only'], expected)
        self.assertTrue(all(v['legitimate_availability'] == 'unmeasured' for v in r['all_ecc_lost'].values()))


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--test', action='store_true')
    args = parser.parse_args()
    if args.test:
        unittest.main(argv=['audit.py', '-v'])
    else:
        print(json.dumps(report(), sort_keys=True, indent=2))
