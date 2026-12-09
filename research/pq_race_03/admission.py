"""Conditional authorization-evidence gate. Invented profiles, no keys or network."""
import itertools
import json
import sys
import unittest
from collections import Counter
from dataclasses import dataclass
from enum import Enum


class E(str, Enum):
    PASS = 'checked'
    FAIL = 'failed'
    UNKNOWN = 'unknown'


P, F, U = E.PASS, E.FAIL, E.UNKNOWN
COMMON = ('consensus_support', 'transaction_binding', 'security_bound')
SPECIFIC = {
    'pqsb': ('one_time_history', 'disclosure_lifetime'),
    'shrincs_compact': ('state_durability', 'signing_budget'),
    'shrincs_stateless': (),
    'independent': (),
}


def both(values):
    values = tuple(values)
    return F if F in values else U if U in values else P


def either(values):
    values = tuple(values)
    return P if P in values else U if U in values else F


@dataclass(frozen=True)
class Guard:
    family: str
    evidence: tuple[tuple[str, E], ...] = ()

    def __post_init__(self):
        if self.family not in SPECIFIC and self.family not in ('ecc', 'unknown'):
            raise ValueError('unknown family')
        required = set(COMMON + SPECIFIC[self.family]) if self.family in SPECIFIC else set()
        keys = [k for k, _ in self.evidence]
        if len(keys) != len(set(keys)) or set(keys) - required:
            raise ValueError('invalid evidence fields')
        if any(not isinstance(v, E) for _, v in self.evidence):
            raise ValueError('invalid evidence value')

    def survives(self):
        # The model assumes total loss of ordinary ECC authorization trust.
        if self.family == 'ecc':
            return F
        if self.family == 'unknown':
            return U
        ev = dict(self.evidence)
        return both(ev.get(k, U) for k in COMMON + SPECIFIC[self.family])


def guard(family, default=P, **changes):
    ev = {k: default for k in COMMON + SPECIFIC[family]}
    ev.update(changes)
    return Guard(family, tuple(sorted(ev.items())))


def gate(routes, policy=P, coverage=P):
    # Each route is conjunctive, so one sound binding guard suffices.
    # All alternative routes must satisfy that property.
    if not routes:
        coverage = U if coverage == P else coverage
    route_states = tuple(either(g.survives() for g in r) for r in routes)
    overall = both((policy, coverage, *route_states))
    return {'authorization': {P: 'CONDITIONAL_PASS', U: 'UNVERIFIED', F: 'BLOCKED'}[overall],
            'routes': [x.value for x in route_states],
            'legitimate_completion': 'UNMEASURED',
            'native_pq_certificate': False}


ECC = Guard('ecc')
UNKNOWN = Guard('unknown')
PQ = guard('pqsb')
SH = guard('shrincs_compact')
SF = guard('shrincs_stateless')
FIXED = guard('independent')
FIXTURES = {
    'ecc_setup': ((ECC,),),
    'pq_proof_ecc_binding': ((ECC,),),  # proof correctness alone cannot bind settlement
    'pqsb_conditional': ((PQ,),),
    'pqsb_history_unknown': ((guard('pqsb', one_time_history=U),),),
    'pqsb_history_failed': ((guard('pqsb', one_time_history=F),),),
    'pqsb_lifetime_unknown': ((guard('pqsb', disclosure_lifetime=U),),),
    'shrincs_compact_conditional': ((SH,), (SF,)),
    'shrincs_state_failed': ((guard('shrincs_compact', state_durability=F),), (SF,)),
    'shrincs_fallback_unknown': ((SH,), (guard('shrincs_stateless', transaction_binding=U),)),
    'shrincs_unavailable_opcode': ((guard('shrincs_compact', consensus_support=F),),),
    'pq_and_ecc': ((PQ, ECC),),
    'pq_or_ecc': ((PQ,), (ECC,)),
    'unknown_route': ((PQ,), (UNKNOWN,)),
    'independent_binding': ((FIXED,),),
    'missing_route_inventory': (),
}


def report():
    fixtures = {k: gate(v) for k, v in FIXTURES.items()}
    n = Counter()
    for family in SPECIFIC:
        names = COMMON + SPECIFIC[family]
        for states in itertools.product(E, repeat=len(names)):
            g = Guard(family, tuple(zip(names, states)))
            actual = gate(((g,),))['authorization']
            expected = ('BLOCKED' if F in states else 'UNVERIFIED' if U in states
                        else 'CONDITIONAL_PASS')
            if actual != expected:
                raise AssertionError('single-guard evidence lattice mismatch')
            n['assignments'] += 1
            n[actual] += 1
    return {'evidence_level': 'synthetic-model', 'fixture_count': len(fixtures),
            'fixture_counts': dict(Counter(v['authorization'] for v in fixtures.values())),
            'fixtures': fixtures, 'exhaustive_single_guard': dict(n),
            'native_executions': 0, 'native_pq_certificates': 0}


class Tests(unittest.TestCase):
    def verdict(self, name):
        return gate(FIXTURES[name])['authorization']

    def test_ecc(self):
        self.assertEqual(self.verdict('ecc_setup'), 'BLOCKED')
        self.assertEqual(self.verdict('pq_proof_ecc_binding'), 'BLOCKED')

    def test_composition(self):
        self.assertEqual(self.verdict('pq_and_ecc'), 'CONDITIONAL_PASS')
        self.assertEqual(self.verdict('pq_or_ecc'), 'BLOCKED')
        self.assertEqual(self.verdict('unknown_route'), 'UNVERIFIED')

    def test_pqsb(self):
        self.assertEqual(self.verdict('pqsb_conditional'), 'CONDITIONAL_PASS')
        self.assertEqual(self.verdict('pqsb_history_unknown'), 'UNVERIFIED')
        self.assertEqual(self.verdict('pqsb_history_failed'), 'BLOCKED')
        self.assertEqual(self.verdict('pqsb_lifetime_unknown'), 'UNVERIFIED')

    def test_shrincs(self):
        self.assertEqual(self.verdict('shrincs_compact_conditional'), 'CONDITIONAL_PASS')
        self.assertEqual(self.verdict('shrincs_state_failed'), 'BLOCKED')
        self.assertEqual(self.verdict('shrincs_fallback_unknown'), 'UNVERIFIED')
        self.assertEqual(self.verdict('shrincs_unavailable_opcode'), 'BLOCKED')

    def test_global_premises(self):
        self.assertEqual(gate(((PQ,),), coverage=U)['authorization'], 'UNVERIFIED')
        self.assertEqual(gate(((PQ,),), policy=F)['authorization'], 'BLOCKED')
        self.assertEqual(self.verdict('missing_route_inventory'), 'UNVERIFIED')
        self.assertEqual(gate(((),))['authorization'], 'BLOCKED')

    def test_guard_validation(self):
        self.assertEqual(Guard('pqsb').survives(), U)
        with self.assertRaises(ValueError):
            Guard('pqsb', (('typo', P),))
        with self.assertRaises(ValueError):
            Guard('pqsb', (('security_bound', P), ('security_bound', F)))
        with self.assertRaises(ValueError):
            Guard('pqsb', (('security_bound', 'checked'),))

    def test_report(self):
        r = report()
        self.assertEqual(r['exhaustive_single_guard']['assignments'], 540)
        self.assertEqual(r['exhaustive_single_guard']['CONDITIONAL_PASS'], 4)
        self.assertTrue(all(not v['native_pq_certificate'] for v in r['fixtures'].values()))
        self.assertTrue(all(v['legitimate_completion'] == 'UNMEASURED' for v in r['fixtures'].values()))


if __name__ == '__main__':
    if sys.argv[1:] == ['--test']:
        unittest.main(argv=['admission.py', '-v'])
    elif not sys.argv[1:]:
        print(json.dumps(report(), indent=2, sort_keys=True))
    else:
        raise SystemExit('usage: admission.py [--test]')
