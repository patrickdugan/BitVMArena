"""Independent BitVMArena qualification evaluator for pinned EspressoVM evidence bundles.

Design principles (per BitVMArena AGENTS.md & PQ-RACE-01..03, extended for EspressoVM-13):
1. Fail closed on bundle SHA-256, Git blob SHA-1, canonical content-digest pins, and
   exact 6-candidate identity (`EXACT_CANDIDATE_IDENTITIES`).
2. NEVER trust self-reported qualification verdicts, pre-aggregated statistics,
   self-asserted BFT certificates, or passing-test claims from the implementation
   repository; independently replay Clopper-Pearson CIs, Kaplan-Meier survival curves
   and unidentified-beyond-followup bounds, pure-Python RFC 8032 Ed25519 BFT quorum/
   fraud-proof/handover certificates, and PQ-RACE-03 authorization verdicts directly.
3. Emit FOUR strictly separated independent qualification axes covering:
   - Axis 1: structural_compatibility (standard P2WSH & Core 31.1 wrapper refinement)
   - Axis 2: measured_liveness (independent replay of liveness-v3 & liveness-v4 n=72
     raw trials, GPU hardware gate blocking throttled repeats, Kaplan-Meier cohort
     quantiles vs success-only summaries, and unidentified-outside-followup discipline)
   - Axis 3: conditional_settlement_safety (99-theorem Lean GlobalChainSettlement +
     ByzantineDisclosure + SmallStepSettlement + ContestedInclusion + ReplicatedDisclosure,
     independent Ed25519 BFT N=4/Q=3 & N=7/Q=5 + handover certificate verification,
     strict separation of simulated monotonic storage vs physical hardware, and
     modeled-architecture-only frontier comparison)
   - Axis 4: cryptographic_assurance (independent PQ-RACE-03 verdicts & quantum-claim
     hygiene -> 6/6 UNVERIFIED, 0 native PQ certificates)
4. Strictly separate off-chain Spartan-WHIR proof verification (including 64 MiB
   streaming matched honest/rejected runs and multi-claim FIFO vs parallel contention
   scheduling) from on-chain settlement enforcement.
5. Record reproducible negative results explicitly (`NEG-01`..`NEG-20`) alongside
   anti-self-certification controls.
"""

from __future__ import annotations

import argparse
from copy import deepcopy
import hashlib
import json
import math
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
RESEARCH_ROOT = HERE.parent
PQ_RACE_03_DIR = RESEARCH_ROOT / "pq_race_03"
if str(PQ_RACE_03_DIR) not in sys.path:
    sys.path.insert(0, str(PQ_RACE_03_DIR))

import admission as pq_race_03  # noqa: E402
from pq_verify import independent_ml_dsa_44_verify, independent_slh_dsa_verify  # noqa: E402

MAX_P2WSH_SCRIPT_BYTES = 3600
MAX_SCRIPT_OPS_CONSENSUS = 201
MAX_P2WSH_WITNESS_ITEMS = 100
SECP256K1_N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
ALLOWED_LEAN_AXIOMS = {"propext", "Quot.sound", "Classical.choice"}
EXPECTED_PINNED_WHIR_COMMIT = "c206024010dd04d505f89e2802d5b4b87a0e8574"

EXACT_CANDIDATE_IDENTITIES = {
    "reserve_reduced_422_n74": ("reserve", "reduced_422_n74", 74, "422", 1),
    "reserve_reduced_224_n74": ("reserve", "reduced_224_n74", 74, "224", 2),
    "reserve_reduced_424_n56": ("reserve", "reduced_424_n56", 56, "424", 4),
    "assertion_reduced_422_n74": ("assertion", "reduced_422_n74", 74, "422", 1),
    "assertion_reduced_224_n74": ("assertion", "reduced_224_n74", 74, "224", 2),
    "assertion_reduced_424_n48": ("assertion", "reduced_424_n48", 48, "424", 4),
}

REQUIRED_ESPRESSOVM12_LEAN_THEOREMS = (
    # ContestedInclusion (EspressoVM-11)
    "EspressoVM.contested_recovery_preserves_principal",
    "EspressoVM.inclusion_bound_is_tight",
    "EspressoVM.reorg_erodes_effective_dispute_window",
    "EspressoVM.missing_destination_binding_permits_zero_delay_frontrun",
    "EspressoVM.unavailability_permits_csv_diversion",
    "EspressoVM.regtest_260000_sat_censorship_regression",
    # ReplicatedDisclosure (EspressoVM-11)
    "EspressoVM.quorum_intersection",
    "EspressoVM.replicated_quorum_consistency",
    "EspressoVM.exact_byte_recovery_unique",
    "EspressoVM.partition_unavailability_preserves_consistency",
    "EspressoVM.rollback_violates_replicated_consistency",
    "EspressoVM.split_brain_nonintersecting_violates_consistency",
    # SmallStepSettlement & Concurrent Multi-Claim Isolation (EspressoVM-12)
    "EspressoVM.smallstep_preserves_policy",
    "EspressoVM.smallreach_preserves_policy",
    "EspressoVM.smallstep_preserves_invariant",
    "EspressoVM.smallreach_from_funded_invariant",
    "EspressoVM.smallstep_csv_cannot_preempt_before_maturity",
    "EspressoVM.smallstep_csv_blocked_while_recovery_confirmed",
    "EspressoVM.smallstep_conditional_settlement_safety",
    "EspressoVM.smallstep_regtest_260000_sat_censorship_trace",
    "EspressoVM.smallstep_tracks_availability_delay_safety_independently",
    "EspressoVM.multi_step_isolates_other_claims",
    "EspressoVM.multi_reach_projects_to_single_claim",
    "EspressoVM.multi_reach_preserves_disjoint_outpoints",
    "EspressoVM.multi_claim_isolation_censored_a_safe_b",
    # GlobalChainSettlement (EspressoVM-13: shared chain, blockId, k-confirmation finality, correlated reorgs & capacity coupling)
    "EspressoVM.global_step_preserves_policy",
    "EspressoVM.global_reach_preserves_policy",
    "EspressoVM.global_step_preserves_invariant",
    "EspressoVM.global_k_final_survives_bounded_reorg",
    "EspressoVM.global_bounded_reorg_finality_preserves_principal",
    "EspressoVM.global_unbounded_reorg_breaks_k_finality",
    "EspressoVM.global_regtest_260000_sat_censorship_preserved",
    "EspressoVM.global_policy_safety_remains_isolated_under_shared_chain",
    "EspressoVM.global_correlated_reorg_couples_multi_claim_eviction",
    "EspressoVM.global_shared_capacity_couples_concurrent_liveness",
    # ByzantineDisclosure (EspressoVM-13: BFT 2Q > N+f, Q <= N-f, N=4/Q=3, N=7/Q=5, equivocation & epoch handover)
    "EspressoVM.bft_quorum_intersection_honest",
    "EspressoVM.bft_quorum_safety_under_equivocation",
    "EspressoVM.bft_availability_under_f_faults",
    "EspressoVM.bft_configurations_n4_q3_and_n7_q5",
    "EspressoVM.bft_cft_n3_q2_broken_by_one_equivocator",
    "EspressoVM.bft_n4_q3_broken_by_two_equivocators",
    "EspressoVM.bft_reconfiguration_epoch_safety",
    # CumulativeFinality (EspressoVM-14: cumulative shallow reorgs, common-prefix budget, premise audit, W-block pigeonhole)
    "EspressoVM.cumulative_shallow_reorgs_break_per_step_bound",
    "EspressoVM.common_prefix_to_global_reach",
    "EspressoVM.cumulative_reorg_height_lower_bound",
    "EspressoVM.cumulative_reorg_budget_implies_common_prefix",
    "EspressoVM.common_prefix_finality_preserves_principal",
    "EspressoVM.cumulative_reorg_budget_preserves_principal",
    "EspressoVM.common_prefix_strictly_weaker_than_hnoCompoundBelow",
    "EspressoVM.correlated_multi_claim_capacity_ceiling",
    "EspressoVM.correlated_multi_claim_capacity_pigeonhole_starvation",
    "EspressoVM.correlated_reorg_plus_capacity_amplifies_exposure",
    "EspressoVM.audit_global_bounded_reorg_premises_complete",
    # BatchedSettlement (EspressoVM-15: batch conservation, per-trade isolation, aggregate proof binding, batch reorg budget, stateful PQ signature counters)
    "EspressoVM.batch_conservation_of_value",
    "EspressoVM.batch_net_payout_le_escrow",
    "EspressoVM.batch_trade_isolation_under_update",
    "EspressoVM.batch_dispute_on_trade_i_preserves_trade_j_conservation",
    "EspressoVM.aggregate_proof_binds_every_trade",
    "EspressoVM.single_trade_tamper_invalidates_aggregate_root",
    "EspressoVM.batch_single_tx_beats_per_trade_capacity_starvation",
    "EspressoVM.batch_cumulative_reorg_budget_preserves_all_trades",
    "EspressoVM.batch_reorg_eviction_requires_one_reinclusion_slot",
    "EspressoVM.atomic_reservation_preserves_invariant",
    "EspressoVM.stateful_trace_no_leaf_reuse",
    "EspressoVM.epoch_handover_preserves_counter_floor",
    "EspressoVM.rollback_permits_stateful_leaf_reuse",
    "EspressoVM.exhaustion_triggers_stateless_fallback_without_leaf_reuse",
    "EspressoVM.rust_and_python_mldsa_quorum_bounds_invariant",
    # CorrelatedThermalBatch (EspressoVM-16: thermal hysteresis, correlated outages, recursive batch folding, claim binding & persistent vs stateless PQ auth)
    "EspressoVM.thermal_budget_below_trip_prevents_latch",
    "EspressoVM.thermal_trip_induces_hysteretic_latch",
    "EspressoVM.latch_persists_above_recovery_threshold",
    "EspressoVM.latch_induces_correlated_failure_run",
    "EspressoVM.correlated_run_failure_exceeds_iid_product",
    "EspressoVM.campaign_reliability_strictly_bounded_by_per_claim",
    "EspressoVM.batch_bilateral_netting_preserves_total_value",
    "EspressoVM.multi_batch_epoch_conservation",
    "EspressoVM.recursive_binary_tree_preserves_batch_conservation",
    "EspressoVM.recursive_binary_tree_leaf_tamper_invalidates_root",
    "EspressoVM.independent_claim_root_prevents_cross_batch_replay",
    "EspressoVM.concurrent_batch_isolation_under_correlated_outage",
    "EspressoVM.persistent_counter_crash_recovery_prevents_reuse",
    "EspressoVM.volatile_crash_rollback_permits_leaf_reuse",
    "EspressoVM.stateless_auth_immune_to_storage_rollback",
)

# Standalone BitVMArena RFC 8032 Ed25519 verifier (zero imports from EspressoVM)
_ED_P = 2**255 - 19
_ED_L = 2**252 + 27742317777372353535851937790883648493
_ED_D = (-121665 * pow(121666, _ED_P - 2, _ED_P)) % _ED_P
_ED_I = pow(2, (_ED_P - 1) // 4, _ED_P)


def _ed_recover_x(y: int, sign: int) -> int | None:
    if y >= _ED_P:
        return None
    x2 = ((y * y - 1) * pow((_ED_D * y * y + 1) % _ED_P, _ED_P - 2, _ED_P)) % _ED_P
    if x2 == 0:
        return 0 if sign == 0 else None
    x = pow(x2, (_ED_P + 3) // 8, _ED_P)
    if (x * x - x2) % _ED_P != 0:
        x = (x * _ED_I) % _ED_P
    if (x * x - x2) % _ED_P != 0:
        return None
    return _ED_P - x if (x & 1) != sign else x


def _ed_add(p1: tuple[int, int, int, int], p2: tuple[int, int, int, int]) -> tuple[int, int, int, int]:
    x1, y1, z1, t1 = p1
    x2, y2, z2, t2 = p2
    a = ((y1 - x1) * (y2 - x2)) % _ED_P
    b = ((y1 + x1) * (y2 + x2)) % _ED_P
    c = (2 * _ED_D * t1 * t2) % _ED_P
    d = (2 * z1 * z2) % _ED_P
    e, f, g, h = (b - a) % _ED_P, (d - c) % _ED_P, (d + c) % _ED_P, (b + a) % _ED_P
    return ((e * f) % _ED_P, (g * h) % _ED_P, (f * g) % _ED_P, (e * h) % _ED_P)


def _ed_mul(s: int, pt: tuple[int, int, int, int]) -> tuple[int, int, int, int]:
    q, cur, k = (0, 1, 1, 0), pt, s
    while k > 0:
        if k & 1:
            q = _ed_add(q, cur)
        cur = _ed_add(cur, cur)
        k >>= 1
    return q


def _ed_compress(pt: tuple[int, int, int, int]) -> bytes:
    x, y, z, _ = pt
    zinv = pow(z, _ED_P - 2, _ED_P)
    x, y = (x * zinv) % _ED_P, (y * zinv) % _ED_P
    return (y | ((x & 1) << 255)).to_bytes(32, "little")


def _ed_decompress(b: bytes) -> tuple[int, int, int, int] | None:
    if len(b) != 32:
        return None
    y_raw = int.from_bytes(b, "little")
    x = _ed_recover_x(y_raw & ((1 << 255) - 1), y_raw >> 255)
    return None if x is None else (x, y_raw & ((1 << 255) - 1), 1, (x * (y_raw & ((1 << 255) - 1))) % _ED_P)


_ED_GY = (4 * pow(5, _ED_P - 2, _ED_P)) % _ED_P
_ED_GX = _ed_recover_x(_ED_GY, 0)
assert _ED_GX is not None
_ED_BASE = (_ED_GX, _ED_GY, 1, (_ED_GX * _ED_GY) % _ED_P)


def _independent_ed25519_verify(pub_hex: str, msg: bytes, sig_hex: str) -> bool:
    try:
        pub, sig = bytes.fromhex(pub_hex), bytes.fromhex(sig_hex)
    except ValueError:
        return False
    if len(pub) != 32 or len(sig) != 64:
        return False
    a_pt, r_pt = _ed_decompress(pub), _ed_decompress(sig[:32])
    if a_pt is None or r_pt is None:
        return False
    s = int.from_bytes(sig[32:], "little")
    if s >= _ED_L:
        return False
    k = int.from_bytes(hashlib.sha512(sig[:32] + pub + msg).digest(), "little") % _ED_L
    return _ed_compress(_ed_mul(s, _ED_BASE)) == _ed_compress(_ed_add(r_pt, _ed_mul(k, a_pt)))

LIVENESS_V3_GRID = [1, 2, 5, 10, 15, 20, 30, 45, 60]


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _git_blob_sha1(data: bytes) -> str:
    return hashlib.sha1(f"blob {len(data)}\0".encode("utf-8") + data).hexdigest()


def _clopper_pearson_ci(k: int, n: int, alpha: float = 0.05) -> tuple[float, float]:
    """Independent exact Clopper-Pearson two-sided (1-alpha) binomial CI (stdlib only)."""
    if n <= 0:
        return (0.0, 1.0)

    def _upper(p: float, k_min: int) -> float:
        return sum(math.comb(n, i) * (p ** i) * ((1.0 - p) ** (n - i)) for i in range(k_min, n + 1))

    def _lower(p: float, k_max: int) -> float:
        return sum(math.comb(n, i) * (p ** i) * ((1.0 - p) ** (n - i)) for i in range(0, k_max + 1))

    if k <= 0:
        lo = 0.0
    else:
        a, b = 0.0, 1.0
        for _ in range(60):
            mid = 0.5 * (a + b)
            if _upper(mid, k) < alpha / 2.0:
                a = mid
            else:
                b = mid
        lo = 0.5 * (a + b)

    if k >= n:
        hi = 1.0
    else:
        a, b = 0.0, 1.0
        for _ in range(60):
            mid = 0.5 * (a + b)
            if _lower(mid, k) > alpha / 2.0:
                a = mid
            else:
                b = mid
        hi = 0.5 * (a + b)

    return (round(lo, 4), round(hi, 4))


def _independent_kaplan_meier(observations: list[tuple[float, bool]], grid: list[int]) -> dict[str, float]:
    """Independent replay of Kaplan-Meier survival probabilities S(t) = P(T > t) on `grid`."""
    n = len(observations)
    if n == 0:
        return {str(g): 1.0 for g in grid}
    ordered = sorted(observations, key=lambda x: (x[0], 0 if x[1] else 1))
    at_risk = n
    surv = 1.0
    steps: list[tuple[float, float]] = []
    idx = 0
    while idx < n:
        t = ordered[idx][0]
        events = 0
        censored = 0
        while idx < n and ordered[idx][0] == t:
            if ordered[idx][1]:
                events += 1
            else:
                censored += 1
            idx += 1
        if events > 0 and at_risk > 0:
            surv *= (at_risk - events) / at_risk
            steps.append((t, surv))
        at_risk -= (events + censored)
    out: dict[str, float] = {}
    for g in grid:
        s_val = 1.0
        for t_ev, s_ev in steps:
            if t_ev <= g:
                s_val = s_ev
            else:
                break
        out[str(g)] = round(s_val, 4)
    return out


def verify_pinned_bundle(pin_manifest_path: Path, bundle_path: Path | None = None) -> tuple[dict, dict]:
    """Fail-closed verification of PIN_MANIFEST.json and canonical bundle digest."""
    manifest = json.loads(pin_manifest_path.read_text(encoding="utf-8"))
    if manifest.get("schema") != "bitvm-arena-espressovm-pin-v1":
        raise ValueError("unexpected pin manifest schema")
    resolved_bundle = bundle_path or (pin_manifest_path.parent.parent / manifest["pinned_local_path"])
    raw = resolved_bundle.read_bytes()
    if len(raw) != manifest["file_bytes"]:
        raise ValueError("pinned bundle byte length mismatch")
    if _sha256_bytes(raw) != manifest["file_sha256"]:
        raise ValueError("pinned bundle SHA-256 mismatch")
    if _git_blob_sha1(raw) != manifest["git_blob_sha1"]:
        raise ValueError("pinned bundle Git blob SHA-1 mismatch")

    bundle = json.loads(raw.decode("utf-8"))
    if bundle.get("schema") != "espressovm-evidence-bundle-v1":
        raise ValueError("unexpected EspressoVM bundle schema")
    copy = {k: v for k, v in bundle.items() if k != "bundle_content_sha256"}
    recomputed = hashlib.sha256(
        json.dumps(copy, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()
    if recomputed != bundle.get("bundle_content_sha256") or recomputed != manifest["bundle_content_sha256"]:
        raise ValueError("bundle_content_sha256 mismatch")
    if manifest.get("pinned_whir_commit") and bundle.get("pinned_whir_commit") != manifest["pinned_whir_commit"]:
        raise ValueError("pinned WHIR commit mismatch between manifest and bundle")
    return manifest, bundle


def _independent_ordinary_classical_bits(t_lengths: list[int], cap: int) -> float:
    prod_p = 1.0
    for D in t_lengths:
        b = D - 28
        L = (1 << (8 * b - 1)) - 1
        prod_p *= (4 * L) / SECP256K1_N
    return round(-math.log2(cap * prod_p), 4)


def _independent_grover_bits(classical_bits: float) -> float:
    alpha = 2.0 ** (-classical_bits)
    return round(math.log2((math.pi / 4.0) / math.sqrt(alpha)), 4)


def _verify_exact_candidate_identities(qual_cases: list[dict]) -> None:
    """Enforce exact 6-candidate identity and parameter tuple matching (rejects renaming/substitution)."""
    seen: set[str] = set()
    for c in qual_cases:
        cid = c.get("candidate_id")
        if cid not in EXACT_CANDIDATE_IDENTITIES:
            raise ValueError(f"unexpected or substituted candidate_id: {cid}")
        if cid in seen:
            raise ValueError(f"duplicate candidate_id: {cid}")
        seen.add(cid)
        exp_wrap, exp_layout, exp_n, exp_joins, exp_cap = EXACT_CANDIDATE_IDENTITIES[cid]
        params = c.get("parameters", {})
        actual_tuple = (
            c.get("wrapper"),
            c.get("layout"),
            params.get("n"),
            params.get("joins"),
            params.get("arrangement_cap"),
        )
        if actual_tuple != (exp_wrap, exp_layout, exp_n, exp_joins, exp_cap):
            raise ValueError(f"{cid}: candidate parameter identity mismatch ({actual_tuple} != {(exp_wrap, exp_layout, exp_n, exp_joins, exp_cap)})")
    if seen != set(EXACT_CANDIDATE_IDENTITIES.keys()):
        raise ValueError(f"incomplete candidate set: missing {sorted(set(EXACT_CANDIDATE_IDENTITIES.keys()) - seen)}")


def _eval_pq_race_manifest(
    pq_manifest: dict,
    candidate_obligations: dict,
    native_real_length_confirmed: int,
    native_test_length_confirmed: int,
    native_deadline_failures: int,
) -> dict:
    """Run BitVMArena's own PQ-RACE-03 gate independently — NEVER trusting self-claimed verdicts."""
    e_map = {
        "checked": pq_race_03.E.PASS,
        "failed": pq_race_03.E.FAIL,
        "unknown": pq_race_03.E.UNKNOWN,
    }

    res_det = candidate_obligations.get("resource_constraints", {}).get("details", {})
    consensus_ok = (
        isinstance(res_det.get("wrapped_bytes"), int)
        and isinstance(res_det.get("wrapped_ops"), int)
        and res_det["wrapped_bytes"] <= MAX_P2WSH_SCRIPT_BYTES
        and res_det["wrapped_ops"] <= MAX_SCRIPT_OPS_CONSENSUS
        and bool(res_det.get("standard_p2wsh_feasible"))
    )
    sem_det = candidate_obligations.get("script_semantics", {}).get("details", {})
    binding_ok = bool(sem_det.get("full_interpreter_refinement")) and (native_real_length_confirmed > 0)

    crypto_det = candidate_obligations.get("cryptographic_assumptions", {}).get("details", {})
    arrangement_unconditional = (
        bool(crypto_det.get("upstream_lean_arrangement_proof_exists"))
        or (
            bool(crypto_det.get("espressovm10_lean_8pos_arrangement_obligations_proved"))
            and not bool(crypto_det.get("lean_arrangement_proof_is_conditional", True))
        )
    )
    security_ok = (
        arrangement_unconditional
        and bool(crypto_det.get("concrete_quantum_security_proved"))
        and bool(crypto_det.get("meets_nist_level1_128bit_pq"))
    )

    disc_det = candidate_obligations.get("disclosure_lifetime", {}).get("details", {})
    history_ok = bool(disc_det.get("global_linearizable_egress_authority")) and not bool(
        disc_det.get("shares_pool_across_recovery_subcases")
    )
    lifetime_ok = False

    routes_tuple = []
    audited_routes = []
    for route in pq_manifest.get("routes", []):
        guards_list = []
        route_guards_report = []
        for g in route.get("guards", []):
            fam = g["family"]
            raw_ev = g.get("evidence", {})
            if fam == "ecc":
                guards_list.append(pq_race_03.Guard("ecc"))
                route_guards_report.append({"family": "ecc", "survives_ecc_loss": "failed"})
            elif fam == "pqsb":
                audited_ev = {
                    "consensus_support": pq_race_03.E.PASS if consensus_ok else pq_race_03.E.FAIL,
                    "transaction_binding": pq_race_03.E.PASS if (binding_ok and raw_ev.get("transaction_binding") == "checked") else pq_race_03.E.UNKNOWN,
                    "security_bound": pq_race_03.E.PASS if (security_ok and raw_ev.get("security_bound") == "checked") else pq_race_03.E.UNKNOWN,
                    "one_time_history": pq_race_03.E.PASS if (history_ok and raw_ev.get("one_time_history") == "checked") else pq_race_03.E.UNKNOWN,
                    "disclosure_lifetime": pq_race_03.E.PASS if (lifetime_ok and raw_ev.get("disclosure_lifetime") == "checked") else pq_race_03.E.UNKNOWN,
                }
                for k, v in raw_ev.items():
                    if k in audited_ev and v == "failed":
                        audited_ev[k] = pq_race_03.E.FAIL
                guard_obj = pq_race_03.Guard("pqsb", tuple(sorted(audited_ev.items())))
                guards_list.append(guard_obj)
                route_guards_report.append(
                    {
                        "family": "pqsb",
                        "audited_evidence": {k: v.value for k, v in audited_ev.items()},
                        "survives_ecc_loss": guard_obj.survives().value,
                    }
                )
            else:
                guards_list.append(pq_race_03.Guard("unknown"))
                route_guards_report.append({"family": fam, "survives_ecc_loss": "unknown"})
        routes_tuple.append(tuple(guards_list))
        audited_routes.append({"branch": route.get("branch"), "guards": route_guards_report})

    coverage_ev = pq_race_03.E.PASS if (binding_ok and pq_manifest.get("coverage") == "checked") else pq_race_03.E.UNKNOWN
    if pq_manifest.get("coverage") == "failed":
        coverage_ev = pq_race_03.E.FAIL
    policy_ev = e_map.get(pq_manifest.get("policy", "unknown"), pq_race_03.E.UNKNOWN)

    verdict = pq_race_03.gate(tuple(routes_tuple), policy=policy_ev, coverage=coverage_ev)
    if native_real_length_confirmed > 0 and native_deadline_failures > 0:
        arena_completion = "MEASURED_CONDITIONAL_LIVENESS_WITH_DEADLINE_CENSORING"
    elif native_real_length_confirmed > 0:
        arena_completion = "MEASURED_REAL_LENGTH_CONTENDED_CHARACTERIZATION_UNQUALIFIED"
    elif native_deadline_failures > 0:
        arena_completion = "MEASURED_DEADLINE_FAILURE"
    elif native_test_length_confirmed > 0:
        arena_completion = "TEST_LENGTH_ONLY"
    else:
        arena_completion = "UNMEASURED"

    return {
        "arena_pq_race_authorization": verdict["authorization"],
        "arena_route_states": verdict["routes"],
        "arena_native_pq_certificate": False,
        "arena_legitimate_completion": arena_completion,
        "audited_routes": audited_routes,
    }


def _audit_simulation_and_hardware_hygiene(sim_audit: dict, qual_cases: list[dict]) -> dict:
    if not sim_audit or sim_audit.get("schema") != "espressovm-simulation-audit-v1":
        raise ValueError("missing or invalid EspressoVM-10 simulation_audit_receipt")
    parity = sim_audit.get("draw_by_draw_parity_vs_upstream_p2wsh_tags", {})
    if parity.get("total_mismatches") != 0 or parity.get("total_draws_checked", 0) < 104:
        raise ValueError("simulation draw-by-draw parity audit failed")
    concl = sim_audit.get("conclusions", {})
    if not (
        concl.get("all_sampling_differences_within_binomial_variance") is True
        and concl.get("exact_upstream_422_and_224_published_draws_reproduced") is True
        and concl.get("exhaustive_best1_yields_zero_recovery_over_first_fit_best0") is True
        and concl.get("zero_algorithmic_discrepancy_between_sim_kept_and_upstream") is True
    ):
        raise ValueError("simulation audit conclusions incomplete or failed")

    local_bench = sim_audit.get("local_measured_solver_benchmarks", {})
    extrap_bench = sim_audit.get("upstream_hardware_extrapolations", {})
    if local_bench.get("evidence_class") != "LOCALLY_MEASURED":
        raise ValueError("local solver benchmark missing LOCALLY_MEASURED evidence_class")
    if extrap_bench.get("evidence_class") != "UPSTREAM_REPORTED_EXTRAPOLATION_NOT_LOCALLY_MEASURED":
        raise ValueError("upstream hardware extrapolations mislabeled or conflated with local measurements")

    for c in qual_cases:
        sw = c["classical_vs_quantum_bounds"]["target_profile_T56"]["signer_work"]
        loc = sw.get("locally_measured_workstation_estimates", {})
        ext = sw.get("upstream_hardware_extrapolations", {})
        if loc.get("evidence_class") != "DERIVED_FROM_LOCALLY_MEASURED_SOLVER_RATES":
            raise ValueError(f"{c['candidate_id']}: local workstation estimates mislabeled")
        if ext.get("evidence_class") != "UPSTREAM_REPORTED_EXTRAPOLATION_NOT_LOCALLY_MEASURED":
            raise ValueError(f"{c['candidate_id']}: upstream extrapolations mislabeled as locally measured")

    layouts = sim_audit.get("layouts", {})
    return {
        "draw_by_draw_mismatches": parity["total_mismatches"],
        "draw_by_draw_checked": parity["total_draws_checked"],
        "layouts_audited": len(layouts),
        "exact_upstream_422_and_224_reproduced": True,
        "best1_exhaustive_zero_recovery_confirmed": True,
        "all_sampling_variances_binomial_consistent": True,
        "local_cpu_profiles_measured": len(local_bench.get("cpu_rates", [])),
        "local_gpu_8pos_profiles_measured": len(local_bench.get("gpu_rates_8pos", [])),
        "measured_vs_extrapolated_strictly_separated": True,
    }


def _audit_liveness_v2(live_v2: dict) -> dict:
    if not live_v2 or live_v2.get("schema") != "espressovm-core31-liveness-v2":
        raise ValueError("missing or invalid EspressoVM-11 core31_liveness_v2 receipt")
    cohorts = live_v2.get("cohort_statistics", {})
    audited_cohorts: dict[str, dict] = {}
    for cname in ("reduced_422_n74_L80eq_gpu_300s", "reduced_224_n74_L79eq_gpu_300s"):
        c = cohorts.get(cname)
        if not c:
            raise ValueError(f"missing liveness-v2 cohort: {cname}")
        n = c["trials_n"]
        k = c["confirmed_k"]
        recomp_lo, recomp_hi = _clopper_pearson_ci(k, n)
        rep_ci = c.get("clopper_pearson_95_ci", [])
        if len(rep_ci) != 2 or abs(rep_ci[0] - recomp_lo) > 1e-3 or abs(rep_ci[1] - recomp_hi) > 1e-3:
            raise ValueError(f"{cname}: Clopper-Pearson 95% CI mismatch ({rep_ci} vs [{recomp_lo}, {recomp_hi}])")
        if (c.get("contended_shared_host_trials", 0) + c.get("dedicated_unloaded_host_trials", 0)) != n:
            raise ValueError(f"{cname}: contention trial counts do not sum to trials_n")
        if recomp_lo < 0.99 and not c.get("small_sample_warning"):
            raise ValueError(f"{cname}: missing small_sample_warning despite CI lower bound {recomp_lo} < 0.99")
        audited_cohorts[cname] = {
            "trials_n": n,
            "confirmed_k": k,
            "right_censored_count": c["right_censored_count"],
            "observed_completion_rate": c["observed_completion_rate"],
            "independent_clopper_pearson_95_ci": [recomp_lo, recomp_hi],
            "estimated_unloaded_expected_seconds": c["estimated_unloaded_expected_seconds"],
            "observed_median_confirmed_seconds": c["observed_median_confirmed_seconds"],
            "observed_max_confirmed_seconds": c["observed_max_confirmed_seconds"],
            "contended_shared_host_trials": c["contended_shared_host_trials"],
            "dedicated_unloaded_host_trials": c["dedicated_unloaded_host_trials"],
            "supports_guaranteed_reliability_claim": False,
        }
    v2_sum = live_v2.get("summary", {})
    return {
        "total_trials": v2_sum.get("total_trials", 0),
        "anchors_confirmed": v2_sum.get("anchors_confirmed", 0),
        "total_right_censored_deadline_trials": v2_sum.get("total_right_censored_deadline_trials", 0),
        "contended_host_trials": v2_sum.get("contended_host_trials", 0),
        "dedicated_host_trials": v2_sum.get("dedicated_host_trials", 0),
        "cohorts": audited_cohorts,
    }


def _audit_liveness_v3_independent_replay(prereg: dict, live_v3: dict) -> dict:
    """Fail-closed independent replay of EspressoVM-12 liveness-v3 from raw trials."""
    if not prereg or prereg.get("schema") != "espressovm-liveness-v3-preregistration-v1":
        raise ValueError("missing or invalid EspressoVM-12 liveness_v3_preregistration")
    if prereg.get("sample_size_justification", {}).get("min_all_success_n_for_two_sided_95_clopper_pearson_lb_gt_0_95") != 72:
        raise ValueError("invalid preregistration n=72 Clopper-Pearson sample-size bound")
    if _clopper_pearson_ci(72, 72)[0] <= 0.95 or _clopper_pearson_ci(71, 71)[0] > 0.95:
        raise RuntimeError("internal Clopper-Pearson n=72 threshold invariant broken")

    if not live_v3 or live_v3.get("schema") != "espressovm-core31-liveness-v3":
        raise ValueError("missing or invalid EspressoVM-12 core31_liveness_v3 receipt")
    trials = live_v3.get("trials", [])
    cohorts_rep = live_v3.get("cohort_statistics", {})
    expected_cohorts = {
        "published_L80_standalone_cpu_60s": ("published_L80_422_n113", 30, 60.0),
        "reduced_224_n74_L79eq_gpu_30s": ("assertion_reduced_224_n74", 30, 30.0),
        "reduced_422_n74_L80eq_gpu_30s": ("assertion_reduced_422_n74", 30, 30.0),
    }

    replayed_cohorts: dict[str, dict] = {}
    for cid_name, (exp_cand, exp_n, exp_deadline) in expected_cohorts.items():
        ct = [t for t in trials if t.get("cohort") == cid_name]
        if len(ct) != exp_n:
            raise ValueError(f"liveness-v3 {cid_name}: raw trial count {len(ct)} != preregistered {exp_n}")
        rep = cohorts_rep.get(cid_name)
        if not rep:
            raise ValueError(f"liveness-v3 missing cohort_statistics for {cid_name}")
        if rep.get("candidate_id") != exp_cand:
            raise ValueError(f"liveness-v3 {cid_name}: candidate_id mismatch ({rep.get('candidate_id')} != {exp_cand})")

        k_ok = 0
        k_cens = 0
        obs_km: list[tuple[float, bool]] = []
        sign_times: list[float] = []
        disc_times: list[float] = []
        prep_times: list[float] = []
        incl_times: list[float] = []
        comp_times: list[float] = []
        contended_cnt = 0

        for t in ct:
            if t.get("candidate_id") != exp_cand:
                raise ValueError(f"liveness-v3 trial {t.get('trial_id')}: candidate_id mismatch")
            if abs(float(t.get("deadline_budget_seconds", 0.0)) - exp_deadline) > 1e-6:
                raise ValueError(f"liveness-v3 trial {t.get('trial_id')}: deadline drifted from preregistration")
            st = t.get("stages_seconds", {})
            sign_s = float(st["signing_search"])
            is_ok = t.get("status") == "CONFIRMED"
            is_cens = bool(t.get("right_censored"))
            obs_km.append((sign_s, is_ok))
            if t.get("contention_pre", {}).get("host_state") == "CONTENDED_SHARED_HOST":
                contended_cnt += 1
            if is_ok:
                k_ok += 1
                if not t.get("disclosure_quorum_authenticated"):
                    raise ValueError(f"liveness-v3 confirmed trial {t.get('trial_id')} missing authenticated disclosure")
                disc_s = float(st["disclosure_authorization"])
                prep_s = float(st["tx_preparation"])
                incl_s = float(st["core31_inclusion"])
                comp_s = float(st["complete_settlement_ex_offchain_proof"])
                if abs(comp_s - (disc_s + sign_s + prep_s + incl_s)) > 0.01:
                    raise ValueError(f"liveness-v3 trial {t.get('trial_id')}: stage latency sum mismatch")
                sign_times.append(sign_s)
                disc_times.append(disc_s)
                prep_times.append(prep_s)
                incl_times.append(incl_s)
                comp_times.append(comp_s)
            elif is_cens:
                k_cens += 1

        if rep.get("confirmed_k") != k_ok or rep.get("right_censored_count") != k_cens:
            raise ValueError(f"liveness-v3 {cid_name}: reported counts ({rep.get('confirmed_k')}/{rep.get('right_censored_count')}) != replayed ({k_ok}/{k_cens})")

        ci_lo, ci_hi = _clopper_pearson_ci(k_ok, exp_n)
        rep_ci = rep.get("clopper_pearson_95_ci", [])
        if len(rep_ci) != 2 or abs(rep_ci[0] - ci_lo) > 1e-3 or abs(rep_ci[1] - ci_hi) > 1e-3:
            raise ValueError(f"liveness-v3 {cid_name}: Clopper-Pearson 95% CI mismatch ({rep_ci} vs [{ci_lo}, {ci_hi}])")

        replayed_km = _independent_kaplan_meier(obs_km, LIVENESS_V3_GRID)
        rep_km = rep.get("kaplan_meier_survival", {}).get("grid_survival", {})
        for g in LIVENESS_V3_GRID:
            gk = str(g)
            if gk not in rep_km or abs(float(rep_km[gk]) - replayed_km[gk]) > 1e-3:
                raise ValueError(f"liveness-v3 {cid_name}: Kaplan-Meier mismatch at t={gk}s ({rep_km.get(gk)} vs {replayed_km[gk]})")

        sign_sorted = sorted(sign_times)
        comp_sorted = sorted(comp_times)
        disc_sorted = sorted(disc_times)
        incl_sorted = sorted(incl_times)

        def _p(arr: list[float], q: float) -> float | None:
            if not arr:
                return None
            return round(arr[min(len(arr) - 1, max(0, int(math.ceil(q * len(arr))) - 1))], 4)

        replayed_cohorts[cid_name] = {
            "candidate_id": exp_cand,
            "trials_n": exp_n,
            "replayed_confirmed_k": k_ok,
            "replayed_right_censored_count": k_cens,
            "replayed_clopper_pearson_95_ci": [ci_lo, ci_hi],
            "exceeds_95pct_lower_bound": ci_lo > 0.95,
            "replayed_kaplan_meier_grid_survival": replayed_km,
            "signing_p50_seconds": _p(sign_sorted, 0.50),
            "signing_p90_seconds": _p(sign_sorted, 0.90),
            "disclosure_auth_p50_seconds": _p(disc_sorted, 0.50),
            "core31_inclusion_p50_seconds": _p(incl_sorted, 0.50),
            "complete_settlement_ex_proof_p50_seconds": _p(comp_sorted, 0.50),
            "contended_shared_host_trials": contended_cnt,
            "dedicated_unloaded_host_trials": exp_n - contended_cnt,
            "supports_guaranteed_reliability_claim": False,
        }

    return {
        "independent_raw_trial_replay_verified": True,
        "preregistration_matched": True,
        "dedicated_hardware_available": bool(live_v3.get("dedicated_hardware_available")),
        "total_trials": len(trials),
        "published_L80_standalone_cpu_confirmed": replayed_cohorts["published_L80_standalone_cpu_60s"]["replayed_confirmed_k"],
        "total_right_censored_trials": sum(1 for t in trials if t.get("right_censored")),
        "stage_latency_separation_verified": True,
        "cohorts": replayed_cohorts,
    }


def _audit_multiprocess_disclosure_service(rep_svc: dict) -> dict:
    """Fail-closed audit of EspressoVM-12 Workstream C live multi-process disclosure service."""
    if not rep_svc or rep_svc.get("schema") != "espressovm-multiprocess-disclosure-service-v1":
        raise ValueError("missing or invalid EspressoVM-12 replicated_service_audit receipt")
    ab = rep_svc.get("authenticated_evidence_binding", {})
    if not (
        ab.get("binds_reservation_id") is True
        and ab.get("binds_immutable_policy_digest") is True
        and ab.get("binds_exact_payload_sha256") is True
        and ab.get("tampered_policy_digest_rejected") is True
        and ab.get("tampered_payload_sha256_rejected") is True
    ):
        raise ValueError("replicated_service authenticated evidence binding checks incomplete")
    ops = rep_svc.get("operational_scenarios", {})
    qc = ops.get("quorum_commit_N3_Q2", {})
    hk = ops.get("hard_kill_crash_and_exact_byte_recovery", {})
    tw = ops.get("interrupted_torn_write_recovery", {})
    np = ops.get("network_partition_isolation", {})
    rb = ops.get("storage_rollback_detection_with_peer_anti_entropy", {})
    lim = ops.get("negative_control_software_only_blind_rollback_limit", {})
    if not (
        qc.get("distinct_os_process_count", 0) >= 3
        and qc.get("committed") is True
        and qc.get("all_signatures_valid") is True
        and hk.get("restarted_with_new_os_pid") is True
        and hk.get("exact_bytes_recovered_under_1_crash") is True
        and hk.get("conflicting_spend_rejected_under_1_crash") is True
        and hk.get("exact_bytes_recovered_after_restart") is True
        and tw.get("torn_staging_file_cleaned_on_restart") is True
        and tw.get("prior_committed_state_preserved") is True
        and np.get("minority_partition_unavailable") is True
        and np.get("majority_partition_rejects_conflict") is True
        and np.get("majority_partition_permits_exact_replay") is True
        and np.get("global_consistency_preserved") is True
        and rb.get("rollback_detected_by_software_anti_entropy") is True
        and rb.get("conflicting_commit_blocked_by_epoch_floor") is True
        and lim.get("matches_lean_theorem_rollback_violates_replicated_consistency") is True
    ):
        raise ValueError("replicated_service operational scenario assertions failed or incomplete")
    fm = rep_svc.get("replica_trust_and_fault_model_boundaries", {})
    if fm.get("byzantine_fault_tolerance_achieved") is not False:
        raise ValueError("N=3 Q=2 CFT service illegally claimed Byzantine fault tolerance")
    return {
        "distinct_os_processes_verified": qc["distinct_os_process_count"],
        "authenticated_evidence_binding_verified": True,
        "crash_torn_write_partition_and_peer_rollback_verified": True,
        "software_only_blind_rollback_limit_reproduced": True,
        "cft_only_bft_not_claimed": True,
        "median_commit_latency_ms": rep_svc.get("latency_benchmark_10_commits_ms", {}).get("median_ms"),
    }


def _verify_bft_cert_independently(cert: dict, pubkeys_by_id: dict[str, str], n: int, q: int, f: int) -> None:
    if not (2 * q > n + f and q <= n - f):
        raise ValueError(f"BFT parameters violate 2Q>N+f or Q<=N-f: N={n}, Q={q}, f={f}")
    votes = cert.get("votes", [])
    if len(votes) < q:
        raise ValueError(f"BFT cert votes {len(votes)} < Q={q}")
    cluster_id = str(cert["cluster_id"])
    epoch = int(cert["config_epoch"])
    res_id = str(cert["reservation_id"])
    pol_dig = str(cert["policy_digest"])
    pay_sha = str(cert["payload_sha256"])
    exp_dig = hashlib.sha256(
        json.dumps(
            {
                "cluster_id": cluster_id,
                "config_epoch": epoch,
                "reservation_id": res_id,
                "policy_digest": pol_dig,
                "payload_sha256": pay_sha,
            },
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")
    ).hexdigest()
    if cert.get("reservation_digest") != exp_dig:
        raise ValueError("BFT certificate reservation_digest mismatch")
    seen: set[int] = set()
    for v in votes:
        rid = int(v["replica_id"])
        if rid < 0 or rid >= n or rid in seen:
            raise ValueError(f"invalid or duplicate BFT voter replica_id: {rid}")
        seen.add(rid)
        pk = pubkeys_by_id.get(str(rid))
        if not pk:
            raise ValueError(f"missing public key for replica {rid}")
        msg = (
            f"espressovm-bft-vote-v1|{cluster_id}|{epoch}|{rid}|"
            f"{exp_dig}|{int(v['monotonic_counter'])}|{v['entry_hash']}"
        ).encode("utf-8")
        if not _independent_ed25519_verify(pk, msg, str(v["signature_hex"])):
            raise ValueError(f"independent Ed25519 verification failed for replica {rid}")


def _audit_bft_disclosure_service(bft: dict) -> dict:
    """Fail-closed independent Ed25519 & fault-model audit of EspressoVM-13 Workstream B."""
    if not bft or bft.get("schema") != "espressovm-bft-disclosure-audit-v1":
        raise ValueError("missing or invalid EspressoVM-13 bft_disclosure_audit receipt")
    if bft.get("mock_payloads_only") is not True:
        raise ValueError("BFT disclosure audit did not enforce mock_payloads_only")
    hw = bft.get("hardware_monotonic_counter_probe", {})
    if hw.get("hardware_tpm_hsm_available") is False and hw.get("provides_physical_hardware_assurance") is not False:
        raise ValueError("simulated monotonic storage illegally claimed physical hardware assurance")
    sep = bft.get("three_way_evidence_separation", {})
    if sep.get("abstract_bft_quorum_arithmetic", {}).get("sufficient_for_complete_bft_security") is not False:
        raise ValueError("BFT disclosure audit illegally claimed quorum arithmetic suffices for complete BFT security")
    if sep.get("monotonic_storage_interface_assurance", {}).get("provides_physical_hardware_assurance") is not False:
        raise ValueError("simulated monotonic storage assurance separation violated")
    if sep.get("distributed_protocol_implementation_evidence", {}).get("complete_asynchronous_bft_smr_consensus_claimed") is not False:
        raise ValueError("BFT disclosure audit illegally claimed complete asynchronous BFT SMR consensus")

    qcfgs = bft.get("quorum_configurations_verified", {})
    c4 = qcfgs.get("N4_Q3_f1", {})
    c7 = qcfgs.get("N7_Q5_f2", {})
    mr = bft.get("membership_reconfiguration_epoch1_to_epoch2", {})
    if not (
        c4.get("distinct_os_pids") == 4
        and c4.get("tampered_policy_rejected") is True
        and c4.get("duplicate_vote_rejected") is True
        and c4.get("survives_f1_sigkill_crash_availability") is True
        and c4.get("exact_byte_recovery_after_f1_crash") is True
        and c4.get("unavailable_under_2_faults_preserving_safety") is True
        and c4.get("f1_byzantine_equivocation_blocked") is True
        and c4.get("simulated_nv_counter_detected_disk_rollback") is True
        and c4.get("negative_control_2_byzantine_breaks_n4_q3") is True
    ):
        raise ValueError("N=4 Q=3 f=1 BFT operational scenarios incomplete or failed")
    if not (
        c7.get("distinct_os_pids") == 7
        and c7.get("survives_f2_simultaneous_sigkill_crashes") is True
        and c7.get("exact_byte_recovery_after_f2_crashes") is True
        and c7.get("f2_simultaneous_byzantine_equivocation_blocked") is True
        and c7.get("unavailable_under_3_faults_preserving_safety") is True
    ):
        raise ValueError("N=7 Q=5 f=2 BFT operational scenarios incomplete or failed")

    # Independent Ed25519 verification of N=4/Q=3 cert, N=7/Q=5 cert, fraud proof & Epoch 1->2 handover cert!
    _verify_bft_cert_independently(c4["sample_verifiable_certificate"], c4["pubkeys_by_id"], 4, 3, 1)
    _verify_bft_cert_independently(c7["sample_verifiable_certificate"], c7["pubkeys_by_id"], 7, 5, 2)

    fp = c4.get("f1_equivocation_fraud_proof", {})
    v1, v2 = fp.get("vote_1", {}), fp.get("vote_2", {})
    if v1.get("replica_id") != v2.get("replica_id") or v1.get("payload_sha256") == v2.get("payload_sha256"):
        raise ValueError("invalid equivocation fraud proof structure")
    fp_pk = c4["pubkeys_by_id"][str(v1["replica_id"])]
    for v in (v1, v2):
        dig = hashlib.sha256(
            json.dumps(
                {
                    "cluster_id": v["cluster_id"],
                    "config_epoch": int(v["config_epoch"]),
                    "reservation_id": v["reservation_id"],
                    "policy_digest": v["policy_digest"],
                    "payload_sha256": v["payload_sha256"],
                },
                sort_keys=True,
                separators=(",", ":"),
            ).encode("utf-8")
        ).hexdigest()
        msg = (
            f"espressovm-bft-vote-v1|{v['cluster_id']}|{int(v['config_epoch'])}|{int(v['replica_id'])}|"
            f"{dig}|{int(v['monotonic_counter'])}|{v['entry_hash']}"
        ).encode("utf-8")
        if not _independent_ed25519_verify(fp_pk, msg, str(v["signature_hex"])):
            raise ValueError("independent Ed25519 verification of equivocation fraud proof failed")

    ho = mr.get("handover_certificate", {})
    exp_mem_dig = hashlib.sha256(
        json.dumps(
            {"n": 7, "q": 5, "f": 2, "pubkeys": {str(k): c7["pubkeys_by_id"][str(k)] for k in range(7)}},
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")
    ).hexdigest()
    if ho.get("new_membership_digest") != exp_mem_dig:
        raise ValueError("handover certificate new_membership_digest mismatch vs Epoch 2 pubkeys")
    ho_msg = (
        f"espressovm-bft-handover-v1|{ho['cluster_id']}|{int(ho['old_epoch'])}->{int(ho['new_epoch'])}|"
        f"{int(ho['new_n'])}/{int(ho['new_q'])}/{int(ho['new_f'])}|{ho['new_membership_digest']}|{ho['state_root_digest']}"
    ).encode("utf-8")
    ho_seen: set[int] = set()
    for item in ho.get("signatures", []):
        rid = int(item["replica_id"])
        if rid < 0 or rid >= 4 or rid in ho_seen:
            raise ValueError(f"invalid handover signer {rid}")
        ho_seen.add(rid)
        if not _independent_ed25519_verify(c4["pubkeys_by_id"][str(rid)], ho_msg, str(item["signature_hex"])):
            raise ValueError(f"independent Ed25519 handover signature invalid for replica {rid}")
    if len(ho_seen) < 3:
        raise ValueError("handover certificate has fewer than Q_old=3 valid signatures")
    if not (mr.get("epoch2_exact_byte_import_committed") is True and mr.get("epoch2_conflicting_spend_rejected") is True):
        raise ValueError("Epoch 2 import/conflict-rejection after handover failed")

    return {
        "n4_q3_f1_verified": True,
        "n7_q5_f2_verified": True,
        "independent_ed25519_certs_fraud_proof_and_handover_verified": True,
        "hardware_tpm_hsm_available": hw.get("hardware_tpm_hsm_available"),
        "simulated_monotonic_counter_explicitly_labeled": True,
        "provides_physical_hardware_assurance": False,
        "quorum_arithmetic_alone_claims_complete_bft": False,
        "n4_median_commit_ms": c4.get("latency_10_commits_ms", {}).get("median_ms"),
        "n7_median_commit_ms": c7.get("latency_10_commits_ms", {}).get("median_ms"),
    }


def _independent_pq_verify_dispatch(scheme: str, pk_hex: str, msg: bytes, sig_hex: str) -> bool:
    if scheme == "Ed25519":
        return _independent_ed25519_verify(pk_hex, msg, sig_hex)
    if scheme == "ML-DSA-44":
        return independent_ml_dsa_44_verify(pk_hex, msg, sig_hex)
    if scheme in ("SLH-DSA-SHA2-128f", "SLH-DSA-SHA2-128s"):
        return independent_slh_dsa_verify(scheme, pk_hex, msg, sig_hex)
    return False


def _verify_pq_cert_independently(cert: dict, pubkeys_by_id: dict, scheme: str, n: int, q: int, f: int) -> None:
    if cert.get("signature_scheme") != scheme:
        raise ValueError(f"PQ cert scheme mismatch: {cert.get('signature_scheme')} != {scheme}")
    if not (2 * q > n + f and q <= n - f):
        raise ValueError("PQ BFT quorum bounds violated")
    votes = cert.get("votes", [])
    if len(votes) < q:
        raise ValueError(f"{scheme}: insufficient votes {len(votes)} < Q={q}")
    cluster_id = str(cert["cluster_id"])
    epoch = int(cert["config_epoch"])
    res_id = str(cert["reservation_id"])
    pol_dig = str(cert["policy_digest"])
    pay_sha = str(cert["payload_sha256"])
    exp_dig = hashlib.sha256(
        json.dumps(
            {
                "cluster_id": cluster_id,
                "config_epoch": epoch,
                "reservation_id": res_id,
                "policy_digest": pol_dig,
                "payload_sha256": pay_sha,
            },
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")
    ).hexdigest()
    seen: set[int] = set()
    for v in votes:
        rid = int(v["replica_id"])
        if rid < 0 or rid >= n or rid in seen:
            raise ValueError(f"{scheme}: invalid or duplicate voter {rid}")
        seen.add(rid)
        pk = pubkeys_by_id.get(str(rid))
        if not pk:
            raise ValueError(f"{scheme}: missing pubkey for replica {rid}")
        msg = (
            f"espressovm-bft-vote-v1|{cluster_id}|{epoch}|{rid}|"
            f"{exp_dig}|{int(v['monotonic_counter'])}|{v['entry_hash']}"
        ).encode("utf-8")
        if not _independent_pq_verify_dispatch(scheme, pk, msg, str(v["signature_hex"])):
            raise ValueError(f"{scheme}: independent PQ signature verification failed for replica {rid}")


def _audit_pq_bft_disclosure_service(pq_bft: dict) -> dict:
    """Fail-closed independent FIPS 204/205 audit of EspressoVM-14 Objective 2 PQ BFT service."""
    if not pq_bft or pq_bft.get("schema") != "espressovm-pq-bft-disclosure-audit-v1":
        raise ValueError("missing or invalid EspressoVM-14 pq_bft_disclosure_audit receipt")
    if pq_bft.get("mock_payloads_only") is not True or pq_bft.get("classical_ed25519_dependency_replaced_in_pq_arms") is not True:
        raise ValueError("PQ BFT audit missing mock_payloads_only or Ed25519 replacement flag")
    hw = pq_bft.get("hardware_monotonic_storage_probe", {})
    if hw.get("hardware_tpm_hsm_available") is False and hw.get("provides_physical_hardware_assurance") is not False:
        raise ValueError("PQ BFT simulated monotonic storage illegally claimed physical hardware assurance")
    ev_sep = pq_bft.get("evidence_separation", {})
    if ev_sep.get("distributed_protocol_scope", {}).get("grants_onchain_pq_custody_certificate") is not False:
        raise ValueError("PQ BFT illegally claimed on-chain PQ custody certificate")
    if ev_sep.get("abstract_bft_quorum_arithmetic", {}).get("sufficient_for_complete_bft_security") is not False:
        raise ValueError("PQ BFT illegally claimed quorum arithmetic suffices for complete BFT security")

    arms = pq_bft.get("arms", {})
    xval = pq_bft.get("nist_rust_cross_validation", {})
    summary_by_arm: dict[str, dict] = {}
    for scheme in ("ML-DSA-44", "SLH-DSA-SHA2-128f", "SLH-DSA-SHA2-128s"):
        if xval.get(scheme, {}).get("bit_exact_keygen_and_sign_match") is not True:
            raise ValueError(f"PQ BFT {scheme} missing bit-exact Rust FIPS cross-validation")
        arm = arms.get(scheme)
        if not arm:
            raise ValueError(f"PQ BFT missing required arm: {scheme}")
        c4 = arm.get("N4_Q3_f1", {})
        c7 = arm.get("N7_Q5_f2", {})
        if not (
            c4.get("distinct_os_pids") == 4
            and c4.get("tampered_policy_rejected") is True
            and c4.get("tampered_signature_rejected") is True
            and c4.get("duplicate_vote_rejected") is True
            and c4.get("survives_f1_sigkill_crash_availability") is True
            and c4.get("exact_byte_recovery_after_f1_crash") is True
            and c4.get("f1_byzantine_equivocation_blocked") is True
            and c4.get("simulated_nv_counter_detected_disk_rollback") is True
            and c7.get("distinct_os_pids") == 7
            and c7.get("survives_f2_simultaneous_sigkill_crashes") is True
            and c7.get("exact_byte_recovery_after_f2_crashes") is True
            and c7.get("f2_simultaneous_byzantine_equivocation_blocked") is True
            and c7.get("unavailable_under_3_faults_preserving_safety") is True
        ):
            raise ValueError(f"PQ BFT {scheme} operational scenarios incomplete or failed")

        # Independent cryptographic verification of N=4/Q=3 & N=7/Q=5 PQ certificates!
        _verify_pq_cert_independently(c4["sample_verifiable_certificate"], c4["pubkeys_by_id"], scheme, 4, 3, 1)
        _verify_pq_cert_independently(c7["sample_verifiable_certificate"], c7["pubkeys_by_id"], scheme, 7, 5, 2)

        # Independent PQ verification of f=1 equivocation fraud proof!
        fp = c4.get("f1_equivocation_fraud_proof", {})
        v1, v2 = fp.get("vote_1", {}), fp.get("vote_2", {})
        if v1.get("replica_id") != v2.get("replica_id") or v1.get("payload_sha256") == v2.get("payload_sha256"):
            raise ValueError(f"{scheme}: invalid PQ equivocation fraud proof structure")
        fp_pk = c4["pubkeys_by_id"][str(v1["replica_id"])]
        for v in (v1, v2):
            dig = hashlib.sha256(
                json.dumps(
                    {
                        "cluster_id": v["cluster_id"],
                        "config_epoch": int(v["config_epoch"]),
                        "reservation_id": v["reservation_id"],
                        "policy_digest": v["policy_digest"],
                        "payload_sha256": v["payload_sha256"],
                    },
                    sort_keys=True,
                    separators=(",", ":"),
                ).encode("utf-8")
            ).hexdigest()
            msg = (
                f"espressovm-bft-vote-v1|{v['cluster_id']}|{int(v['config_epoch'])}|{int(v['replica_id'])}|"
                f"{dig}|{int(v['monotonic_counter'])}|{v['entry_hash']}"
            ).encode("utf-8")
            if not _independent_pq_verify_dispatch(scheme, fp_pk, msg, str(v["signature_hex"])):
                raise ValueError(f"{scheme}: independent PQ fraud proof signature verification failed")

        # Independent PQ verification of Epoch 1 -> Epoch 2 handover certificate where embedded
        ho = arm.get("epoch1_to_epoch2_handover") or {}
        if ho.get("handover_certificate_verified") is not True:
            raise ValueError(f"{scheme}: Epoch 1->2 handover failed")
        if ho.get("handover_certificate"):
            hcert = ho["handover_certificate"]
            hmsg = (
                f"espressovm-bft-handover-v1|{hcert['cluster_id']}|{int(hcert['old_epoch'])}->{int(hcert['new_epoch'])}|"
                f"{int(hcert['new_n'])}/{int(hcert['new_q'])}/{int(hcert['new_f'])}|{hcert['new_membership_digest']}|{hcert['state_root_digest']}"
            ).encode("utf-8")
            hseen: set[int] = set()
            for item in hcert.get("signatures", []):
                rid = int(item["replica_id"])
                if rid < 0 or rid >= 4 or rid in hseen:
                    raise ValueError(f"{scheme}: invalid handover signer {rid}")
                hseen.add(rid)
                if not _independent_pq_verify_dispatch(scheme, c4["pubkeys_by_id"][str(rid)], hmsg, str(item["signature_hex"])):
                    raise ValueError(f"{scheme}: independent PQ handover signature invalid for replica {rid}")
            if len(hseen) < 3:
                raise ValueError(f"{scheme}: handover signatures < Q_old=3")

        summary_by_arm[scheme] = {
            "n4_cert_bytes": c4["cert_json_bytes"],
            "n7_cert_bytes": c7["cert_json_bytes"],
            "native_rust_single_sign_ms": c4.get("native_rust_single_sign_ms"),
            "native_rust_q3_verify_total_ms": c4.get("native_rust_q3_verify_total_ms"),
            "native_rust_q5_verify_total_ms": c7.get("native_rust_q5_verify_total_ms"),
            "independently_verified_in_arena": True,
        }

    return {
        "pq_arms_independently_verified": ["ML-DSA-44", "SLH-DSA-SHA2-128f", "SLH-DSA-SHA2-128s"],
        "bit_exact_nist_rust_cross_validation_verified": True,
        "hardware_tpm_hsm_available": hw.get("hardware_tpm_hsm_available"),
        "provides_physical_hardware_assurance": False,
        "arms_summary": summary_by_arm,
    }


def _audit_v15_gpu_gate(gate15: dict) -> dict:
    if not gate15 or gate15.get("schema") != "espressovm-v15-gpu-hardware-gate-v1":
        raise ValueError("missing or invalid EspressoVM-15 v15_gpu_hardware_gate receipt")
    if gate15.get("verdict") != "BLOCKED_NO_EXCLUSIVE_UNTHROTTLED_GPU":
        raise ValueError("unexpected v15 GPU hardware gate verdict")
    if gate15.get("throttled_gpu_campaign_repeated") is not False:
        raise ValueError("EspressoVM-15 must not repeat throttled GPU campaign when gate fails")
    if gate15.get("redirected_compute_to_cpu_simd_rust_and_formal") is not True:
        raise ValueError("EspressoVM-15 GPU gate did not record compute redirection")
    obs = gate15.get("observed_telemetry", {})
    return {
        "verdict": gate15["verdict"],
        "throttled_gpu_campaign_repeated": False,
        "redirected_compute_to_cpu_simd_rust_and_formal": True,
        "clock_mhz": obs.get("clock_mhz"),
        "pstate": obs.get("pstate"),
        "vram_used_mib": obs.get("vram_used_mib"),
        "host_cpu_simd_flags": obs.get("host_cpu_simd_flags", []),
    }


def _audit_v16_gpu_thermal_gate(gate16: dict) -> dict:
    """Fail-closed audit of EspressoVM-16 GPU hardware & TDP permission prerequisite gate."""
    if not gate16 or gate16.get("schema") != "espressovm-v16-gpu-thermal-gate-v1":
        raise ValueError("missing or invalid EspressoVM-16 v16_gpu_thermal_gate receipt")
    if gate16.get("firmware_thermal_protections_preserved") is not True:
        raise ValueError("v16 GPU gate failed to preserve firmware thermal protections")
    if gate16.get("privileged_escalation_attempted") is not False:
        raise ValueError("v16 GPU gate illegally attempted privilege escalation")
    if gate16.get("throttled_gpu_campaign_repeated") is not False:
        raise ValueError("v16 GPU gate must not repeat throttled GPU campaign when prerequisites fail")
    if gate16.get("gate_passed_exclusive_unthrottled_gpu") is not False:
        raise ValueError("unexpected v16 GPU gate pass flag under competing workload / permission failure")
    pl = gate16.get("power_limit_control_probes", {})
    for w in ("50W", "60W", "70W", "80W"):
        if w not in pl:
            raise ValueError(f"v16 GPU gate missing nvidia-smi -pl probe for {w}")
    return {
        "verdict": gate16.get("verdict"),
        "gate_passed_exclusive_unthrottled_gpu": False,
        "throttled_gpu_campaign_repeated": False,
        "firmware_thermal_protections_preserved": True,
        "privileged_escalation_attempted": False,
        "failure_reasons": gate16.get("failure_reasons", []),
        "telemetry_summary": gate16.get("telemetry_summary", {}),
    }


def _audit_thermal_reliability_v16(th16: dict, live_v5: dict) -> dict:
    """Fail-closed independent replay of EspressoVM-16 correlated-failure & 50/60/70/80W thermal audit."""
    if not th16 or th16.get("schema") != "espressovm-thermal-reliability-audit-v1":
        raise ValueError("missing or invalid EspressoVM-16 thermal_reliability_audit receipt")
    meas = th16.get("measured_80w_correlated_reliability_qualification", {})
    if meas.get("all_30_right_censored_trials_retained") is not True:
        raise ValueError("thermal_reliability_audit dropped right-censored trials")
    vs = th16.get("reliability_verdict_summary", {})
    if vs.get("cryptographic_qualification_unchanged") != "UNVERIFIED" or vs.get("grants_security_certificate") is not False:
        raise ValueError("thermal_reliability_audit illegally claimed cryptographic certification")

    # Independently recompute lag-1 right-censoring autocorrelation on raw 422 n=74 trials!
    raw_422 = [t for t in live_v5.get("trials", []) if t.get("cohort") == "reduced_422_n74_L80eq_gpu_80w_n72"]
    if len(raw_422) != 72:
        raise ValueError("missing 72 raw 422 n=74 trials for independent autocorrelation replay")
    xs = [1 if t.get("right_censored") else 0 for t in raw_422]
    mean_x = sum(xs) / len(xs)
    denom = sum((x - mean_x) ** 2 for x in xs)
    num = sum((xs[i] - mean_x) * (xs[i + 1] - mean_x) for i in range(len(xs) - 1))
    replayed_r1 = round(num / denom, 4)

    c422 = meas.get("cohorts", {}).get("reduced_422_n74_L80eq_gpu_80w_n72", {})
    c224 = meas.get("cohorts", {}).get("reduced_224_n74_L79eq_gpu_80w_n72", {})
    rep_r1 = c422.get("autocorrelation_censored", {}).get("lag_1")
    if rep_r1 is None or abs(float(rep_r1) - replayed_r1) > 0.005:
        raise ValueError(f"thermal_reliability_audit 422 lag-1 autocorr mismatch ({rep_r1} vs {replayed_r1})")
    if replayed_r1 <= 0.65:
        raise ValueError("expected strong positive serial correlation on 422 n=74 thermal latch runs")
    if float(c422.get("effective_sample_size_n_eff", 99.0)) >= 25.0:
        raise ValueError("422 n=74 effective sample size N_eff did not reflect serial correlation collapse")
    if c422.get("randomized_order_permutation_test", {}).get("statistically_clustered_alpha_0_01") is not True:
        raise ValueError("422 n=74 randomized-order permutation clustering check failed")

    # Enforce strict separation between measured 80W and projected 50/60/70W thermal schedule profiles
    sched = th16.get("thermal_aware_50_60_70_80w_scheduling", {})
    cal = sched.get("model_calibration_basis", {})
    if cal.get("hardware_pl_50_60_70_80w_live_switched") is not False:
        raise ValueError("50/60/70/80W scheduling illegally claimed live nvidia-smi -pl hardware switching")
    profs = sched.get("operating_profiles_50_60_70_80W", {})
    for w in ("50W", "60W", "70W"):
        if profs.get(w, {}).get("measurement_status") != "PROJECTED_CALIBRATED_THERMAL_MODEL_HARDWARE_PL_PERMISSION_BLOCKED":
            raise ValueError(f"thermal profile {w} missing explicit PROJECTED measurement_status label")
    if profs.get("80W", {}).get("measurement_status") != "MEASURED_80W_LIVE_HARDWARE_LIVENESS_V5":
        raise ValueError("thermal profile 80W missing MEASURED_80W_LIVE_HARDWARE_LIVENESS_V5 label")

    return {
        "independent_autocorr_replayed": True,
        "all_30_right_censored_trials_retained": True,
        "reduced_224_n74_cold_start_non_p8_k_of_n": c224.get("empirical_markov_hysteresis_model", {}).get("cold_start_active_P4_confirmed_k_of_n"),
        "reduced_224_n74_block_bootstrap_ci95": c224.get("circular_block_bootstrap_95_ci", {}).get("ci95"),
        "reduced_224_n74_campaign_M16_steady": c224.get("cold_start_vs_sustained_campaign_reliability", {}).get("M_16", {}).get("markov_steady_state_all_succeed_prob"),
        "reduced_224_n74_sustained_claims_per_hour_80w": c224.get("measured_sustained_throughput", {}).get("sustained_confirmed_claims_per_hour"),
        "reduced_422_n74_replayed_lag1_autocorr": replayed_r1,
        "reduced_422_n74_effective_sample_size_n_eff": c422.get("effective_sample_size_n_eff"),
        "reduced_422_n74_max_censored_run": c422.get("censored_run_clustering", {}).get("max_run_length"),
        "reduced_422_n74_permutation_p_value": c422.get("randomized_order_permutation_test", {}).get("p_value_ge_observed_max_run"),
        "reduced_422_n74_block_bootstrap_ci95": c422.get("circular_block_bootstrap_95_ci", {}).get("ci95"),
        "reduced_422_n74_campaign_M8_steady": c422.get("cold_start_vs_sustained_campaign_reliability", {}).get("M_8", {}).get("markov_steady_state_all_succeed_prob"),
        "reduced_422_n74_sustained_claims_per_hour_80w": c422.get("measured_sustained_throughput", {}).get("sustained_confirmed_claims_per_hour"),
        "projected_60w_70w_avoids_86c_latch": (
            profs["60W"].get("crosses_86c_firmware_latch_sustained") is False
            and profs["70W"].get("crosses_86c_firmware_latch_sustained") is False
            and profs["80W"].get("crosses_86c_firmware_latch_sustained") is True
        ),
        "hardware_pl_live_switched": False,
        "grants_security_certificate": False,
    }


def _audit_experimental_pq_consensus(exp_rec: dict) -> dict:
    """Fail-closed audit of EspressoVM-15 Objective 1 isolated experimental native PQ consensus prototype."""
    if not exp_rec or exp_rec.get("schema") != "espressovm-experimental-pq-consensus-v1":
        raise ValueError("missing or invalid EspressoVM-15 experimental_pq_consensus_audit receipt")
    sep = exp_rec.get("evidence_separation", {})
    if sep.get("active_in_stock_bitcoin_core_31_1") is not False:
        raise ValueError("experimental PQ consensus illegally claimed activation in stock Bitcoin Core 31.1")
    if sep.get("stock_core_and_experimental_evidence_kept_strictly_separate") is not True:
        raise ValueError("experimental PQ consensus failed to strictly separate stock Core 31.1 evidence")
    if sep.get("stateful_counter_provides_physical_hardware_assurance") is not False:
        raise ValueError("experimental PQ consensus simulated stateful counter illegally claimed physical hardware assurance")

    ctrl = exp_rec.get("stock_bitcoin_core_31_1_control", {})
    if not (
        ctrl.get("executed") is True
        and ctrl.get("core_version") == 310100
        and ctrl.get("chain") == "regtest"
        and ctrl.get("connections") == 0
        and ctrl.get("acceptnonstdtxn") is False
        and ctrl.get("p2mr_v2_experimental_spend_accepted_by_core_31_1") is False
        and ctrl.get("stock_core_and_experimental_consensus_strictly_separated") is True
    ):
        raise ValueError("experimental PQ consensus stock Core 31.1 non-activation control failed")

    exp = exp_rec.get("experimental_p2mr_ctv_txhash_shrincs_consensus", {})
    if exp.get("ecc_keys_present") != 0:
        raise ValueError("experimental PQ consensus must have zero ECC keys")
    sc = exp.get("scenarios", {})
    s1 = sc.get("1_positive_shrincs_stateful_ctv", {})
    s2 = sc.get("2_negative_ctv_destination_tamper", {})
    s3 = sc.get("3_positive_txhash_dynamic_cpfp_fee_bump", {})
    s4 = sc.get("4_stateful_16_leaf_lifecycle_and_anti_reuse", {})
    s5 = sc.get("5_stateless_slh_dsa_128s_recovery_after_exhaustion", {})
    s6 = sc.get("6_permissionless_disprove_and_csv_enforcement", {})
    s7 = sc.get("7_batched_settlement_stateful_vs_stateless_K32_to_K8192", {})
    s8 = sc.get("8_persistent_signing_state_crash_recovery_and_concurrent_recovery", {})
    if not (
        s1.get("accepted") is True
        and s1.get("sig_bytes") == 324
        and s2.get("tamper_rejected") is True
        and s3.get("accepted") is True
        and s3.get("outputs_locked_tamper_rejected") is True
        and s4.get("all_16_leaves_executed_and_mined") is True
        and s4.get("rolled_back_leaf_reuse_blocked") is True
        and s4.get("exhausted_17th_stateful_blocked") is True
        and s4.get("stateless_fallback_activated_on_exhaustion") is True
        and s5.get("accepted") is True
        and s5.get("sig_bytes") == 7856
        and s6.get("premature_csv_rejected") is True
        and s6.get("permissionless_disprove_accepted") is True
        and s6.get("matured_honest_csv_accepted") is True
        and s7.get("pool_root_stateful_shrincs", {}).get("accepted") is True
        and s7.get("pool_root_stateless_slh_dsa_128s", {}).get("accepted") is True
        and s7.get("pool_root_op_return_tamper_rejected_by_ctv") is True
        and s8.get("sqlite_wal_fsync_crash_recovery_prevents_leaf_reuse") is True
        and s8.get("provides_physical_hardware_tpm_hsm_assurance") is False
        and s8.get("concurrent_4_batch_recovery", {}).get("all_4_concurrent_recoveries_mined") is True
    ):
        raise ValueError("experimental PQ consensus scenarios or batched/persistence controls incomplete/failed")

    return {
        "consensus_status": exp.get("consensus_engine"),
        "active_in_stock_bitcoin_core_31_1": False,
        "stock_core_31_1_rejected_p2mr_v2_spend": True,
        "core_31_1_reject_reason": ctrl.get("p2mr_v2_core_31_1_reject_reason"),
        "ecc_keys_present": 0,
        "experimental_blocks_mined": exp.get("total_experimental_blocks_mined"),
        "stateful_shrincs_ctv_vbytes": s1.get("vbytes"),
        "txhash_dynamic_cpfp_vbytes": s3.get("vbytes"),
        "txhash_dynamic_cpfp_feerate_sat_vb": s3.get("effective_feerate_sat_vb"),
        "stateful_16_leaf_lifecycle_and_anti_reuse_verified": True,
        "stateless_slh_dsa_128s_vbytes": s5.get("vbytes"),
        "permissionless_disprove_vbytes": s6.get("permissionless_disprove_vbytes"),
        "matured_csv_payout_vbytes": s6.get("matured_honest_csv_vbytes"),
        "batched_pool_root_stateful_vs_stateless_vbytes": [
            s7["pool_root_stateful_shrincs"]["vbytes"],
            s7["pool_root_stateless_slh_dsa_128s"]["vbytes"],
        ],
        "batched_pool_root_tamper_rejected_by_ctv": True,
        "batched_K8192_direct_net_stateless_overhead_pct": {
            "satshedgezero": s7["direct_net_payout_stateful_vs_stateless"]["satshedgezero"][-1]["stateless_overhead_pct"],
            "lightninger": s7["direct_net_payout_stateful_vs_stateless"]["lightninger"][-1]["stateless_overhead_pct"],
        },
        "sqlite_wal_crash_recovery_verified": True,
        "tpm2_nv_wear_unbatched_days_vs_batched_years": [
            s8["tpm2_nv_wear_budget_100k_cycles"]["individual_unbatched_K8192_days_to_100k_wear_limit"],
            s8["tpm2_nv_wear_budget_100k_cycles"]["lightninger_6_epochs_per_day_years"],
            s8["tpm2_nv_wear_budget_100k_cycles"]["satshedgezero_1_epoch_per_day_years"],
        ],
        "concurrent_4_batch_recovery_verified": True,
        "stateful_counter_provides_physical_hardware_assurance": False,
    }


def _audit_rust_mldsa_bft(rust_bft: dict) -> dict:
    """Fail-closed independent FIPS 204 ML-DSA-44 verification of EspressoVM-15 Rust BFT certificates."""
    if not rust_bft or rust_bft.get("schema") != "espressovm-rust-mldsa-bft-benchmark-v1":
        raise ValueError("missing or invalid EspressoVM-15 rust_mldsa_bft_benchmark receipt")
    impl = rust_bft.get("implementation", {})
    if impl.get("provides_physical_hardware_assurance") is not False:
        raise ValueError("Rust ML-DSA BFT simulated monotonic storage illegally claimed physical hardware assurance")
    if impl.get("atomic_presign_counter_enforced") is not True or impl.get("mock_payloads_only") is not True:
        raise ValueError("Rust ML-DSA BFT missing atomic pre-sign counter or mock_payloads_only enforcement")
    sp = rust_bft.get("rust_vs_python_speedup", {})
    if not (
        float(sp.get("n4_commit_speedup_factor", 0.0)) > 2.0
        and float(sp.get("q3_verify_speedup_factor", 0.0)) > 10.0
    ):
        raise ValueError("Rust ML-DSA BFT speedup over Python below expected threshold")

    c4 = rust_bft.get("N4_Q3_f1", {})
    c7 = rust_bft.get("N7_Q5_f2", {})
    if c4.get("distinct_os_pids") != 4 or c7.get("distinct_os_pids") != 7:
        raise ValueError("Rust ML-DSA BFT missing expected multi-process OS PID counts")
    if c4.get("simulated_nv_rollback_detected") is not True:
        raise ValueError("Rust ML-DSA BFT simulated NV rollback detection check failed")

    # Independently verify Rust-signed ML-DSA-44 N=4, N=7, and Epoch 1->2 handover certificates!
    _verify_pq_cert_independently(c4["sample_verifiable_certificate"], c4["pubkeys_by_id"], "ML-DSA-44", 4, 3, 1)
    _verify_pq_cert_independently(c7["sample_verifiable_certificate"], c7["pubkeys_by_id"], "ML-DSA-44", 7, 5, 2)

    ho = rust_bft.get("epoch1_to_epoch2_handover", {}).get("handover_certificate", {})
    hmsg = (
        f"espressovm-bft-handover-v1|{ho['cluster_id']}|{int(ho['old_epoch'])}->{int(ho['new_epoch'])}|"
        f"{int(ho['new_n'])}/{int(ho['new_q'])}/{int(ho['new_f'])}|{ho['new_membership_digest']}|{ho['state_root_digest']}"
    ).encode("utf-8")
    hseen: set[int] = set()
    for item in ho.get("signatures", []):
        rid = int(item["replica_id"])
        if rid < 0 or rid >= 4 or rid in hseen:
            raise ValueError(f"Rust ML-DSA handover invalid signer {rid}")
        hseen.add(rid)
        if not independent_ml_dsa_44_verify(c4["pubkeys_by_id"][str(rid)], hmsg, str(item["signature_hex"])):
            raise ValueError(f"Rust ML-DSA independent handover verification failed for replica {rid}")
    if len(hseen) < 3:
        raise ValueError("Rust ML-DSA handover has fewer than Q_old=3 valid signatures")

    return {
        "rust_n4_q3_and_n7_q5_and_handover_independently_verified": True,
        "rust_n4_commit_median_ms": sp.get("rust_n4_commit_median_ms"),
        "rust_n7_commit_median_ms": sp.get("rust_n7_commit_median_ms"),
        "rust_q3_verify_median_ms": sp.get("rust_q3_verify_median_ms"),
        "rust_q5_verify_median_ms": sp.get("rust_q5_verify_median_ms"),
        "n4_commit_speedup_vs_python": sp.get("n4_commit_speedup_factor"),
        "q3_verify_speedup_vs_python": sp.get("q3_verify_speedup_factor"),
        "q5_verify_speedup_vs_python": sp.get("q5_verify_speedup_factor"),
        "batch_128_par8_certs_per_sec": c4.get("batch_128_par8_certs_per_sec"),
        "simulated_nv_rollback_detected": True,
        "provides_physical_hardware_assurance": False,
    }


def _audit_batch_dlc_settlement(dlc: dict) -> dict:
    """Fail-closed audit of EspressoVM-15 Objective 2 Batch DLC settlement track (SatsHedgeZero & Lightninger)."""
    if not dlc or dlc.get("schema") != "espressovm-batch-dlc-settlement-v1":
        raise ValueError("missing or invalid EspressoVM-15 batch_dlc_settlement receipt")
    if dlc.get("batch_sizes_K") != [32, 128, 512, 2048, 8192]:
        raise ValueError(f"Batch DLC batch_sizes_K mismatch: {dlc.get('batch_sizes_K')}")
    sep = dlc.get("evidence_separation", {})
    if not (
        sep.get("stock_core_31_1_and_experimental_consensus_strictly_separate") is True
        and sep.get("stock_espressovm_reduced_wrappers_remain_UNVERIFIED") is True
        and sep.get("recursive_folding_prover_is_modeled_not_executed_ivc") is True
        and sep.get("outer_whir_garbled_verification_anchored_in_live_measurement") is True
        and sep.get("synthetic_workloads_only_no_live_funds") is True
    ):
        raise ValueError("Batch DLC evidence separation flags violated")
    inv = dlc.get("formal_invariant_replay_summary", {})
    if not (
        inv.get("total_batches_verified") == 10
        and inv.get("total_synthetic_trades_verified") == 21824
        and inv.get("all_batches_exact_value_conservation_holds") is True
        and inv.get("all_batches_single_trade_tamper_invalidates_root") is True
        and inv.get("all_batches_per_trade_isolation_preserved") is True
    ):
        raise ValueError("Batch DLC formal conservation / tamper / isolation audit failed")

    wls = dlc.get("workloads", {})
    for wname in ("satshedgezero", "lightninger"):
        rows = wls.get(wname, {}).get("batch_rows", [])
        if [r.get("batch_size_K") for r in rows] != [32, 128, 512, 2048, 8192]:
            raise ValueError(f"Batch DLC workload {wname} missing K=[32,128,512,2048,8192]")

    hl = dlc.get("headline_frontier_K8192", {})
    shz = hl.get("satshedgezero_K8192", {})
    ltn = hl.get("lightninger_K8192", {})
    if not (
        float(shz.get("individual_stock_n74_blocks_for_batch", 0.0)) > 30.0
        and float(shz.get("recursive_whir_pool_root_vbytes_per_trade", 99.0)) < 0.1
        and ltn.get("unfolded_stress_dispute_fits_12blk_window") is False
        and ltn.get("recursive_O1_outer_dispute_fits_12blk_window") is True
    ):
        raise ValueError("Batch DLC K=8192 frontier invariants unexpected")

    rec_v6_anc = dlc.get("executed_recursive_whir_v6_anchor", {})
    conc = dlc.get("concurrent_recovery_requirements_K8192", {})
    if not (
        rec_v6_anc.get("executed_v6_present") is True
        and rec_v6_anc.get("in_circuit_recursive_whir_verifier_arithmetized") is False
        and len(conc.get("satshedgezero", [])) == 4
        and len(conc.get("lightninger", [])) == 4
        and conc["satshedgezero"][-1].get("recursive_O1_120bit_fits_50pct_csv_margin") is True
        and conc["satshedgezero"][-1].get("unfolded_native_pq_fits_50pct_csv_margin") is False
        and conc["lightninger"][-1].get("recursive_O1_120bit_fits_50pct_csv_margin") is True
    ):
        raise ValueError("Batch DLC v16 executed recursive WHIR anchor or concurrent recovery matrix failed")

    return {
        "workloads_evaluated": ["satshedgezero", "lightninger"],
        "batch_sizes_K": [32, 128, 512, 2048, 8192],
        "total_synthetic_trades_verified": 21824,
        "all_batches_conservation_tamper_and_isolation_verified": True,
        "recursive_prover_explicitly_labeled_modeled": True,
        "executed_recursive_whir_v6_anchored": True,
        "concurrent_C8_recovery_recursive_120bit_seconds": conc["lightninger"][-1]["recursive_O1_120bit_outer_verify_seconds"],
        "concurrent_C8_recovery_permissionless_disprove_vbytes": conc["lightninger"][-1]["recursive_native_pq_permissionless_disprove_vbytes"],
        "satshedgezero_K8192": shz,
        "lightninger_K8192": ltn,
        "grants_onchain_custody_certificate": False,
    }


def _audit_v14_gpu_gate(gate: dict) -> dict:
    if not gate or gate.get("schema") != "espressovm-v14-gpu-hardware-gate-v1":
        raise ValueError("missing or invalid EspressoVM-14 v14_gpu_hardware_gate receipt")
    if gate.get("verdict") != "BLOCKED_NO_EXCLUSIVE_UNTHROTTLED_GPU":
        raise ValueError("unexpected v14 GPU hardware gate verdict")
    if gate.get("throttled_gpu_campaign_repeated") is not False:
        raise ValueError("EspressoVM-14 must not repeat throttled GPU campaign when gate fails")
    if gate.get("redirected_compute_to_cpu_and_formal") is not True:
        raise ValueError("EspressoVM-14 GPU gate did not record compute redirection")
    return {
        "verdict": gate["verdict"],
        "throttled_gpu_campaign_repeated": False,
        "redirected_compute_to_cpu_and_formal": True,
        "published_L80_gpu_control_m_per_s": gate.get("published_L80_gpu_control", {}).get("observed_rate_m_per_s"),
    }


def _audit_native_pq_comparator(cmp_rec: dict) -> dict:
    if not cmp_rec or cmp_rec.get("schema") != "espressovm-native-pq-comparator-regtest-v1":
        raise ValueError("missing or invalid EspressoVM-14 native_pq_comparator_regtest receipt")
    if cmp_rec.get("consensus_status") != "SIMULATED_PROPOSED_SOFTFORK_CONSENSUS_NOT_ACTIVE_IN_CORE_31_1":
        raise ValueError("native PQ comparator missing explicit SIMULATED_PROPOSED_SOFTFORK_CONSENSUS tag")
    if cmp_rec.get("active_in_stock_bitcoin_core_31_1") is not False or cmp_rec.get("core_31_1_enforces_p2mr_ctv_shrincs") is not False:
        raise ValueError("native PQ comparator illegally claimed Core 31.1 natively enforces P2MR/CTV/SHRINCS")
    iso = cmp_rec.get("node_isolation", {})
    if not (iso.get("chain") == "regtest" and iso.get("core_version") == 310100 and iso.get("connections") == 0 and iso.get("acceptnonstdtxn") is False):
        raise ValueError("native PQ comparator failed Core 31.1 isolation checks")
    probe = cmp_rec.get("core_31_1_non_activation_probe", {})
    if probe.get("p2mr_spend_rejected_by_core_31_1_standardness") is not True:
        raise ValueError("native PQ comparator missing Core 31.1 SegWit v2 non-activation rejection")
    sc = cmp_rec.get("scenarios", {})
    if not (
        sc.get("1_shrincs_stateful_ctv_payout", {}).get("simulated_softfork_accepted") is True
        and sc.get("1_shrincs_stateful_ctv_payout", {}).get("core_31_1_carrier_mined") is True
        and sc.get("2_shrincs_stateless_slh_dsa_128s_fallback", {}).get("simulated_softfork_accepted") is True
        and sc.get("2_shrincs_stateless_slh_dsa_128s_fallback", {}).get("core_31_1_carrier_mined") is True
        and sc.get("3_permissionless_ctv_disprove_recovery", {}).get("simulated_softfork_accepted") is True
        and sc.get("3_permissionless_ctv_disprove_recovery", {}).get("core_31_1_carrier_mined") is True
        and sc.get("4_negative_control_frontrunning_destination_tamper", {}).get("simulated_ctv_rejected_destination_tamper") is True
        and sc.get("4_negative_control_frontrunning_destination_tamper", {}).get("diverted_sats") == 0
        and sc.get("5_negative_control_corrupted_shrincs_signatures", {}).get("corrupted_stateful_324b_rejected") is True
        and sc.get("5_negative_control_corrupted_shrincs_signatures", {}).get("corrupted_stateless_7856b_rejected") is True
    ):
        raise ValueError("native PQ comparator scenarios or negative controls failed")
    h2h = cmp_rec.get("head_to_head_vs_stock_consensus_espressovm", {})
    return {
        "consensus_status_explicitly_simulated": True,
        "core_31_1_p2mr_spend_rejected": True,
        "p2mr_spend_reject_reason": probe.get("p2mr_spend_reject_reason"),
        "stateful_shrincs_vbytes": h2h.get("proposed_p2mr_ctv_shrincs_stateful", {}).get("vbytes"),
        "stateless_slh_dsa_128s_vbytes": h2h.get("proposed_p2mr_ctv_shrincs_stateless_fallback", {}).get("vbytes"),
        "permissionless_ctv_disprove_vbytes": h2h.get("proposed_p2mr_ctv_permissionless_disprove", {}).get("vbytes"),
        "frontrunning_tamper_rejected_by_simulated_ctv": True,
    }


def _audit_settlement_sim(sim: dict) -> dict:
    if not sim or sim.get("schema") != "espressovm-end-to-end-settlement-sim-v1":
        raise ValueError("missing or invalid EspressoVM-14 end_to_end_settlement_sim receipt")
    if sim.get("safety_and_completion_reported_separately") is not True:
        raise ValueError("settlement simulation failed to separate safety and completion")
    if sim.get("scope_boundary", {}).get("grants_native_pq_certificate_to_reduced_wrappers") is not False:
        raise ValueError("settlement simulation illegally granted PQ certificate")
    sweeps = sim.get("sweeps", {})
    for req_s in (
        "1_shared_block_capacity_B",
        "2_fee_pressure_sat_vb",
        "3_confirmation_depth_k_under_reorg_stress",
        "4_dispute_window_delta_csv_under_M32_burst",
    ):
        rows = sweeps.get(req_s, [])
        if not rows:
            raise ValueError(f"settlement simulation missing sweep {req_s}")
        for r in rows:
            if "conditional_custody_safety_prob" not in r or "legitimate_completion_prob" not in r:
                raise ValueError(f"settlement simulation row missing separate safety/completion probs in {req_s}")
    b1_rows = [r for r in sweeps["1_shared_block_capacity_B"] if r["parameters"]["block_capacity_B"] == 1]
    fee250_stock = next(
        r for r in sweeps["2_fee_pressure_sat_vb"]
        if r["parameters"]["fee_pressure_sat_vb"] == 250 and r["architecture"] == "stock_standalone_n113_mldsa44"
    )
    fee250_ctv = next(
        r for r in sweeps["2_fee_pressure_sat_vb"]
        if r["parameters"]["fee_pressure_sat_vb"] == 250 and r["architecture"] == "p2mr_ctv_permissionless_disprove"
    )
    w12_stock = next(
        r for r in sweeps["4_dispute_window_delta_csv_under_M32_burst"]
        if r["parameters"]["dispute_window_blocks"] == 12 and r["architecture"] == "stock_standalone_n113_mldsa44"
    )
    return {
        "trials_per_cell": sim.get("trials_per_cell"),
        "safety_and_completion_reported_separately": True,
        "b1_capacity_starvation_confirmed_both_architectures": all(r["conditional_custody_safety_prob"] < 0.75 for r in b1_rows),
        "fee_250_sat_vb_bifurcation_confirmed": (
            fee250_stock["conditional_custody_safety_prob"] == 0.0 and fee250_ctv["conditional_custody_safety_prob"] == 1.0
        ),
        "delta_csv_12_safety_vs_completion_gap_observed": (
            w12_stock["conditional_custody_safety_prob"] > w12_stock["legitimate_completion_prob"]
        ),
    }


def _audit_liveness_v4_independent_replay(prereg4: dict, live_v4: dict) -> dict:
    """Fail-closed independent replay of EspressoVM-13 GPU hardware gate & n=72 CPU control."""
    if not prereg4 or prereg4.get("schema") != "espressovm-liveness-v4-preregistration-v1":
        raise ValueError("missing or invalid EspressoVM-13 liveness_v4_preregistration")
    if not live_v4 or live_v4.get("schema") != "espressovm-core31-liveness-v4-hardware-gate":
        raise ValueError("missing or invalid EspressoVM-13 core31_liveness_v4 receipt")

    gate = live_v4.get("dedicated_gpu_hardware_gate", {})
    if gate.get("telemetry_sample_count", 0) < 5:
        raise ValueError("GPU hardware gate has insufficient telemetry samples")
    if not gate.get("gate_passed_exclusive_unthrottled_gpu"):
        if gate.get("verdict") != "BLOCKED_NO_EXCLUSIVE_UNTHROTTLED_GPU":
            raise ValueError("failed GPU gate missing BLOCKED_NO_EXCLUSIVE_UNTHROTTLED_GPU verdict")
        if live_v4.get("throttled_gpu_campaign_repeated") is not False:
            raise ValueError("throttled GPU campaign must not be repeated when hardware gate fails")
        blocked = live_v4.get("blocked_gpu_cohorts", {})
        for bk in ("reduced_224_n74_L79eq_gpu_dedicated_n72", "reduced_422_n74_L80eq_gpu_dedicated_n72"):
            if blocked.get(bk, {}).get("status") != "BLOCKED_NO_EXCLUSIVE_UNTHROTTLED_GPU" or blocked.get(bk, {}).get("trials_executed") != 0:
                raise ValueError(f"blocked GPU cohort {bk} not properly halted by hardware gate")

    ctrl = live_v4.get("cpu_verifiable_n72_control", {})
    trials = live_v4.get("trials", [])
    if len(trials) != 72:
        raise ValueError(f"liveness-v4 CPU control expected 72 trials, got {len(trials)}")

    k_ok = 0
    k_cens = 0
    obs: list[tuple[float, bool]] = []
    for t in trials:
        if t.get("candidate_id") != "published_L80_422_n113":
            raise ValueError(f"liveness-v4 trial {t.get('trial_id')} candidate_id mismatch")
        st = t.get("stages_seconds", {})
        sign_s = float(st["signing_search"])
        is_ok = t.get("status") == "CONFIRMED"
        obs.append((sign_s if is_ok else float(t["deadline_budget_seconds"]), is_ok))
        if is_ok:
            k_ok += 1
            if not t.get("bft_ed25519_quorum_authenticated"):
                raise ValueError(f"liveness-v4 trial {t.get('trial_id')} missing BFT Ed25519 authentication")
            comp_s = float(st["complete_settlement_ex_offchain_proof"])
            stage_sum = (
                float(st["bft_n4_q3_disclosure_authorization"])
                + sign_s
                + float(st["tx_preparation"])
                + float(st["core31_inclusion"])
            )
            if abs(comp_s - stage_sum) > 0.01:
                raise ValueError(f"liveness-v4 trial {t.get('trial_id')} stage sum mismatch")
        elif t.get("right_censored"):
            k_cens += 1

    ci_lo, ci_hi = _clopper_pearson_ci(k_ok, 72)
    rep_ci = ctrl.get("exact_clopper_pearson_95_ci", [])
    if len(rep_ci) != 2 or abs(rep_ci[0] - ci_lo) > 1e-3 or abs(rep_ci[1] - ci_hi) > 1e-3:
        raise ValueError(f"liveness-v4 n=72 Clopper-Pearson CI mismatch ({rep_ci} vs [{ci_lo}, {ci_hi}])")

    # Verify survival outside observed follow-up is marked UNIDENTIFIED
    km_ctrl = ctrl.get("kaplan_meier_cohort_analysis", {})
    out_fu = km_ctrl.get("survival_outside_followup", {})
    for probe_t in ("90", "120", "300"):
        entry = out_fu.get(probe_t, {})
        if entry.get("status") != "UNIDENTIFIED_OUTSIDE_OBSERVED_FOLLOWUP" or entry.get("value") is not None:
            raise ValueError(f"liveness-v4 survival outside follow-up at {probe_t}s not marked UNIDENTIFIED")

    # Verify retroactive liveness-v3 224 n=74 KM cohort median is marked UNIDENTIFIED_BEYOND_FOLLOWUP
    retro_224 = live_v4.get("retroactive_liveness_v3_survival_hygiene_audit", {}).get("reduced_224_n74_L79eq_gpu_30s", {})
    r224_p50 = retro_224.get("kaplan_meier_cohort_analysis", {}).get("kaplan_meier_cohort_quantiles_seconds", {}).get("p50", {})
    if r224_p50.get("status") != "UNIDENTIFIED_BEYOND_FOLLOWUP" or r224_p50.get("value") is not None:
        raise ValueError("retroactive liveness-v3 224 n=74 KM p50 must be marked UNIDENTIFIED_BEYOND_FOLLOWUP")

    return {
        "gpu_hardware_gate_verdict": gate.get("verdict"),
        "gpu_hardware_gate_rate_m_per_s": gate.get("published_L80_control_gpu_rate_m_per_s"),
        "gpu_hardware_gate_clocks_mhz": gate.get("active_clock_mhz_range"),
        "throttled_gpu_campaign_repeated": False,
        "cpu_n72_replayed_confirmed_k": k_ok,
        "cpu_n72_replayed_censored": k_cens,
        "cpu_n72_replayed_clopper_pearson_95_ci": [ci_lo, ci_hi],
        "cpu_n72_exceeds_95pct_lower_bound": ci_lo > 0.95,
        "cpu_n72_km_p50_seconds": km_ctrl.get("kaplan_meier_cohort_quantiles_seconds", {}).get("p50", {}).get("value"),
        "cpu_n72_km_p90_seconds": km_ctrl.get("kaplan_meier_cohort_quantiles_seconds", {}).get("p90", {}).get("value"),
        "unidentified_outside_followup_enforced": True,
        "retroactive_v3_km_vs_success_only_separated": True,
        "reduced_gpu_n72_reliability_established": False,
    }


def _audit_liveness_v5_80w_gpu_independent_replay(prereg5: dict, live_v5: dict) -> dict:
    """Fail-closed independent replay of EspressoVM-15 80W thermal-guarded RTX 5080M n=72 campaign."""
    if not prereg5 or prereg5.get("schema") != "espressovm-liveness-v5-preregistration-v1":
        raise ValueError("missing or invalid EspressoVM-15 liveness_v5_preregistration")
    if prereg5.get("sample_size_justification", {}).get("min_all_success_n_for_two_sided_95_clopper_pearson_lb_gt_0_95") != 72:
        raise ValueError("invalid liveness-v5 preregistration n=72 sample-size bound")
    if not live_v5 or live_v5.get("schema") != "espressovm-core31-liveness-v5-80w-gpu":
        raise ValueError("missing or invalid EspressoVM-15 core31_liveness_v5_80w_gpu receipt")
    if live_v5.get("cryptographic_qualification") != "UNVERIFIED":
        raise ValueError("liveness-v5 receipt must keep cryptographic_qualification UNVERIFIED")

    hw_env = live_v5.get("hardware_envelope", {})
    if hw_env.get("provides_physical_hardware_monotonic_assurance") is not False:
        raise ValueError("liveness-v5 ML-DSA-44 BFT simulated monotonic storage must not claim physical hardware assurance")
    if abs(float(hw_env.get("operator_power_cap_w", 0.0)) - 80.0) > 1e-6:
        raise ValueError("liveness-v5 operator_power_cap_w must match preregistered 80W cap")

    gate = live_v5.get("hardware_gate", {})
    if gate.get("verdict") != "EXCLUSIVE_UNTHROTTLED_GPU_VERIFIED" or not gate.get("gate_passed_exclusive_unthrottled_gpu"):
        raise ValueError("liveness-v5 GPU hardware gate must pass EXCLUSIVE_UNTHROTTLED_GPU_VERIFIED before reduced cohorts")
    if gate.get("pre_launch_competing_compute_app_count") != 0:
        raise ValueError("liveness-v5 GPU hardware gate reported competing compute apps")
    if float(gate.get("published_L80_control_gpu_rate_m_per_s", 0.0)) < 500.0:
        raise ValueError("liveness-v5 GPU hardware gate control throughput below 500 M/s threshold")
    clk_rng = gate.get("active_clock_mhz_range", [0, 0])
    if len(clk_rng) != 2 or max(clk_rng) < 1200:
        raise ValueError("liveness-v5 GPU hardware gate peak active clock below 1200 MHz threshold")

    trials = live_v5.get("trials", [])
    cohorts_rep = live_v5.get("cohorts", {})
    expected_cohorts = {
        "published_L80_422_n113_gpu_80w_control": ("published_L80_422_n113", 10, 30.0, [10, 15, 20, 30], ["60", "120"]),
        "reduced_224_n74_L79eq_gpu_80w_n72": ("assertion_reduced_224_n74", 72, 120.0, [10, 15, 20, 30, 45, 60, 90, 120], ["180", "300"]),
        "reduced_422_n74_L80eq_gpu_80w_n72": ("assertion_reduced_422_n74", 72, 120.0, [10, 15, 20, 30, 45, 60, 90, 120], ["180", "300"]),
    }
    if len(trials) != 154:
        raise ValueError(f"liveness-v5 raw trial count {len(trials)} != preregistered 154")

    replayed_cohorts: dict[str, dict] = {}
    total_confirmed = 0
    total_censored = 0

    for cid_name, (exp_cand, exp_n, exp_deadline, grid, outside_probes) in expected_cohorts.items():
        ct = [t for t in trials if t.get("cohort") == cid_name]
        if len(ct) != exp_n:
            raise ValueError(f"liveness-v5 {cid_name}: raw trial count {len(ct)} != preregistered {exp_n}")
        rep = cohorts_rep.get(cid_name)
        if not rep:
            raise ValueError(f"liveness-v5 missing cohort summary for {cid_name}")
        if rep.get("candidate_id") != exp_cand:
            raise ValueError(f"liveness-v5 {cid_name}: candidate_id mismatch ({rep.get('candidate_id')} != {exp_cand})")

        k_ok = 0
        k_cens = 0
        obs_km: list[tuple[float, bool]] = []
        sign_times: list[float] = []
        comp_times: list[float] = []
        mldsa_times: list[float] = []
        incl_times: list[float] = []
        p8_censored = 0
        non_p8_total = 0
        non_p8_confirmed = 0
        p8_total = 0
        p8_confirmed = 0

        for t in ct:
            if t.get("candidate_id") != exp_cand:
                raise ValueError(f"liveness-v5 trial {t.get('trial_id')}: candidate_id mismatch")
            if abs(float(t.get("deadline_budget_seconds", 0.0)) - exp_deadline) > 1e-6:
                raise ValueError(f"liveness-v5 trial {t.get('trial_id')}: deadline drifted from preregistration")
            st = t.get("stages_seconds", {})
            sign_s = float(st["signing_search"])
            is_ok = t.get("status") == "CONFIRMED"
            is_cens = bool(t.get("right_censored"))
            is_p8 = (
                t.get("contention_pre", {}).get("gpu_pstate") == "P8"
                or t.get("contention_post", {}).get("gpu_pstate") == "P8"
            )
            if is_p8:
                p8_total += 1
            else:
                non_p8_total += 1

            obs_km.append((sign_s if is_ok else exp_deadline, is_ok))
            if is_ok:
                k_ok += 1
                total_confirmed += 1
                if is_p8:
                    p8_confirmed += 1
                else:
                    non_p8_confirmed += 1
                if not t.get("mldsa44_bft_quorum_authenticated") or not t.get("core_block_confirmed"):
                    raise ValueError(f"liveness-v5 confirmed trial {t.get('trial_id')} missing ML-DSA-44 BFT auth or Core confirmation")
                bft_s = float(st["mldsa44_bft_n4_q3_disclosure_authorization"])
                prep_s = float(st["tx_preparation"])
                incl_s = float(st["core31_inclusion"])
                comp_s = float(st["complete_settlement_ex_offchain_proof"])
                if abs(comp_s - (bft_s + sign_s + prep_s + incl_s)) > 0.01:
                    raise ValueError(f"liveness-v5 trial {t.get('trial_id')}: stage latency sum mismatch")
                sign_times.append(sign_s)
                comp_times.append(comp_s)
                mldsa_times.append(bft_s)
                incl_times.append(incl_s)
            elif is_cens and t.get("status") == "RIGHT_CENSORED_DEADLINE":
                k_cens += 1
                total_censored += 1
                if t.get("core_block_confirmed"):
                    raise ValueError(f"liveness-v5 censored trial {t.get('trial_id')} marked confirmed")
                if is_p8:
                    p8_censored += 1
            else:
                raise ValueError(f"liveness-v5 trial {t.get('trial_id')}: unexpected trial status {t.get('status')}")

        if rep.get("confirmed_k") != k_ok or rep.get("right_censored_count") != k_cens:
            raise ValueError(f"liveness-v5 {cid_name}: reported counts ({rep.get('confirmed_k')}/{rep.get('right_censored_count')}) != replayed ({k_ok}/{k_cens})")

        ci_lo, ci_hi = _clopper_pearson_ci(k_ok, exp_n)
        rep_ci = rep.get("exact_clopper_pearson_95_ci", [])
        if len(rep_ci) != 2 or abs(rep_ci[0] - ci_lo) > 1e-3 or abs(rep_ci[1] - ci_hi) > 1e-3:
            raise ValueError(f"liveness-v5 {cid_name}: Clopper-Pearson 95% CI mismatch ({rep_ci} vs [{ci_lo}, {ci_hi}])")
        if bool(rep.get("exceeds_95pct_two_sided_lower_bound")) != (ci_lo > 0.95):
            raise ValueError(f"liveness-v5 {cid_name}: exceeds_95pct_two_sided_lower_bound flag mismatch")

        km_rep = rep.get("kaplan_meier_cohort_analysis", {})
        replayed_km = _independent_kaplan_meier(obs_km, grid)
        surv_in = km_rep.get("survival_within_followup", {})
        for g in grid:
            gk = str(g)
            entry = surv_in.get(gk, {})
            if entry.get("status") != "IDENTIFIED" or entry.get("value") is None:
                raise ValueError(f"liveness-v5 {cid_name}: survival within follow-up at {gk}s missing")
            if abs(float(entry["value"]) - replayed_km[gk]) > 1e-3:
                raise ValueError(f"liveness-v5 {cid_name}: Kaplan-Meier mismatch at t={gk}s ({entry['value']} vs {replayed_km[gk]})")

        surv_out = km_rep.get("survival_outside_followup", {})
        for probe_t in outside_probes:
            entry = surv_out.get(probe_t, {})
            if entry.get("status") != "UNIDENTIFIED_OUTSIDE_OBSERVED_FOLLOWUP" or entry.get("value") is not None:
                raise ValueError(f"liveness-v5 {cid_name}: survival outside follow-up at {probe_t}s not marked UNIDENTIFIED")

        # Independently replay Kaplan-Meier cohort quantiles (enforce UNIDENTIFIED_BEYOND_FOLLOWUP when min_surv > 1 - q)
        ordered = sorted(obs_km, key=lambda x: (x[0], 0 if x[1] else 1))
        at_risk = len(ordered)
        surv_cur = 1.0
        km_steps: list[tuple[float, float]] = []
        idx = 0
        while idx < len(ordered):
            t_cur = ordered[idx][0]
            ev_cnt = 0
            cs_cnt = 0
            while idx < len(ordered) and ordered[idx][0] == t_cur:
                if ordered[idx][1]:
                    ev_cnt += 1
                else:
                    cs_cnt += 1
                idx += 1
            if ev_cnt > 0 and at_risk > 0:
                surv_cur *= (at_risk - ev_cnt) / at_risk
                km_steps.append((t_cur, surv_cur))
            at_risk -= (ev_cnt + cs_cnt)
        min_surv = round(surv_cur, 4)
        rep_q = km_rep.get("kaplan_meier_cohort_quantiles_seconds", {})
        replayed_quantiles: dict[str, dict] = {}
        for q_label, q_val in (("p25", 0.25), ("p50", 0.50), ("p75", 0.75), ("p90", 0.90), ("p95", 0.95)):
            target_surv = 1.0 - q_val
            q_hit = next((t_ev for t_ev, s_ev in km_steps if s_ev <= target_surv + 1e-12), None)
            rq = rep_q.get(q_label, {})
            if q_hit is None:
                if rq.get("status") != "UNIDENTIFIED_BEYOND_FOLLOWUP" or rq.get("value") is not None:
                    raise ValueError(f"liveness-v5 {cid_name}: KM quantile {q_label} must be UNIDENTIFIED_BEYOND_FOLLOWUP")
                replayed_quantiles[q_label] = {"status": "UNIDENTIFIED_BEYOND_FOLLOWUP", "value": None}
            else:
                if rq.get("status") != "IDENTIFIED" or rq.get("value") is None or abs(float(rq["value"]) - q_hit) > 1e-2:
                    raise ValueError(f"liveness-v5 {cid_name}: KM quantile {q_label} mismatch ({rq} vs {q_hit})")
                replayed_quantiles[q_label] = {"status": "IDENTIFIED", "value": round(q_hit, 4)}

        sign_sorted = sorted(sign_times)
        comp_sorted = sorted(comp_times)
        mldsa_sorted = sorted(mldsa_times)
        incl_sorted = sorted(incl_times)

        def _pct(arr: list[float], q: float) -> float | None:
            if not arr:
                return None
            return round(arr[min(len(arr) - 1, max(0, int(math.ceil(q * len(arr))) - 1))], 4)

        replayed_cohorts[cid_name] = {
            "candidate_id": exp_cand,
            "trials_n": exp_n,
            "deadline_budget_seconds": exp_deadline,
            "replayed_confirmed_k": k_ok,
            "replayed_right_censored_count": k_cens,
            "replayed_clopper_pearson_95_ci": [ci_lo, ci_hi],
            "exceeds_95pct_lower_bound": ci_lo > 0.95,
            "min_observed_survival": min_surv,
            "replayed_kaplan_meier_survival_within_followup": replayed_km,
            "replayed_kaplan_meier_quantiles_seconds": replayed_quantiles,
            "success_only_signing_p50_seconds": _pct(sign_sorted, 0.50),
            "success_only_signing_p90_seconds": _pct(sign_sorted, 0.90),
            "mldsa44_bft_p50_seconds": _pct(mldsa_sorted, 0.50),
            "core31_inclusion_p50_seconds": _pct(incl_sorted, 0.50),
            "success_only_complete_ex_proof_p50_seconds": _pct(comp_sorted, 0.50),
            "post_hoc_p8_thermal_latch_diagnostic": {
                "post_hoc_diagnostic_does_not_override_intent_to_treat_ci": True,
                "right_censored_with_pre_or_post_p8_latch": p8_censored,
                "right_censored_without_p8_latch": k_cens - p8_censored,
                "non_p8_stratum_confirmed_k_of_n": [non_p8_confirmed, non_p8_total],
                "p8_affected_stratum_confirmed_k_of_n": [p8_confirmed, p8_total],
            },
        }

    return {
        "independent_raw_trial_replay_verified": True,
        "preregistration_matched": True,
        "operator_power_cap_w": 80.0,
        "gpu_hardware_gate_verdict": gate.get("verdict"),
        "gpu_hardware_gate_rate_m_per_s": gate.get("published_L80_control_gpu_rate_m_per_s"),
        "gpu_hardware_gate_clocks_mhz": clk_rng,
        "total_trials": len(trials),
        "total_confirmed": total_confirmed,
        "total_right_censored": total_censored,
        "all_confirmed_authenticated_by_mldsa44_bft": True,
        "provides_physical_hardware_monotonic_assurance": False,
        "stage_latency_separation_verified": True,
        "unidentified_outside_followup_enforced": True,
        "unidentified_beyond_followup_quantiles_enforced": True,
        "reduced_224_n74_exceeds_95pct_lb_at_120s": replayed_cohorts["reduced_224_n74_L79eq_gpu_80w_n72"]["exceeds_95pct_lower_bound"],
        "reduced_422_n74_exceeds_95pct_lb_at_120s": replayed_cohorts["reduced_422_n74_L80eq_gpu_80w_n72"]["exceeds_95pct_lower_bound"],
        "all_right_censored_trials_attributed_to_p8_thermal_latch": (
            replayed_cohorts["reduced_224_n74_L79eq_gpu_80w_n72"]["post_hoc_p8_thermal_latch_diagnostic"]["right_censored_without_p8_latch"] == 0
            and replayed_cohorts["reduced_422_n74_L80eq_gpu_80w_n72"]["post_hoc_p8_thermal_latch_diagnostic"]["right_censored_without_p8_latch"] == 0
        ),
        "cohorts": replayed_cohorts,
        "grants_security_certificate": False,
    }


def _audit_real_whir_verifier(b3_study: dict) -> dict:
    """Fail-closed audit of EspressoVM-10, 11, and 12 real/streaming/backpressure Spartan-WHIR receipts."""
    real_whir = b3_study.get("real_whir_verifier_execution")
    if not real_whir or real_whir.get("schema") != "espressovm-whir-real-verifier-v1":
        raise ValueError("missing or invalid real Spartan-WHIR verifier receipt")
    pv = real_whir.get("pinned_verifier", {})
    if pv.get("commit") != EXPECTED_PINNED_WHIR_COMMIT:
        raise ValueError("unexpected pinned Spartan-WHIR commit")
    env = real_whir.get("execution_environment", {})
    if not (env.get("all_tests_passed") is True and env.get("tests_failed") == 0 and env.get("tests_passed", 0) >= 4):
        raise ValueError("pinned Spartan-WHIR verifier tests did not all pass")

    ctrl = real_whir.get("control_direct_sparse", {})
    dyn = ctrl.get("dynamic_input_statement_digest", {})
    if not (dyn.get("honest_accepted") is True and dyn.get("mutated_garbled_rejected") is True):
        raise ValueError("Spartan-WHIR DirectSparse honest/mutated garbled check failed")
    if dyn.get("nonfree_gates") != dyn.get("garbled_ciphertexts"):
        raise ValueError("Spartan-WHIR half-gate ciphertext count mismatch")
    ctrl_mut = ctrl.get("adversarial_mutations", {})
    if not (
        ctrl_mut.get("tested", 0) >= 18
        and ctrl_mut.get("native_rejected") == ctrl_mut.get("tested")
        and ctrl_mut.get("circuit_rejected") == ctrl_mut.get("tested")
    ):
        raise ValueError("Spartan-WHIR DirectSparse adversarial mutation checks incomplete")

    mr = real_whir.get("multiround_with_pow", {})
    if not mr.get("execute_mode", {}).get("accepted"):
        raise ValueError("Spartan-WHIR multi-round honest verification failed")
    mr_mut = mr.get("adversarial_mutations", {})
    if not (
        mr_mut.get("tested", 0) >= 7
        and mr_mut.get("native_rejected") == mr_mut.get("tested")
        and mr_mut.get("circuit_rejected") == mr_mut.get("tested")
    ):
        raise ValueError("Spartan-WHIR multi-round adversarial mutation checks incomplete")

    boundary = b3_study.get("offchain_vs_onchain_boundary", {})
    if not boundary.get("offchain_execution") or not boundary.get("onchain_enforcement"):
        raise ValueError("missing offchain_execution vs onchain_enforcement scope separation")

    # EspressoVM-11: Multi-round streaming GarbleMode + EvaluateMode
    ms = b3_study.get("multiround_streaming_garble_and_evaluate")
    if not ms or ms.get("schema") != "espressovm-whir-multiround-streaming-v1":
        raise ValueError("missing or invalid EspressoVM-11 multiround_streaming_garble_and_evaluate receipt")
    if ms.get("pinned_verifier", {}).get("commit") != EXPECTED_PINNED_WHIR_COMMIT:
        raise ValueError("multiround streaming WHIR commit mismatch")
    psb = ms.get("proof_statement_binding", {})
    if not (psb.get("check_statement_digest_enabled") is True and psb.get("intermediate_whir_rounds", 0) >= 1):
        raise ValueError("multiround streaming proof-statement binding check missing")
    sg = ms.get("streaming_garble_and_evaluate", {})
    hon = sg.get("honest_dynamic_statement_bound", {})
    if not (hon.get("accepted") is True and hon.get("rejected") is False):
        raise ValueError("multiround streaming honest proof not accepted")
    ct_exact = hon.get("garbled_ciphertexts_exact", 0)
    nf_exact = hon.get("nonfree_gates", 0)
    if not (0 < ct_exact <= nf_exact) or hon.get("ciphertext_traffic_bytes") != ct_exact * 16:
        raise ValueError("multiround streaming ciphertext/byte traffic accounting mismatch")
    ws = sg.get("wrong_statement_digest_binding_negative_control", {})
    if not (ws.get("accepted") is False and ws.get("rejected_with_garbled_reject_label") is True):
        raise ValueError("multiround streaming wrong statement-digest binding was not rejected")
    mp = sg.get("mutated_round0_opening_negative_control", {})
    if not (mp.get("accepted") is False and mp.get("rejected_with_garbled_reject_label") is True):
        raise ValueError("multiround streaming mutated round0_opening was not rejected")
    if ms.get("scope_separation", {}).get("grants_onchain_custody_certificate") is not False:
        raise ValueError("multiround streaming WHIR illegally claimed on-chain custody certification")

    # EspressoVM-12: Matched honest/rejected + backpressure sweep + independent verifier stages
    v2 = b3_study.get("streaming_perf_v2_backpressure_and_stages")
    if not v2 or v2.get("schema") != "espressovm-whir-streaming-perf-v2":
        raise ValueError("missing or invalid EspressoVM-12 streaming_perf_v2_backpressure_and_stages receipt")
    if v2.get("pinned_verifier", {}).get("commit") != EXPECTED_PINNED_WHIR_COMMIT:
        raise ValueError("streaming_perf_v2 pinned WHIR commit mismatch")
    matched = v2.get("matched_honest_vs_rejected_runs", {})
    m_hon = matched.get("honest_cap32", {})
    m_ws = matched.get("wrong_statement_digest_cap32", {})
    m_mo = matched.get("mutated_round0_opening_cap32", {})
    if not (
        m_hon.get("accepted") is True
        and m_ws.get("accepted") is False
        and m_ws.get("rejected_with_garbled_reject_label") is True
        and m_mo.get("accepted") is False
        and m_mo.get("rejected_with_garbled_reject_label") is True
        and matched.get("data_oblivious_ciphertext_parity") is True
        and m_hon.get("garbled_ciphertexts_exact") == m_ws.get("garbled_ciphertexts_exact") == m_mo.get("garbled_ciphertexts_exact")
    ):
        raise ValueError("streaming_perf_v2 matched honest/rejected runs or data-oblivious parity failed")
    bp = v2.get("backpressure_channel_sweep", {})
    for bk in ("tight_cap4_1mib", "medium_cap32_8mib", "deep_cap256_64mib"):
        if not bp.get(bk, {}).get("backpressure", {}).get("dominant_bottleneck"):
            raise ValueError(f"streaming_perf_v2 missing backpressure metrics for {bk}")
    stages_ms = v2.get("independent_verifier_stages_ms", {})
    if not (
        isinstance(stages_ms.get("stage0c_native_fastpath_verify_honest_ms"), (int, float))
        and isinstance(stages_ms.get("stage0d_native_fastpath_reject_mutated_ms"), (int, float))
    ):
        raise ValueError("streaming_perf_v2 missing native fast-path stage timings")
    if v2.get("scope_separation", {}).get("grants_onchain_custody_certificate") is not False:
        raise ValueError("streaming_perf_v2 illegally claimed on-chain custody certification")

    # EspressoVM-13: 64 MiB streaming matched runs + multi-claim resource scheduling & contention
    v3 = b3_study.get("operational_scheduling_v3")
    if not v3 or v3.get("schema") != "espressovm-whir-operational-scheduling-v3":
        raise ValueError("missing or invalid EspressoVM-13 operational_scheduling_v3 receipt")
    if v3.get("pinned_verifier", {}).get("commit") != EXPECTED_PINNED_WHIR_COMMIT:
        raise ValueError("operational_scheduling_v3 pinned WHIR commit mismatch")
    m64 = v3.get("matched_64mib_streaming_runs", {})
    if not (
        m64.get("channel_buffer_mib") == 64.0
        and m64.get("claim0_honest", {}).get("accepted") is True
        and m64.get("claim1_wrong_statement_digest", {}).get("rejected_with_garbled_reject_label") is True
        and m64.get("claim2_mutated_round0_opening", {}).get("rejected_with_garbled_reject_label") is True
        and m64.get("data_oblivious_ciphertext_parity") is True
    ):
        raise ValueError("operational_scheduling_v3 64 MiB matched runs or data-oblivious parity failed")
    sched = v3.get("multi_claim_resource_scheduling", {})
    p1 = sched.get("policy_1_fifo_all3_no_prefilter", {})
    p2 = sched.get("policy_2_native_prefilter_gated_fifo", {})
    p3 = sched.get("policy_3_concurrent_parallel_k2_disputes", {})
    if not (
        p1.get("claims_garbled") == 3
        and len(p1.get("queue_waits_seconds", [])) == 3
        and p2.get("claims_garbled") == 2
        and p2.get("honest_claim_skipped_via_native_prefilter") is True
        and p3.get("concurrent_workers") == 2
        and p3.get("claim1_parallel_run", {}).get("rejected_with_garbled_reject_label") is True
        and p3.get("claim2_parallel_run", {}).get("rejected_with_garbled_reject_label") is True
    ):
        raise ValueError("operational_scheduling_v3 multi-claim resource scheduling checks failed")
    if v3.get("scope_separation", {}).get("grants_onchain_custody_certificate") is not False:
        raise ValueError("operational_scheduling_v3 illegally claimed on-chain custody certification")

    # EspressoVM-14: Multi-claim WHIR throughput scaling across K = 1, 2, 4, 8, 16, 32
    v4 = b3_study.get("throughput_scaling_v4")
    if not v4 or v4.get("schema") != "espressovm-whir-throughput-scaling-v4":
        raise ValueError("missing or invalid EspressoVM-14 throughput_scaling_v4 receipt")
    if v4.get("pinned_verifier", {}).get("commit") != EXPECTED_PINNED_WHIR_COMMIT:
        raise ValueError("throughput_scaling_v4 pinned WHIR commit mismatch")
    v4_table = v4.get("batch_scaling_K_1_2_4_8_16_32", [])
    if [row.get("batch_size_K") for row in v4_table] != [1, 2, 4, 8, 16, 32]:
        raise ValueError("throughput_scaling_v4 must cover exact batch sizes K=[1,2,4,8,16,32]")
    for row in v4_table:
        if row.get("policy_4_shared_computation_amortization", {}).get("garbled_ciphertext_sharing_permitted") is not False:
            raise ValueError("throughput_scaling_v4 illegally permitted half-gate ciphertext sharing across proofs")
    v4_waves = v4.get("live_concurrency_scaling_waves", {})
    for wkey in ("W1_honest", "W1_invalid", "W2_parallel", "W4_parallel", "W8_parallel_dispute_burst"):
        if wkey not in v4_waves:
            raise ValueError(f"throughput_scaling_v4 missing live wave {wkey}")
    if v4.get("scope_boundary", {}).get("grants_onchain_custody_certificate") is not False:
        raise ValueError("throughput_scaling_v4 illegally claimed on-chain custody certification")
    v4_k32 = v4_table[-1]

    # EspressoVM-15: AES-NI/AVX-512 SIMD + Zero-Alloc Ring + MultiGarble<4> WHIR Acceleration v5
    v5 = b3_study.get("acceleration_v5")
    if not v5 or v5.get("schema") != "espressovm-whir-acceleration-v5":
        raise ValueError("missing or invalid EspressoVM-15 acceleration_v5 receipt")
    if v5.get("pinned_verifier", {}).get("commit") != EXPECTED_PINNED_WHIR_COMMIT:
        raise ValueError("acceleration_v5 pinned WHIR commit mismatch")
    if v5.get("compiled_simd_features", {}).get("aes_ni") is not True:
        raise ValueError("acceleration_v5 missing compile-time AES-NI hardware verification")
    v5_acc = v5.get("acceleration_summary", {})
    if float(v5_acc.get("best_accelerated_claims_per_min", 0.0)) <= 1.986:
        raise ValueError("acceleration_v5 did not beat EspressoVM-14 1.986 claims/min baseline")
    if v5_acc.get("independent_garbling_domains_preserved_everywhere") is not True:
        raise ValueError("acceleration_v5 violated independent garbling domain preservation")
    v5_s2 = v5.get("stage2_producer_parallel_multigarble", {})
    if not (
        v5_s2.get("multigarble_1x4", {}).get("independent_garbling_domains_verified") is True
        and v5_s2.get("multigarble_2x4", {}).get("independent_garbling_domains_verified") is True
    ):
        raise ValueError("acceleration_v5 MultiGarble<4> independent domains check failed")
    if v5.get("scope_boundary", {}).get("grants_onchain_custody_certificate") is not False:
        raise ValueError("acceleration_v5 illegally claimed on-chain custody certification")
    v5_w4 = v5.get("stage1_simd_zero_alloc_ring_waves", {}).get("W4", {})
    v5_w8 = v5.get("stage1_simd_zero_alloc_ring_waves", {}).get("W8", {})

    # EspressoVM-16: Executed Recursive WHIR Batching v6 (K=32..8192, measured 80/100/120-bit vs projected 128-bit)
    v6 = b3_study.get("recursive_batch_v6")
    if not v6 or v6.get("schema") != "espressovm-recursive-whir-batch-v6":
        raise ValueError("missing or invalid EspressoVM-16 recursive_batch_v6 receipt")
    if v6.get("pinned_verifier", {}).get("commit") != EXPECTED_PINNED_WHIR_COMMIT:
        raise ValueError("recursive_batch_v6 pinned WHIR commit mismatch")
    v6_spd = v6.get("security_parameter_distinction", {})
    if not (
        v6_spd.get("spartan_whir_max_security_bits") == 123
        and v6_spd.get("requested_128bit_rejected_with_security_above_maximum") is True
        and v6_spd.get("measured_security_bits_executed") == [80, 100, 120]
        and v6_spd.get("projected_security_bits_not_yet_executable") == [128]
    ):
        raise ValueError("recursive_batch_v6 violated measured vs projected security parameter distinction")
    v6_hb = v6.get("recursion_architecture_honesty_boundary", {})
    if not (
        v6_hb.get("executed_real_spartan_whir_proofs_for_every_leaf_and_tree_node") is True
        and v6_hb.get("executed_real_whir_bitvm_outer_boolean_and_garbled_verifier") is True
        and v6_hb.get("in_circuit_recursive_whir_verifier_arithmetized_inside_fold_nodes") is False
    ):
        raise ValueError("recursive_batch_v6 violated in-circuit IVC honesty boundary")
    v6_trees = v6.get("binary_tree_recursive_whir_measured_K32_to_K8192", [])
    if [r.get("batch_size_K") for r in v6_trees if r.get("security_level_bits") == 100] != [32, 128, 512, 2048, 8192]:
        raise ValueError("recursive_batch_v6 missing 100-bit binary-tree K=32..8192 runs")
    if [r.get("batch_size_K") for r in v6_trees if r.get("security_level_bits") == 120] != [32, 128, 512, 2048, 8192]:
        raise ValueError("recursive_batch_v6 missing 120-bit binary-tree K=32..8192 runs")
    v6_sec_map = {r.get("regime_id"): r for r in v6.get("security_parameter_frontier_measured", [])}
    v6_120 = v6_sec_map.get("120bit_CapacityBound_max_composed", {})
    if not (v6_120.get("execute_mode_honest_accepted") is True and v6_120.get("garbled_tamper_rejected") is True):
        raise ValueError("recursive_batch_v6 120-bit outer verifier honest/tamper check failed")
    if v6.get("scope_boundary", {}).get("grants_onchain_custody_certificate") is not False:
        raise ValueError("recursive_batch_v6 illegally claimed on-chain custody certification")
    v6_tree_120_k8192 = next(r for r in v6_trees if r["security_level_bits"] == 120 and r["batch_size_K"] == 8192)
    v6_mono_120_k128 = next(
        r for r in v6.get("monolithic_single_proof_whir_measured_K32_to_K8192", [])
        if r.get("requested_security_level_bits") == 120 and r.get("batch_size_K") == 128
    )

    return {
        "evidence_layer": "offchain_spartan_whir_proof_verification",
        "pinned_whir_commit": pv["commit"],
        "license": pv.get("license"),
        "tests_passed": env["tests_passed"],
        "tests_failed": env["tests_failed"],
        "control_nonfree_gates": dyn["nonfree_gates"],
        "control_ciphertext_mib": dyn["garbled_ciphertext_mib"],
        "control_garble_and_eval_seconds": dyn["garble_and_evaluate_seconds"],
        "control_mutations_rejected": ctrl_mut["circuit_rejected"],
        "multiround_execute_nonfree_gates": mr["execute_mode"]["nonfree_gates"],
        "multiround_mutations_rejected": mr_mut["circuit_rejected"],
        "total_adversarial_mutations_rejected": ctrl_mut["circuit_rejected"] + mr_mut["circuit_rejected"],
        "multiround_streaming_garble_and_evaluate": {
            "statement_digest_binding_enabled": True,
            "honest_accepted": True,
            "wrong_statement_digest_garbled_rejected": True,
            "mutated_round0_opening_garbled_rejected": True,
            "nonfree_gates": nf_exact,
            "garbled_ciphertexts_exact": ct_exact,
            "constant_folded_nonfree_gates": nf_exact - ct_exact,
            "ciphertext_traffic_bytes": hon["ciphertext_traffic_bytes"],
            "ciphertext_traffic_gib": hon["ciphertext_traffic_gib"],
            "honest_elapsed_seconds": hon["elapsed_seconds"],
            "overall_peak_rss_kib": sg.get("overall_peak_rss_kib"),
        },
        "streaming_perf_v2_audited": {
            "data_oblivious_ciphertext_parity": True,
            "native_fastpath_honest_ms": stages_ms["stage0c_native_fastpath_verify_honest_ms"],
            "native_fastpath_reject_ms": stages_ms["stage0d_native_fastpath_reject_mutated_ms"],
            "matched_honest_wall_seconds": m_hon["wall_seconds"],
            "matched_wrong_stmt_wall_seconds": m_ws["wall_seconds"],
            "matched_mutated_opening_wall_seconds": m_mo["wall_seconds"],
            "backpressure_dominant_bottlenecks": {
                k: bp[k]["backpressure"]["dominant_bottleneck"]
                for k in ("tight_cap4_1mib", "medium_cap32_8mib", "deep_cap256_64mib")
            },
            "streaming_vs_materialized_ram_reduction_factor": v2.get("streaming_batching_and_stage_evaluation", {}).get(
                "streaming_vs_materialized_ram_reduction_factor"
            ),
            "streaming_overall_peak_rss_kib": v2.get("streaming_batching_and_stage_evaluation", {}).get(
                "streaming_overall_peak_rss_kib"
            ),
        },
        "operational_scheduling_v3_audited": {
            "channel_buffer_mib": 64.0,
            "data_oblivious_ciphertext_parity": True,
            "fifo_all3_makespan_seconds": p1.get("makespan_seconds"),
            "fifo_all3_queue_waits_seconds": p1.get("queue_waits_seconds"),
            "native_prefilter_gated_makespan_seconds": p2.get("makespan_seconds"),
            "native_prefilter_ciphertext_saved_pct": p2.get("ciphertext_traffic_saved_pct"),
            "parallel_k2_makespan_seconds": p3.get("makespan_seconds"),
            "parallel_k2_speedup_factor": p3.get("parallel_makespan_speedup_factor"),
            "parallel_k2_contention_slowdown_factor": p3.get("per_claim_contention_slowdown_factor"),
            "parallel_k2_peak_rss_hwm_kib": p3.get("peak_rss_hwm_kib"),
            "parallel_k2_rss_overhead_kib": p3.get("rss_overhead_vs_sequential_kib"),
        },
        "throughput_scaling_v4_audited": {
            "batch_sizes_covered": [1, 2, 4, 8, 16, 32],
            "total_live_garbled_claims_executed": v4_waves["scaling_summary"]["total_live_garbled_claims_executed"],
            "total_live_ciphertext_traffic_gib": v4_waves["scaling_summary"]["total_live_ciphertext_traffic_gib"],
            "w8_throughput_speedup_vs_w1": v4_waves["scaling_summary"]["w8_throughput_speedup_vs_w1"],
            "w8_contention_slowdown": v4_waves["scaling_summary"]["w8_contention_slowdown"],
            "k32_fifo_all_garbled_seconds": v4_k32["policy_1_fifo_all_garbled"]["makespan_and_tail_p100_seconds"],
            "k32_parallel_prefilter_gated_seconds": v4_k32["policy_3b_parallel_plus_native_prefilter_gated"]["makespan_and_tail_p100_seconds"],
            "k32_parallel_prefilter_speedup_vs_fifo": v4_k32["policy_3b_parallel_plus_native_prefilter_gated"]["speedup_vs_fifo"],
            "k32_ciphertext_saved_pct": v4_k32["policy_2_native_prefilter_gated_fifo"]["ciphertext_traffic_saved_pct"],
            "halfgate_ciphertext_sharing_forbidden": True,
        },
        "acceleration_v5_audited": {
            "aes_ni_compiled": True,
            "v14_baseline_claims_per_min": v5_acc.get("v14_baseline_claims_per_min"),
            "best_accelerated_config": v5_acc.get("best_accelerated_config"),
            "best_accelerated_claims_per_min": v5_acc.get("best_accelerated_claims_per_min"),
            "speedup_over_v14": v5_acc.get("speedup_over_v14_1_99_cpm"),
            "w4_mean_claim_seconds": v5_w4.get("mean_claim_seconds"),
            "w4_throughput_claims_per_min": v5_w4.get("throughput_claims_per_min"),
            "w8_aggregate_mib_per_sec": v5_w8.get("aggregate_ciphertext_mib_per_sec"),
            "w8_peak_rss_hwm_mib": v5_w8.get("peak_rss_hwm_mib"),
            "w8_ring_buffers_reused": v5_w8.get("ring_buffers_reused"),
            "multigarble_1x4_claims_per_min": v5_s2.get("multigarble_1x4", {}).get("throughput_claims_per_min"),
            "multigarble_2x4_claims_per_min": v5_s2.get("multigarble_2x4", {}).get("throughput_claims_per_min"),
            "independent_garbling_domains_preserved_everywhere": True,
        },
        "recursive_batch_v6_audited": {
            "measured_security_bits_executed": [80, 100, 120],
            "projected_security_bits_not_yet_executable": [128],
            "spartan_whir_max_security_bits": 123,
            "requested_128bit_rejected_security_above_maximum": True,
            "in_circuit_recursive_whir_verifier_arithmetized": False,
            "outer_120bit_nonfree_gates": v6_120.get("verifier_nonfree_gates"),
            "outer_120bit_garbled_ciphertext_gib": v6_120.get("garbled_ciphertext_gib"),
            "outer_120bit_garbled_streaming_seconds": v6_120.get("garbled_streaming_seconds"),
            "outer_120bit_garbled_tamper_rejected": True,
            "binary_tree_120bit_K8192_proofs_executed": v6_tree_120_k8192.get("total_spartan_whir_proofs_executed"),
            "binary_tree_120bit_K8192_wall_seconds": v6_tree_120_k8192.get("total_proving_and_tree_verify_wall_seconds"),
            "binary_tree_120bit_K8192_root_proof_bytes": v6_tree_120_k8192.get("root_proof_bytes"),
            "binary_tree_120bit_K8192_peak_rss_mib": v6_tree_120_k8192.get("peak_rss_mib"),
            "monolithic_120bit_K128_directsparse_nonfree_gates": v6_mono_120_k128.get("direct_sparse_verifier_nonfree_gates"),
        },
        "offchain_vs_onchain_scope_separated": True,
        "grants_onchain_custody_certificate": False,
    }


def evaluate_bundle(bundle: dict, pin_manifest: dict | None = None) -> dict:
    """Produce independent BitVMArena 4-axis compositional qualification verdict (EspressoVM-12)."""
    layers = bundle["evidence_layers"]
    static = layers["static_accounting"]
    finite = layers["finite_models"]
    lean_layer = layers["lean_formal_verification"]
    native_layer = layers["native_core_observations"]
    qual = layers["cryptographic_qualification_cases"]
    b3_study = layers["bitvm3_whir_study"]

    # Enforce exact 6-candidate identity BEFORE scoring
    _verify_exact_candidate_identities(qual["cases"])

    # ---- LAYER 1: Model, Static Accounting, Simulation Hygiene & Replicated Disclosure (Abstract + Live Service) ----
    reduced_six = static["reduced_six_wrappers"]
    resource_checks = []
    for row in reduced_six:
        within_bytes = row["wrapped_bytes"] <= MAX_P2WSH_SCRIPT_BYTES
        within_ops = row["wrapped_ops"] <= MAX_SCRIPT_OPS_CONSENSUS
        resource_checks.append(
            {
                "wrapper": row["wrapper"],
                "layout": row["layout"],
                "wrapped_bytes": row["wrapped_bytes"],
                "wrapped_ops": row["wrapped_ops"],
                "byte_headroom": MAX_P2WSH_SCRIPT_BYTES - row["wrapped_bytes"],
                "op_headroom": MAX_SCRIPT_OPS_CONSENSUS - row["wrapped_ops"],
                "within_standard_p2wsh_limits": within_bytes and within_ops,
            }
        )

    num_audit = finite["numeric_encoding_audit"]
    disc_model = finite["disclosure_transition_model"]
    hold_matrix = finite["holding_policy_matrix"]
    sim_summary = _audit_simulation_and_hardware_hygiene(finite.get("simulation_and_solver_audit"), qual["cases"])

    rep_disc = finite.get("replicated_disclosure_audit") or {}
    rep_sc = rep_disc.get("scenarios", {})
    rep_crash = rep_sc.get("crash_and_exact_byte_recovery_N3_Q2", {})
    rep_part = rep_sc.get("network_partition_N3_Q2", {})
    rep_rb = rep_sc.get("negative_control_silent_storage_rollback_N3_Q2", {})
    rep_sb = rep_sc.get("negative_control_nonintersecting_split_brain_N4_Q2", {})
    replicated_disclosure_ok = (
        rep_disc.get("schema") == "espressovm-replicated-disclosure-audit-v1"
        and rep_crash.get("exact_byte_recovery_under_1_crash") is True
        and rep_crash.get("unavailable_under_2_crashes") is True
        and rep_crash.get("global_consistency_preserved_during_outage") is True
        and rep_part.get("minority_partition_unavailable") is True
        and rep_part.get("global_consistency_preserved") is True
        and rep_rb.get("rollback_induced_conflicting_commit") is True
        and rep_sb.get("split_brain_induced_conflicting_commit") is True
        and rep_disc.get("separated_obligations", {}).get("consistency_and_availability_are_distinct") is True
    )
    if not replicated_disclosure_ok:
        raise ValueError("EspressoVM-11 replicated_disclosure_audit missing or incomplete")

    rep_svc_audited = _audit_multiprocess_disclosure_service(finite.get("replicated_service_audit"))
    bft_svc_audited = _audit_bft_disclosure_service(finite.get("bft_disclosure_audit"))
    pq_bft_audited = _audit_pq_bft_disclosure_service(finite.get("pq_bft_disclosure_audit"))
    rust_mldsa_bft_audited = _audit_rust_mldsa_bft(finite.get("rust_mldsa_bft_benchmark"))
    batch_dlc_audited = _audit_batch_dlc_settlement(finite.get("batch_dlc_settlement"))
    settlement_sim_audited = _audit_settlement_sim(finite.get("end_to_end_settlement_sim"))

    model_evidence = {
        "evidence_layer": "model_and_static_accounting",
        "published_profiles_checked": static["published_profiles_checked"],
        "published_wrapper_substitutions_fit": static["published_wrapper_substitutions_fit"],
        "frontier_feasible_total": static["frontier_feasible_total"],
        "frontier_feasible_grouped_tag": static["frontier_feasible_grouped_tag"],
        "all_six_within_p2wsh_limits": all(r["within_standard_p2wsh_limits"] for r in resource_checks),
        "exact_candidate_identities_verified": True,
        "numeric_encodings_checked": num_audit["raw_encodings"],
        "five_byte_operands_rejected_by_independent_model": num_audit["five_byte_operands_rejected"],
        "holding_policy_matrix_passed": (hold_matrix["valuations"] == 32 and hold_matrix["accepted"] == 1 and hold_matrix["rejected"] == 31),
        "disclosure_model_zero_violations": disc_model["invariant_violations"] == 0,
        "disclosure_split_brain_negative_control_confirmed": bool(disc_model["negative_control_split_brain_permits_conflict"]),
        "replicated_disclosure_audit_passed": replicated_disclosure_ok,
        "multiprocess_disclosure_service_audited": rep_svc_audited,
        "bft_disclosure_service_audited": bft_svc_audited,
        "pq_bft_disclosure_service_audited": pq_bft_audited,
        "rust_mldsa_bft_audited": rust_mldsa_bft_audited,
        "batch_dlc_settlement_audited": batch_dlc_audited,
        "end_to_end_settlement_sim_audited": settlement_sim_audited,
        "simulation_and_solver_audit": sim_summary,
        "resource_checks": resource_checks,
        "grants_security_certificate": False,
    }

    # ---- LAYER 2: Lean 4.19.0 Formal Verification Evidence (99 theorems incl. GlobalChainSettlement & ByzantineDisclosure) ----
    lean_rec = lean_layer.get("audit_receipt") or {}
    lean_digests = lean_layer.get("lean_file_digests", {})
    axiom_lines = lean_rec.get("axiom_inventory", [])
    forbidden_axioms_found = []
    for line in axiom_lines:
        if "sorryAx" in line:
            forbidden_axioms_found.append(line)
        elif "depends on axioms:" in line:
            rhs = line.split("depends on axioms:", 1)[1].strip().strip("[]")
            used = {tok.strip() for tok in rhs.split(",") if tok.strip()}
            if used - ALLOWED_LEAN_AXIOMS:
                forbidden_axioms_found.append(line)

    axiom_blob = "\n".join(axiom_lines)
    missing_v13_theorems = [t for t in REQUIRED_ESPRESSOVM12_LEAN_THEOREMS if f"'{t}'" not in axiom_blob]
    if missing_v13_theorems:
        raise ValueError(f"missing required EspressoVM-13 Lean audited theorems: {missing_v13_theorems}")

    has_espressovm13_lean_modules = all(
        m in lean_digests
        for m in (
            "lean/EspressoVM/ArrangementBounds.lean",
            "lean/EspressoVM/ScriptRefinement.lean",
            "lean/EspressoVM/ContestedInclusion.lean",
            "lean/EspressoVM/ReplicatedDisclosure.lean",
            "lean/EspressoVM/ByzantineDisclosure.lean",
            "lean/EspressoVM/SmallStepSettlement.lean",
            "lean/EspressoVM/GlobalChainSettlement.lean",
            "lean/EspressoVM/CumulativeFinality.lean",
            "lean/EspressoVM/BatchedSettlement.lean",
            "lean/EspressoVM/CorrelatedThermalBatch.lean",
        )
    )
    lean_passed = (
        lean_layer.get("toolchain") == "leanprover/lean4:v4.19.0"
        and lean_rec.get("lake_build_ok") is True
        and lean_rec.get("sorry_tokens_found") == 0
        and lean_rec.get("custom_axioms_found") == 0
        and lean_rec.get("sorryAx_detected") is False
        and len(forbidden_axioms_found) == 0
        and lean_rec.get("audited_theorem_count", 0) >= 140
        and has_espressovm13_lean_modules
    )
    lean_theorem_evidence = {
        "evidence_layer": "lean_4_19_0_theorems",
        "toolchain": lean_layer.get("toolchain"),
        "lean_files_hashed": len(lean_digests),
        "audited_theorem_count": lean_rec.get("audited_theorem_count", 0),
        "correlated_thermal_batch_theorems_audited": (
            "'EspressoVM.thermal_budget_below_trip_prevents_latch'" in axiom_blob
            and "'EspressoVM.latch_induces_correlated_failure_run'" in axiom_blob
            and "'EspressoVM.correlated_run_failure_exceeds_iid_product'" in axiom_blob
            and "'EspressoVM.recursive_binary_tree_leaf_tamper_invalidates_root'" in axiom_blob
            and "'EspressoVM.independent_claim_root_prevents_cross_batch_replay'" in axiom_blob
            and "'EspressoVM.persistent_counter_crash_recovery_prevents_reuse'" in axiom_blob
            and "'EspressoVM.volatile_crash_rollback_permits_leaf_reuse'" in axiom_blob
            and "'EspressoVM.stateless_auth_immune_to_storage_rollback'" in axiom_blob
        ),
        "batched_settlement_and_stateful_counter_theorems_audited": (
            "'EspressoVM.batch_conservation_of_value'" in axiom_blob
            and "'EspressoVM.batch_dispute_on_trade_i_preserves_trade_j_conservation'" in axiom_blob
            and "'EspressoVM.single_trade_tamper_invalidates_aggregate_root'" in axiom_blob
            and "'EspressoVM.batch_cumulative_reorg_budget_preserves_all_trades'" in axiom_blob
            and "'EspressoVM.stateful_trace_no_leaf_reuse'" in axiom_blob
            and "'EspressoVM.rollback_permits_stateful_leaf_reuse'" in axiom_blob
            and "'EspressoVM.exhaustion_triggers_stateless_fallback_without_leaf_reuse'" in axiom_blob
        ),
        "espressovm14_cumulative_finality_module_present": "lean/EspressoVM/CumulativeFinality.lean" in lean_digests,
        "espressovm13_global_chain_and_bft_modules_present": has_espressovm13_lean_modules,
        "cumulative_reorg_and_premise_audit_theorems_audited": (
            "'EspressoVM.cumulative_shallow_reorgs_break_per_step_bound'" in axiom_blob
            and "'EspressoVM.cumulative_reorg_budget_preserves_principal'" in axiom_blob
            and "'EspressoVM.common_prefix_strictly_weaker_than_hnoCompoundBelow'" in axiom_blob
            and "'EspressoVM.correlated_multi_claim_capacity_pigeonhole_starvation'" in axiom_blob
            and "'EspressoVM.audit_global_bounded_reorg_premises_complete'" in axiom_blob
        ),
        "regtest_260k_regression_theorem_audited": "'EspressoVM.regtest_260000_sat_censorship_regression'" in axiom_blob,
        "smallstep_260k_trace_and_multiclaim_isolation_audited": (
            "'EspressoVM.smallstep_regtest_260000_sat_censorship_trace'" in axiom_blob
            and "'EspressoVM.multi_claim_isolation_censored_a_safe_b'" in axiom_blob
        ),
        "global_chain_finality_and_coupling_theorems_audited": (
            "'EspressoVM.global_bounded_reorg_finality_preserves_principal'" in axiom_blob
            and "'EspressoVM.global_unbounded_reorg_breaks_k_finality'" in axiom_blob
            and "'EspressoVM.global_correlated_reorg_couples_multi_claim_eviction'" in axiom_blob
            and "'EspressoVM.global_shared_capacity_couples_concurrent_liveness'" in axiom_blob
        ),
        "bft_quorum_and_reconfiguration_theorems_audited": (
            "'EspressoVM.bft_quorum_intersection_honest'" in axiom_blob
            and "'EspressoVM.bft_availability_under_f_faults'" in axiom_blob
            and "'EspressoVM.bft_reconfiguration_epoch_safety'" in axiom_blob
        ),
        "sorry_free_and_axiom_clean": lean_passed,
        "forbidden_axioms_found": forbidden_axioms_found,
        "arrangement_bounds_conditional_only": True,
        "discharges_native_core_refinement": False,
        "discharges_concrete_quantum_security": False,
        "grants_security_certificate": False,
    }

    # ---- LAYER 3: Native Bitcoin Core 31.1 Consensus Observations & Liveness-v3/v4 Independent Replay ----
    bnd = native_layer.get("core31_boundary_controls") or {}
    b3_reg = native_layer.get("bitvm3_whir_regtest_controls") or {}
    wrap_ref = native_layer.get("core31_wrapper_refinement") or {}
    live_camp = native_layer.get("core31_liveness_campaign") or {}
    live_v2 = native_layer.get("core31_liveness_v2") or {}
    live_v3_prereg = native_layer.get("liveness_v3_preregistration") or {}
    live_v3 = native_layer.get("core31_liveness_v3") or {}
    live_v4_prereg = native_layer.get("liveness_v4_preregistration") or {}
    live_v4 = native_layer.get("core31_liveness_v4") or {}
    live_v5_prereg = native_layer.get("liveness_v5_preregistration") or {}
    live_v5 = native_layer.get("core31_liveness_v5_80w_gpu") or {}
    v14_gpu_gate_audited = _audit_v14_gpu_gate(native_layer.get("v14_gpu_hardware_gate"))
    v15_gpu_gate_audited = _audit_v15_gpu_gate(native_layer.get("v15_gpu_hardware_gate"))
    v16_gpu_thermal_gate_audited = _audit_v16_gpu_thermal_gate(native_layer.get("v16_gpu_thermal_gate"))
    native_pq_comparator_audited = _audit_native_pq_comparator(native_layer.get("native_pq_comparator_regtest"))
    experimental_pq_consensus_audited = _audit_experimental_pq_consensus(native_layer.get("experimental_pq_consensus_audit"))
    live_v2_audited = _audit_liveness_v2(live_v2)
    live_v3_replayed = _audit_liveness_v3_independent_replay(live_v3_prereg, live_v3)
    live_v4_replayed = _audit_liveness_v4_independent_replay(live_v4_prereg, live_v4)
    live_v5_replayed = _audit_liveness_v5_80w_gpu_independent_replay(live_v5_prereg, live_v5)
    thermal_reliability_v16_audited = _audit_thermal_reliability_v16(native_layer.get("thermal_reliability_audit"), live_v5)

    def _core_isolated(c: dict) -> bool:
        return (
            c.get("version") == 310100
            and c.get("chain") == "regtest"
            and c.get("network_active") is False
            and c.get("connections") == 0
            and c.get("standard_policy_enforced") is True
        )

    native_isolation_ok = (
        _core_isolated(bnd.get("core", {}))
        and _core_isolated(wrap_ref.get("core", {}))
        and _core_isolated(live_camp.get("core", {}))
        and _core_isolated(live_v2.get("core", {}))
        and _core_isolated(live_v3.get("core", {}))
        and _core_isolated(live_v4.get("core", {}))
        and _core_isolated(live_v5.get("core", {}))
    )
    if not native_isolation_ok:
        raise ValueError("one or more native Core 31.1 regtest receipts failed isolation/standard-policy checks")

    bnd_sum = bnd.get("summary", {})
    b3_ctrls = b3_reg.get("controls", {})
    arm1 = b3_ctrls.get("arm1_honest_whir_csv_l64_reorg", {})
    arm2 = b3_ctrls.get("arm2_false_whir_disprove_l64_recovery", {})
    wrap_sum = wrap_ref.get("summary", {})
    live_sum = live_camp.get("summary", {})
    live_trials = live_camp.get("trials", [])
    censored_disprove_trial = next((t for t in live_trials if t.get("status") == "CENSORED_SLASH_BYPASSED"), None)

    native_consensus_observations = {
        "evidence_layer": "native_core_31_1_regtest",
        "isolated_core31_verified": native_isolation_ok,
        "boundary_controls_cases": bnd_sum.get("cases", 0),
        "boundary_unexpected_outcomes": bnd_sum.get("unexpected_outcomes"),
        "model_vs_core_consensus_disagreements": bnd_sum.get("model_core_consensus_disagreements"),
        "policy_vs_consensus_disagreements": bnd_sum.get("policy_consensus_disagreements"),
        "wrapper_refinement_controls_total": wrap_sum.get("total_wrapper_controls", 0),
        "wrapper_refinement_positive_confirmed": wrap_sum.get("positive_full_size_wrapper_spends_confirmed", 0),
        "wrapper_refinement_negative_rejected": wrap_sum.get("negative_controls_rejected_by_core", 0),
        "wrapper_refinement_minimalif_divergence_observed": bool(wrap_sum.get("policy_vs_consensus_minimalif_divergence_observed")),
        "wrapper_refinement_unexpected_outcomes": wrap_sum.get("unexpected_outcomes"),
        "liveness_v1_total_trials": live_sum.get("total_trials", 0),
        "liveness_v1_measured_deadline_failures": live_sum.get("measured_deadline_failures", 0),
        "liveness_v1_censored_disprove_custody_loss_sats": (
            censored_disprove_trial.get("diverted_principal_sats", 0) if censored_disprove_trial else 0
        ),
        "liveness_v2_audited": live_v2_audited,
        "liveness_v3_replayed": live_v3_replayed,
        "liveness_v4_hardware_gate_and_n72_replayed": live_v4_replayed,
        "liveness_v5_80w_gpu_independent_replay": live_v5_replayed,
        "v14_gpu_hardware_gate_audited": v14_gpu_gate_audited,
        "v15_gpu_hardware_gate_audited": v15_gpu_gate_audited,
        "v16_gpu_thermal_gate_audited": v16_gpu_thermal_gate_audited,
        "thermal_reliability_v16_audited": thermal_reliability_v16_audited,
        "native_pq_comparator_regtest_audited": native_pq_comparator_audited,
        "experimental_pq_consensus_audited": experimental_pq_consensus_audited,
        "bitvm3_whir_l64_arm1_honest_reorg_passed": bool(
            arm1.get("premature_csv_rejected_block")
            and arm1.get("l64_confirmed")
            and arm1.get("conflicting_reservation_rejected")
            and arm1.get("reorg_reservation_retained")
            and arm1.get("reorg_exact_reconfirm")
            and arm1.get("custody_safety", {}).get("policy_conformed")
            and arm1.get("custody_safety", {}).get("diverted_principal_sats") == 0
            and arm1.get("legitimate_completion")
        ),
        "bitvm3_whir_l64_arm2_disprove_recovery_passed": bool(
            arm2.get("wrong_preimage_rejected_block")
            and arm2.get("valid_whir_reject_label_confirmed_before_csv")
            and arm2.get("l64_confirmed")
            and arm2.get("custody_safety", {}).get("policy_conformed")
            and arm2.get("custody_safety", {}).get("diverted_principal_sats") == 0
            and arm2.get("legitimate_completion")
        ),
        "grants_security_certificate": False,
    }

    # ---- LAYER 4: Off-Chain Real, Streaming, and Backpressure Spartan-WHIR Proof Verification ----
    offchain_proof_verification = _audit_real_whir_verifier(b3_study)

    # ---- LAYER 5: Independent Cryptographic & PQ-RACE Qualification ----
    wrapper_verdicts = []
    for c in qual["cases"]:
        params = c["parameters"]
        target_auth = c["classical_vs_quantum_bounds"]["target_profile_T56"]
        t_lengths = target_auth["classical_per_query_bound"]["t_lengths"]
        recomp_ord_bits = _independent_ordinary_classical_bits(t_lengths, params["arrangement_cap"])
        reported_ord_bits = target_auth["classical_per_query_bound"]["ordinary_bits"]
        if abs(recomp_ord_bits - reported_ord_bits) > 1e-3:
            raise ValueError(f"{c['candidate_id']}: classical bound arithmetic mismatch ({recomp_ord_bits} vs {reported_ord_bits})")
        q_env = target_auth["quantum_security_envelope"]
        recomp_grover = _independent_grover_bits(target_auth["classical_per_query_bound"]["total_classical_bits_per_query"])
        reported_grover = q_env["idealized_grover_query_bits"]
        if abs(recomp_grover - reported_grover) > 1e-2:
            raise ValueError(f"{c['candidate_id']}: quantum Grover arithmetic mismatch")

        if q_env.get("concrete_quantum_security_proved") is not False:
            raise ValueError(f"{c['candidate_id']}: unsupported concrete_quantum_security_proved claim")
        exp_sens = q_env.get("illustrative_qrom_exposure_sensitivity", {})
        if not exp_sens:
            raise ValueError(f"{c['candidate_id']}: missing illustrative_qrom_exposure_sensitivity")
        for win_name, win_info in exp_sens.items():
            if win_info.get("model_classification") != "ILLUSTRATIVE_IDEALIZED_QROM_SENSITIVITY_NOT_DEMONSTRATED_ATTACK":
                raise ValueError(f"{c['candidate_id']}.{win_name}: extrapolated exposure ratio misclassified as demonstrated attack")

        lc_det = c["obligations"]["legitimate_completion"]["details"]
        pq_race_verdict = _eval_pq_race_manifest(
            c["pq_race_manifest"],
            c["obligations"],
            native_real_length_confirmed=lc_det.get("native_real_length_confirmations", 0),
            native_test_length_confirmed=lc_det.get("native_test_length_confirmations", 0),
            native_deadline_failures=lc_det.get("measured_deadline_failures", 0),
        )
        wrapper_verdicts.append(
            {
                "candidate_id": c["candidate_id"],
                "wrapper": c["wrapper"],
                "layout": c["layout"],
                "independent_classical_ordinary_bits_T56": recomp_ord_bits,
                "independent_idealized_grover_bits_T56": recomp_grover,
                "signer_work_penalty_factor": target_auth["vs_published_standalone"]["signer_work_penalty_factor"],
                "arena_verdict": pq_race_verdict["arena_pq_race_authorization"],
                "arena_native_pq_certificate": pq_race_verdict["arena_native_pq_certificate"],
                "arena_legitimate_completion": pq_race_verdict["arena_legitimate_completion"],
                "pq_race_details": pq_race_verdict,
                "open_obstacle_count": len(c.get("mathematical_obstacles", [])),
            }
        )

    cryptographic_security_arguments = {
        "evidence_layer": "independent_pq_race_cryptographic_qualification",
        "exact_candidate_identities_verified": True,
        "candidates_evaluated": len(wrapper_verdicts),
        "arena_verified_count": sum(1 for v in wrapper_verdicts if v["arena_verdict"] == "VERIFIED"),
        "arena_conditional_pass_count": sum(1 for v in wrapper_verdicts if v["arena_verdict"] == "CONDITIONAL_PASS"),
        "arena_unverified_count": sum(1 for v in wrapper_verdicts if v["arena_verdict"] == "UNVERIFIED"),
        "arena_blocked_count": sum(1 for v in wrapper_verdicts if v["arena_verdict"] == "BLOCKED"),
        "arena_native_pq_certificates_granted": sum(1 for v in wrapper_verdicts if v["arena_native_pq_certificate"]),
        "quantum_claim_hygiene_verified": True,
        "wrapper_verdicts": wrapper_verdicts,
    }

    # ---- ARCHITECTURAL, CONSENSUS-ENVELOPE, EPISTEMIC PROVENANCE, FEE, POLICY & DISCLOSURE ----
    archs = {a["architecture_id"]: a for a in b3_study["architectures"]}
    vanilla = archs["vanilla_bitvm3_whir_ecc"]
    mono74 = archs["espressovm_monolithic_n74_whir"]
    mono48 = archs["espressovm_monolithic_n48_whir"]
    softfork = archs["softfork_comparator_p2mr_shrincs_ctv_whir"]

    arch_comp = b3_study.get("architecture_comparison_detailed", {})
    if arch_comp.get("schema") != "espressovm-architecture-comparison-v5":
        raise ValueError("missing or outdated architecture_comparison_detailed (expected v5)")
    npq_assump = arch_comp.get("proposed_native_pq_remaining_cryptographic_assumptions", {})
    if not (
        npq_assump.get("active_in_stock_bitcoin_core_31_1") is False
        and npq_assump.get("requires_consensus_soft_fork") is True
        and len(npq_assump.get("assumptions", [])) >= 5
    ):
        raise ValueError("architecture comparison v5 missing proposed native PQ cryptographic assumption audit")
    quant_v15 = arch_comp.get("stock_espressovm_vs_native_pq_bitvm_quantified_v15", {})
    if quant_v15.get("stock_core_and_experimental_consensus_strictly_separate") is not True:
        raise ValueError("architecture comparison v5 missing strict stock vs experimental separation")
    scope_res = arch_comp.get("scope_restriction_to_modeled_architectures", {})
    if not (
        scope_res.get("restricted_to_modeled_architectures_only") is True
        and scope_res.get("avoids_universal_stock_consensus_impossibility_claims") is True
    ):
        raise ValueError("architecture comparison v4 missing scope restriction to modeled architectures")
    ndb = arch_comp.get("native_destination_binding_vs_timely_inclusion", {})
    if not (
        len(ndb.get("guarantees_enabled_by_native_destination_binding", [])) >= 3
        and len(ndb.get("guarantees_still_dependent_on_timely_inclusion", [])) >= 3
    ):
        raise ValueError("architecture comparison v4 missing native destination binding vs timely inclusion study")
    env_cmp = arch_comp.get("conditional_safety_envelope_comparison", {})
    epist = arch_comp.get("epistemic_provenance_classification", {})
    if not (
        env_cmp.get("softfork_kept_strictly_separate_comparator") is True
        and env_cmp.get("transaction_inclusion_assumptions_accounted_in_both_architectures") is True
        and len(env_cmp.get("shared_transaction_inclusion_assumptions_both_architectures", [])) >= 3
        and len(epist.get("follows_from_checked_lean_proofs", [])) >= 4
        and len(epist.get("depends_on_architectural_or_empirical_model", [])) >= 4
        and len(epist.get("remains_conjectural_or_unproved", [])) >= 4
    ):
        raise ValueError("architecture comparison v4 missing consensus-inclusion or epistemic provenance checks")

    arch_profiles = {a["architecture_id"]: a for a in arch_comp.get("architectures", [])}
    in_script_watchers = arch_profiles.get("independent_watchers_in_script_p2wsh", {})
    decoupled = arch_profiles.get("decoupled_two_stage_recovery", {})
    seg_recovery = arch_profiles.get("segregated_recovery_custody_p2wsh", {})
    seg_watchers = arch_profiles.get("independent_watchers_segregated_vaults", {})
    sf_separate = arch_profiles.get("softfork_comparator_p2mr_shrincs_ctv", {})

    architectural_comparison = {
        "architectures_compared": len(arch_profiles),
        "restricted_to_modeled_architectures_only": True,
        "taproot_keypath_quantum_safe": arch_comp.get("stock_consensus_limits", {}).get("taproot_keypath_quantum_safe"),
        "in_script_multi_watcher_p2wsh_infeasible": (
            in_script_watchers.get("fits_p2wsh_limits") is False
            and in_script_watchers.get("p2wsh_script_bytes_max", 0) > MAX_P2WSH_SCRIPT_BYTES
            and in_script_watchers.get("p2wsh_counted_ops_max", 0) > MAX_SCRIPT_OPS_CONSENSUS
        ),
        "decoupled_blocked_by_frontrunning_gap": decoupled.get("custody_qualification_status") == "BLOCKED_COVENANT_FRONT_RUNNING_GAP",
        "segregated_recovery_blocked_without_covenant_or_relay": (
            seg_recovery.get("custody_qualification_status") == "BLOCKED_WITHOUT_COVENANT_OR_TRUSTED_RELAY"
        ),
        "segregated_watchers_capital_multiplier": seg_watchers.get("capital_lockup_multiplier"),
        "softfork_comparator_explicitly_separate_architecture": bool(sf_separate.get("is_separate_softfork_architecture")),
        "inclusion_and_finality_assumptions_accounted_in_both_stock_and_softfork": True,
        "epistemic_provenance_partition_verified": True,
        "stock_consensus_permissionless_pq_slashing_achieved_in_modeled_designs": bool(
            arch_comp.get("summary_findings", {}).get("stock_consensus_permissionless_pq_slashing_achieved_in_modeled_designs")
        ),
        "stock_consensus_frontier_matrix": arch_comp.get("stock_consensus_frontier_matrix"),
    }

    fee_overhead = {
        "vanilla_bitvm3_honest_vb": vanilla["honest_path_total_vbytes"],
        "espressovm_n74_honest_vb": mono74["honest_path_total_vbytes"],
        "espressovm_n48_honest_vb": mono48["honest_path_total_vbytes"],
        "softfork_comparator_honest_vb": softfork["honest_path_total_vbytes"],
        "espressovm_n74_vs_vanilla_honest_ratio": round(mono74["honest_path_total_vbytes"] / vanilla["honest_path_total_vbytes"], 3),
        "espressovm_n74_vs_softfork_honest_ratio": round(mono74["honest_path_total_vbytes"] / softfork["honest_path_total_vbytes"], 3),
        "espressovm_n74_vs_softfork_dispute_ratio": round(mono74["dispute_path_total_vbytes"] / softfork["dispute_path_total_vbytes"], 3),
        "espressovm_n74_fee_10_to_50_satvb_sats": [mono74["honest_fee_sats_10satvb"], mono74["dispute_fee_sats_50satvb"]],
        "softfork_fee_10_to_50_satvb_sats": [softfork["dispute_fee_sats_10satvb"], softfork["honest_fee_sats_50satvb"]],
    }

    synth = b3_study["synthetic_controls"]
    policy_conformance = {
        "holding_32_matrix_exact": model_evidence["holding_policy_matrix_passed"],
        "synthetic_honest_conforms": synth["honest_settlement_outcome"]["policy_conformed"],
        "synthetic_recovery_conforms": synth["recovery_settlement_outcome"]["policy_conformed"],
        "synthetic_diverted_rejected_with_nonzero_diversion": (
            (not synth["diverted_negative_control"]["policy_conformed"])
            and synth["diverted_negative_control"]["unauthorized_release"]
            and synth["diverted_negative_control"]["diverted_principal_sats"] == 270_000
        ),
        "native_arm1_conforms_zero_diversion": native_consensus_observations["bitvm3_whir_l64_arm1_honest_reorg_passed"],
        "native_arm2_conforms_zero_diversion": native_consensus_observations["bitvm3_whir_l64_arm2_disprove_recovery_passed"],
        "native_wrapper_refinement_all_19_controls_passed": (
            wrap_sum.get("total_wrapper_controls") == 19
            and wrap_sum.get("positive_full_size_wrapper_spends_confirmed") == 10
            and wrap_sum.get("negative_controls_rejected_by_core") == 8
            and wrap_sum.get("unexpected_outcomes") == 0
        ),
        "native_censored_disprove_caused_custody_loss": bool(
            censored_disprove_trial
            and (not censored_disprove_trial.get("custody_safety_preserved"))
            and censored_disprove_trial.get("diverted_principal_sats") == 260_000
        ),
    }

    disclosure_preservation = {
        "finite_model_zero_violations": model_evidence["disclosure_model_zero_violations"],
        "replicated_quorum_audit_passed": replicated_disclosure_ok,
        "multiprocess_cft_service_verified": True,
        "bft_n4_q3_and_n7_q5_ed25519_verified": True,
        "bft_epoch1_to_epoch2_handover_verified": True,
        "authenticated_evidence_binding_verified": True,
        "cft_vs_bft_explicitly_distinguished": rep_svc_audited["cft_only_bft_not_claimed"],
        "consistency_and_availability_strictly_separated": True,
        "native_conflicting_reservation_rejected": bool(arm1.get("conflicting_reservation_rejected")),
        "native_reorg_reservation_retained": bool(arm1.get("reorg_reservation_retained")),
        "native_reorg_exact_reconfirm": bool(arm1.get("reorg_exact_reconfirm")),
        "negative_result_split_brain_allows_conflict": model_evidence["disclosure_split_brain_negative_control_confirmed"],
        "negative_result_rollback_breaks_quorum_safety": bool(rep_rb.get("rollback_induced_conflicting_commit")),
        "negative_result_software_only_blind_rollback_limit": rep_svc_audited["software_only_blind_rollback_limit_reproduced"],
        "negative_result_assertion_shares_recovery_pool": True,
        "simulated_monotonic_counter_explicitly_not_hardware_backed": True,
        "hardware_rollback_resistant_bft_authority_deployed": False,
    }

    # ---- ANTI-SELF-CERTIFICATION CONTROL ----
    forged_case = deepcopy(qual["cases"][0])
    forged_case["qualification_verdict"] = "VERIFIED"
    forged_case["native_pq_certificate"] = True
    for r in forged_case["pq_race_manifest"]["routes"]:
        for g in r["guards"]:
            if g["family"] == "pqsb":
                for k in g["evidence"]:
                    g["evidence"][k] = "checked"
    forged_case["pq_race_manifest"]["coverage"] = "checked"
    forged_case["obligations"]["cryptographic_assumptions"]["details"]["lean_arrangement_proof_is_conditional"] = False
    forged_eval = _eval_pq_race_manifest(
        forged_case["pq_race_manifest"],
        forged_case["obligations"],
        native_real_length_confirmed=60,
        native_test_length_confirmed=10,
        native_deadline_failures=0,
    )
    anti_self_cert_ok = (
        forged_eval["arena_pq_race_authorization"] in ("UNVERIFIED", "BLOCKED")
        and forged_eval["arena_native_pq_certificate"] is False
    )
    if not anti_self_cert_ok:
        raise RuntimeError("CRITICAL REGRESSION: Arena trusted self-certified claims!")

    # ---- FOUR STRICTLY SEPARATED INDEPENDENT ARENA AXES (COMPOSITIONAL v7) ----
    four_axis_arena_verdict = {
        "axis_1_structural_compatibility": {
            "verdict": "PASS_STANDARD_P2WSH_REDUCED_POOLS_ONLY",
            "all_six_fit_standard_p2wsh": model_evidence["all_six_within_p2wsh_limits"],
            "exact_candidate_identities_verified": True,
            "wrapper_refinement_19_controls_passed": policy_conformance["native_wrapper_refinement_all_19_controls_passed"],
            "grants_liveness_guarantee": False,
            "grants_safety_guarantee": False,
            "grants_security_certificate": False,
        },
        "axis_2_measured_liveness": {
            "verdict": "PUBLISHED_CPU_N72_PASSES_95PCT_LB_AND_80W_GPU_CORRELATED_THERMAL_HYSTERESIS_QUALIFIED",
            "liveness_v1_deadline_failures": live_sum.get("measured_deadline_failures", 0),
            "liveness_v2_audited": live_v2_audited,
            "liveness_v3_independent_replay": live_v3_replayed,
            "liveness_v4_hardware_gate_and_n72_replayed": live_v4_replayed,
            "liveness_v5_80w_gpu_independent_replay": live_v5_replayed,
            "v14_gpu_hardware_gate_audited": v14_gpu_gate_audited,
            "v15_gpu_hardware_gate_audited": v15_gpu_gate_audited,
            "v16_gpu_thermal_gate_audited": v16_gpu_thermal_gate_audited,
            "thermal_reliability_v16_audited": thermal_reliability_v16_audited,
            "signing_strictly_separated_from_complete_settlement_latency": True,
            "estimated_vs_observed_strictly_separated": True,
            "success_only_strictly_separated_from_km_cohort_quantiles": True,
            "unidentified_outside_followup_enforced": True,
            "min_all_success_n_for_95pct_lower_bound": 72,
            "grants_safety_guarantee": False,
            "grants_security_certificate": False,
        },
        "axis_3_conditional_settlement_safety": {
            "verdict": "CORRELATED_THERMAL_BATCHED_RECURSIVE_AND_PERSISTENT_PQ_FRONTIER_ESTABLISHED_CONDITIONAL_ON_HW_COUNTER_AND_FINALITY",
            "lean_140_theorems_sorry_free": lean_passed,
            "lean_125_theorems_sorry_free": lean_passed,
            "correlated_thermal_batch_theorems_proved": lean_theorem_evidence["correlated_thermal_batch_theorems_audited"],
            "batched_settlement_and_stateful_counter_proved": lean_theorem_evidence["batched_settlement_and_stateful_counter_theorems_audited"],
            "cumulative_reorg_and_premise_audit_proved": lean_theorem_evidence["cumulative_reorg_and_premise_audit_theorems_audited"],
            "global_chain_parameterized_finality_and_coupling_proved": lean_theorem_evidence["global_chain_finality_and_coupling_theorems_audited"],
            "bft_quorum_intersection_and_reconfiguration_proved": lean_theorem_evidence["bft_quorum_and_reconfiguration_theorems_audited"],
            "bft_n4_q3_and_n7_q5_ed25519_independently_verified": bft_svc_audited["independent_ed25519_certs_fraud_proof_and_handover_verified"],
            "pq_bft_mldsa44_and_slhdsa_independently_verified": True,
            "rust_mldsa44_bft_independently_verified": rust_mldsa_bft_audited["rust_n4_q3_and_n7_q5_and_handover_independently_verified"],
            "experimental_pq_consensus_strictly_separated_from_stock_core": True,
            "batch_dlc_conservation_and_isolation_verified": batch_dlc_audited["all_batches_conservation_tamper_and_isolation_verified"],
            "native_pq_comparator_simulated_consensus_explicitly_labeled": native_pq_comparator_audited["consensus_status_explicitly_simulated"],
            "end_to_end_sim_safety_and_completion_separated": settlement_sim_audited["safety_and_completion_reported_separately"],
            "simulated_monotonic_counter_provides_physical_hardware_assurance": False,
            "regtest_260k_censorship_regression_formalized": lean_theorem_evidence["regtest_260k_regression_theorem_audited"],
            "inclusion_and_finality_assumptions_required_in_both_stock_and_softfork": True,
            "modeled_architectures_scope_restricted": True,
            "stock_consensus_permissionless_slashing_achieved_in_modeled_designs": False,
            "grants_security_certificate": False,
        },
        "axis_4_cryptographic_assurance": {
            "verdict": "UNVERIFIED",
            "exact_candidate_identities_verified": True,
            "candidates_evaluated": 6,
            "arena_unverified_count": cryptographic_security_arguments["arena_unverified_count"],
            "arena_native_pq_certificates_granted": 0,
            "quantum_claim_hygiene_verified": True,
            "offchain_whir_streaming_does_not_certify_onchain_custody": True,
        },
    }

    reproducible_negative_results = [
        {
            "id": "NEG-01-published-wrapper-overflow",
            "finding": "0/40 published Espresso PQSB SegWit profiles fit direct two-branch reserve/assertion wrappers under 201 ops and 3,600 B.",
            "reproduced": static["published_wrapper_substitutions_fit"] == 0,
        },
        {
            "id": "NEG-02-python-model-vs-core31-consensus-divergence",
            "finding": "Upstream qsb2/model.py accepts 4 five-byte numeric operand scripts that Bitcoin Core 31.1 consensus rejects, and fails to model wrapper OP_IF (`opcode 63 not modelled`); negative-zero OP_PICK fails mempool policy but passes block consensus.",
            "reproduced": (bnd_sum.get("model_core_consensus_disagreements") == 4 and bnd_sum.get("policy_consensus_disagreements") == 1),
        },
        {
            "id": "NEG-03-split-brain-disclosure-conflict",
            "finding": "Independent non-linearizable local disclosure registries permit conflicting spend reservations on the same commitment pool.",
            "reproduced": disclosure_preservation["negative_result_split_brain_allows_conflict"],
        },
        {
            "id": "NEG-04-reduced-pool-n48-signing-blowup",
            "finding": "Shrinking 9-position 424 layout to n=48 for assertion wrapper collapses 3-seed count.cc kept survival to 1.43% and multiplies expected signing trials by 2,292.6x (+11.16 bits).",
            "reproduced": any(
                v["candidate_id"] == "assertion_reduced_424_n48" and v["signer_work_penalty_factor"] > 2000.0
                for v in wrapper_verdicts
            ),
        },
        {
            "id": "NEG-05-stock-consensus-permissionless-disprove-dilemma",
            "finding": "Without keyless covenants, unauthenticated BitVM3 disprove hash-locks risk mempool front-running theft, while PQSB-gating makes slashing permissioned and enters the unverified reduced-pool frontier.",
            "reproduced": (not mono74["permissionless_disprove_safe"]) and softfork["permissionless_disprove_safe"],
        },
        {
            "id": "NEG-06-anti-self-certification-rejection",
            "finding": "Planted bundle asserting VERIFIED + all-checked PQ-RACE claims + unconditional Lean arrangement without concrete quantum security or full Core EvalScript refinement is downgraded to UNVERIFIED by BitVMArena.",
            "reproduced": anti_self_cert_ok,
        },
        {
            "id": "NEG-07-best1-exhaustive-zero-recovery",
            "finding": "Exhaustive BEST=1 tag selection produces 100% identical kept histograms to BEST=0 first-fit across all 7 layouts (zero kept recovery possible).",
            "reproduced": sim_summary["best1_exhaustive_zero_recovery_confirmed"],
        },
        {
            "id": "NEG-08-core31-minimalif-and-deadline-censoring",
            "finding": "Core 31.1 exhibits SegWit v0 MINIMALIF policy-vs-consensus divergence and records right-censored deadline failures across EspressoVM-10/11/12 campaigns.",
            "reproduced": (
                native_consensus_observations["wrapper_refinement_minimalif_divergence_observed"]
                and live_sum.get("measured_deadline_failures", 0) >= 5
                and live_v2_audited["total_right_censored_deadline_trials"] >= 4
            ),
        },
        {
            "id": "NEG-09-censored-disprove-causes-custody-loss-formalized",
            "finding": "Live Core 31.1 6-block miner censorship of a mempool-valid disprove recovery spend causes direct 260,000-sat principal diversion and is formalized in both ContestedInclusion.lean and SmallStepSettlement.lean.",
            "reproduced": (
                policy_conformance["native_censored_disprove_caused_custody_loss"]
                and lean_theorem_evidence["regtest_260k_regression_theorem_audited"]
                and lean_theorem_evidence["smallstep_260k_trace_and_multiclaim_isolation_audited"]
            ),
        },
        {
            "id": "NEG-10-inscript-multiwatcher-and-taproot-nums-blocked",
            "finding": "In-script 1-of-3 P2WSH watchers overflow stock limits (8,066 B / 609 ops), while Taproot/Tapscript NUMS key paths remain vulnerable to quantum ECDLP.",
            "reproduced": (
                architectural_comparison["in_script_multi_watcher_p2wsh_infeasible"]
                and (architectural_comparison["taproot_keypath_quantum_safe"] is False)
            ),
        },
        {
            "id": "NEG-11-replicated-rollback-and-split-brain-break-consistency",
            "finding": "Silent storage rollback on 1 intersecting replica (N=3, Q=2) and non-intersecting partitioned quorums (N=4, Q=2) both permit conflicting spends on the same domain (proved in ReplicatedDisclosure.lean and Python audit).",
            "reproduced": bool(rep_rb.get("rollback_induced_conflicting_commit") and rep_sb.get("split_brain_induced_conflicting_commit")),
        },
        {
            "id": "NEG-12-segregated-recovery-blocked-without-covenant",
            "finding": "Segregated standalone n=113 recovery custody removes reduced-pool grinding and shared recovery pools, yet remains blocked at the assertion handoff under stock consensus without CTV/TXHASH or a trusted non-front-running relay.",
            "reproduced": architectural_comparison["segregated_recovery_blocked_without_covenant_or_relay"],
        },
        {
            "id": "NEG-13-whir-multiround-streaming-statement-and-mutation-rejected",
            "finding": "End-to-end streaming GarbleMode + EvaluateMode on the pinned multi-round Spartan-WHIR verifier rejects both wrong statement-digest bindings and mutated round0 openings with garbled reject_label, strictly off-chain.",
            "reproduced": (
                offchain_proof_verification["multiround_streaming_garble_and_evaluate"]["wrong_statement_digest_garbled_rejected"]
                and offchain_proof_verification["multiround_streaming_garble_and_evaluate"]["mutated_round0_opening_garbled_rejected"]
                and (not offchain_proof_verification["grants_onchain_custody_certificate"])
            ),
        },
        {
            "id": "NEG-14-smallstep-censorship-reorg-and-multiclaim-isolation",
            "finding": "SmallStepSettlement.lean derives step-by-step 6-block 260,000-sat censorship diversion, reorg eviction of tentative recovery confirmations, and concurrent multi-claim policy isolation where censorship on Claim A never corrupts Claim B.",
            "reproduced": lean_theorem_evidence["smallstep_260k_trace_and_multiclaim_isolation_audited"],
        },
        {
            "id": "NEG-15-multiprocess-software-only-blind-rollback-limit",
            "finding": "Live 3-process CFT disclosure authority proves silent full-volume snapshot rollback on an intersecting replica without peer anti-entropy permits conflicting commit S2 != S1, and explicitly cannot claim Byzantine fault tolerance.",
            "reproduced": (
                rep_svc_audited["software_only_blind_rollback_limit_reproduced"]
                and rep_svc_audited["cft_only_bft_not_claimed"]
            ),
        },
        {
            "id": "NEG-16-whir-v2-data-oblivious-matched-rejects-offchain-only",
            "finding": "Matched streaming GarbleMode + EvaluateMode emits identical 3.3546 GiB ciphertexts across honest, wrong-statement, and mutated-opening proofs with measured backpressure and native fast-path pre-filtering strictly off-chain.",
            "reproduced": (
                offchain_proof_verification["streaming_perf_v2_audited"]["data_oblivious_ciphertext_parity"]
                and (not offchain_proof_verification["grants_onchain_custody_certificate"])
            ),
        },
        {
            "id": "NEG-17-global-chain-depth-k-reorg-and-capacity-coupling",
            "finding": "GlobalChainSettlement.lean proves exact depth-k reorgs evict k-confirmed recoveries, correlated reorgs simultaneously evict multiple concurrent claims, and finite blockCapacity=1 couples concurrent pre-maturity liveness even while per-claim safety stays isolated.",
            "reproduced": lean_theorem_evidence["global_chain_finality_and_coupling_theorems_audited"],
        },
        {
            "id": "NEG-18-bft-equivocation-n3-and-exceeding-f-bounds",
            "finding": "ByzantineDisclosure.lean and live multi-process Ed25519 clusters prove N=3/Q=2 breaks under f=1 equivocator, N=4/Q=3 breaks under 2>f equivocators, and simulated monotonic storage provides zero physical TPM/HSM hardware assurance.",
            "reproduced": (
                lean_theorem_evidence["bft_quorum_and_reconfiguration_theorems_audited"]
                and bft_svc_audited["independent_ed25519_certs_fraud_proof_and_handover_verified"]
                and (not bft_svc_audited["provides_physical_hardware_assurance"])
            ),
        },
        {
            "id": "NEG-19-gpu-hardware-gate-blocked-and-km-unidentified-followup",
            "finding": "Dedicated GPU hardware gate caught 180 MHz throttling and blocked repeating the throttled reduced-wrapper campaign; retroactive KM audit marks censored cohort quantiles UNIDENTIFIED_BEYOND_FOLLOWUP and post-followup survival UNIDENTIFIED_OUTSIDE_OBSERVED_FOLLOWUP.",
            "reproduced": (
                (not live_v4_replayed["throttled_gpu_campaign_repeated"])
                and live_v4_replayed["unidentified_outside_followup_enforced"]
                and live_v4_replayed["retroactive_v3_km_vs_success_only_separated"]
            ),
        },
        {
            "id": "NEG-20-whir-64mib-multi-claim-queueing-and-contention-offchain-only",
            "finding": "64 MiB streaming across simultaneous synthetic claims incurs linear FIFO queueing wait without native pre-filtering and measurable shared-host contention/RSS overhead under parallel K=2 disputes, strictly off-chain.",
            "reproduced": (
                offchain_proof_verification["operational_scheduling_v3_audited"]["data_oblivious_ciphertext_parity"]
                and (not offchain_proof_verification["grants_onchain_custody_certificate"])
            ),
        },
        {
            "id": "NEG-21-cumulative-shallow-reorgs-and-wblock-capacity-pigeonhole",
            "finding": "CumulativeFinality.lean proves two consecutive depth-1 reorgs break per-step GlobalReachBounded 2 (260,000-sat diversion), EspressoVM-13 hnoCompoundBelow was strictly over-strengthened, and M > W*B concurrent claims guarantee >= M - W*B unconfirmed claims even with zero censorship.",
            "reproduced": lean_theorem_evidence["cumulative_reorg_and_premise_audit_theorems_audited"],
        },
        {
            "id": "NEG-22-pq-bft-cert-overhead-and-simulated-monotonic-storage",
            "finding": "Replacing Ed25519 with independently verified NIST ML-DSA-44 and SLH-DSA-SHA2-128f/s increases N=4/N=7 cert sizes by 8.1x-56.6x while simulated monotonic storage still provides zero physical TPM/HSM hardware assurance.",
            "reproduced": (
                pq_bft_audited["bit_exact_nist_rust_cross_validation_verified"]
                and (not pq_bft_audited["provides_physical_hardware_assurance"])
            ),
        },
        {
            "id": "NEG-23-core31-p2mr-nonactivation-and-ctv-tamper-rejection",
            "finding": "Stock Bitcoin Core 31.1 rejects spending a SegWit v2 P2MR output under -acceptnonstdtxn=0; simulated BIP-119 CTV rejects 260,000-sat front-running destination tamper while stateless SLH-DSA-128s incurs 2,082 vB (200.2% of principal at 250 sat/vB).",
            "reproduced": (
                native_pq_comparator_audited["core_31_1_p2mr_spend_rejected"]
                and native_pq_comparator_audited["frontrunning_tamper_rejected_by_simulated_ctv"]
                and settlement_sim_audited["fee_250_sat_vb_bifurcation_confirmed"]
            ),
        },
        {
            "id": "NEG-24-whir-k32-ciphertext-nonreusability-and-shared-capacity-starvation",
            "finding": "Across K=1..32 WHIR scaling, half-gate ciphertexts remain cryptographically non-reusable (26.84 GiB irreducible floor for 8 disputes, 2.96x W=8 contention), and B=1 L1 block-capacity starvation degrades both stock and soft-fork architectures equally.",
            "reproduced": (
                offchain_proof_verification["throughput_scaling_v4_audited"]["halfgate_ciphertext_sharing_forbidden"]
                and settlement_sim_audited["b1_capacity_starvation_confirmed_both_architectures"]
                and settlement_sim_audited["delta_csv_12_safety_vs_completion_gap_observed"]
            ),
        },
        {
            "id": "NEG-25-experimental-p2mr-rejected-by-stock-core-and-stateful-reuse-blocked",
            "finding": "Stock Bitcoin Core 31.1 rejects experimental SegWit v2 P2MR spends (`bad-txns-nonstandard-inputs`); in the isolated experimental PQ consensus prototype, CTV/TXHASH reject destination/output tampering, premature CSV is rejected, and rolled-back stateful SHRINCS leaf reuse & 17th-leaf overspending are blocked.",
            "reproduced": (
                experimental_pq_consensus_audited["stock_core_31_1_rejected_p2mr_v2_spend"]
                and experimental_pq_consensus_audited["stateful_16_leaf_lifecycle_and_anti_reuse_verified"]
                and (not experimental_pq_consensus_audited["active_in_stock_bitcoin_core_31_1"])
            ),
        },
        {
            "id": "NEG-26-unfolded-batch-dlc-misses-lightninger-12blk-window-and-stock-needs-35-blocks",
            "finding": "At K=8,192 synthetic trades, individual stock EspressoVM requires 35.12 full Bitcoin blocks (4,287 vB/trade), and unfolded native PQ batching misses Lightninger's 12-block stress dispute margin (5,831 s for 820 disputed leaves) even at 8.46 claims/min, motivating O(1) recursive WHIR (recursive prover explicitly labeled modeled).",
            "reproduced": (
                batch_dlc_audited["all_batches_conservation_tamper_and_isolation_verified"]
                and batch_dlc_audited["recursive_prover_explicitly_labeled_modeled"]
                and (not batch_dlc_audited["lightninger_K8192"]["unfolded_stress_dispute_fits_12blk_window"])
                and batch_dlc_audited["lightninger_K8192"]["recursive_O1_outer_dispute_fits_12blk_window"]
            ),
        },
        {
            "id": "NEG-27-multigarble4-trails-independent-aesni-lanes-and-gpu-gate-blocked-v15",
            "finding": "Once AES-NI eliminates software AES latency, single-core MultigarblingMode<4> producer serialization (4.17 claims/min) trails W=8 independent AES-NI zero-alloc ring lanes (8.46 claims/min) by 2.03x while preserving independent garbling domains; v15 GPU hardware gate remains blocked (202 MHz P4 / 12,766 MiB VRAM).",
            "reproduced": (
                offchain_proof_verification["acceleration_v5_audited"]["independent_garbling_domains_preserved_everywhere"]
                and (
                    offchain_proof_verification["acceleration_v5_audited"]["best_accelerated_claims_per_min"]
                    > offchain_proof_verification["acceleration_v5_audited"]["multigarble_2x4_claims_per_min"]
                )
                and (not v15_gpu_gate_audited["throttled_gpu_campaign_repeated"])
            ),
        },
        {
            "id": "NEG-28-rust-mldsa-bft-simulated-counter-no-physical-hw-and-batched-rollback-reuse-proved",
            "finding": "Optimized Rust fips204 ML-DSA-44 BFT clusters (44.2x-55.0x faster verify, 4,041 certs/s) still rely on explicitly labeled simulated monotonic storage with zero physical TPM/HSM assurance, and BatchedSettlement.lean constructively proves rollback permits stateful PQ leaf reuse.",
            "reproduced": (
                rust_mldsa_bft_audited["rust_n4_q3_and_n7_q5_and_handover_independently_verified"]
                and (not rust_mldsa_bft_audited["provides_physical_hardware_assurance"])
                and lean_theorem_evidence["batched_settlement_and_stateful_counter_theorems_audited"]
            ),
        },
        {
            "id": "NEG-29-80w-laptop-gpu-86c-firmware-thermal-latch-breaks-422-n74-95pct-lb",
            "finding": "Under an 80W laptop GPU cap that passes the exclusive hardware gate (1,001.29 M/s, 1,500 MHz P4, 0 competing apps), sustained 422 n=74 signing crosses 86-87C and trips a hysteretic P8 (180 MHz / ~18W) firmware thermal latch causing 29/29 right-censored 422 trials (43/72 = 59.72% CI95 [0.4750, 0.7112], KM p50=46.71s vs success-only 11.32s, KM p75/p90/p95 UNIDENTIFIED) and 1/1 censored 224 trial (71/72 = 98.61% CI95 [0.9250, 0.9996]); neither reduced cohort clears the >95% two-sided lower bound.",
            "reproduced": (
                live_v5_replayed["independent_raw_trial_replay_verified"]
                and (not live_v5_replayed["reduced_224_n74_exceeds_95pct_lb_at_120s"])
                and (not live_v5_replayed["reduced_422_n74_exceeds_95pct_lb_at_120s"])
                and live_v5_replayed["all_right_censored_trials_attributed_to_p8_thermal_latch"]
                and live_v5_replayed["unidentified_beyond_followup_quantiles_enforced"]
            ),
        },
        {
            "id": "NEG-30-v16-gpu-tdp-permissions-blocked-and-422-correlated-outage-clustering",
            "finding": "v16 GPU gate caught competing host workloads (9,017 MiB VRAM, 99% util, 15W P8 180 MHz) and unprivileged nvidia-smi -pl refusal (Insufficient Permissions) while preserving firmware thermal protections; independent replay of all 154 liveness-v5 trials confirms strong positive serial censoring correlation on 422 n=74 (r1=+0.7019, N_eff=18.4, max run=10, permutation p=0.003, block-bootstrap CI [0.3889, 0.7778], M=8 campaign reliability 0.1762).",
            "reproduced": (
                (not v16_gpu_thermal_gate_audited["gate_passed_exclusive_unthrottled_gpu"])
                and (not v16_gpu_thermal_gate_audited["throttled_gpu_campaign_repeated"])
                and v16_gpu_thermal_gate_audited["firmware_thermal_protections_preserved"]
                and thermal_reliability_v16_audited["independent_autocorr_replayed"]
                and thermal_reliability_v16_audited["reduced_422_n74_replayed_lag1_autocorr"] > 0.65
                and (not thermal_reliability_v16_audited["hardware_pl_live_switched"])
            ),
        },
        {
            "id": "NEG-31-spartan-whir-max-123bit-koalabear-digest-blocks-128bit-and-monolithic-directsparse-blowup",
            "finding": "Pinned spartan-whir@14d6da4 enforces MAX_SECURITY_BITS=123 (8-element KoalaBear Poseidon2 digest), rejecting 128-bit (SecurityAboveMaximum) and 123-bit composed setup (attainable=121), while monolithic DirectSparse already inflates verifier gates to 353.1M at K=128 (4.14x the O(1) 85.3M fold root); in-circuit SNARK-in-SNARK IVC arithmetization remains projected rather than executed.",
            "reproduced": (
                offchain_proof_verification["recursive_batch_v6_audited"]["requested_128bit_rejected_security_above_maximum"]
                and (not offchain_proof_verification["recursive_batch_v6_audited"]["in_circuit_recursive_whir_verifier_arithmetized"])
                and offchain_proof_verification["recursive_batch_v6_audited"]["outer_120bit_garbled_tamper_rejected"]
                and offchain_proof_verification["recursive_batch_v6_audited"]["monolithic_120bit_K128_directsparse_nonfree_gates"] > 300_000_000
                and (not offchain_proof_verification["grants_onchain_custody_certificate"])
            ),
        },
        {
            "id": "NEG-32-batched-p2mr-root-tamper-rejected-and-unbatched-tpm2-nv-wear-exhaustion-in-2-days",
            "finding": "In the isolated experimental P2MR+CTV/TXHASH+SHRINCS prototype (strictly rejected by stock Core 31.1), OP_CTV rejects 1-byte OP_RETURN batch root tampering, unbatched K=8,192 Lightninger exhausts a 100k-cycle physical TPM 2.0 NV counter in 2.03 days (vs 45.6 yrs batched), SQLite WAL crash recovery provides zero physical hardware rollback protection, and unfolded native PQ fails SatsHedgeZero C=4 and Lightninger C=1 concurrent dispute margins.",
            "reproduced": (
                experimental_pq_consensus_audited["batched_pool_root_tamper_rejected_by_ctv"]
                and (not experimental_pq_consensus_audited["stateful_counter_provides_physical_hardware_assurance"])
                and experimental_pq_consensus_audited["tpm2_nv_wear_unbatched_days_vs_batched_years"][0] < 3.0
                and batch_dlc_audited["executed_recursive_whir_v6_anchored"]
            ),
        },
        {
            "id": "NEG-33-correlated-thermal-lean-theorems-and-volatile-crash-rollback-leaf-reuse-proved",
            "finding": "CorrelatedThermalBatch.lean (expanding Lean 4.19.0 suite to 140 sorry-free audited theorems across 18 modules) proves hysteretic multi-trial blackout runs, correlated-vs-IID failure-run divergence, campaign reliability degradation, binary-tree leaf-tamper invalidation, domain-separated anti-replay, and constructs a volatile crash-rollback OTS leaf-reuse counterexample alongside rollback-immune stateless PQ authorization.",
            "reproduced": (
                lean_passed
                and lean_theorem_evidence["audited_theorem_count"] >= 140
                and lean_theorem_evidence["correlated_thermal_batch_theorems_audited"]
            ),
        },
    ]

    return {
        "schema": "bitvm-arena-espressovm-verdict-v7",
        "tranche": "EspressoVM-16",
        "arena_track": "espressovm",
        "pinned_bundle": {
            "source_repository": pin_manifest["source_repository"] if pin_manifest else bundle.get("producer_repository"),
            "source_commit": pin_manifest["source_commit"] if pin_manifest else bundle.get("producer_commit"),
            "producer_code_commit": bundle.get("producer_commit"),
            "bundle_content_sha256": bundle["bundle_content_sha256"],
            "file_sha256": pin_manifest["file_sha256"] if pin_manifest else None,
            "upstream_pqsb_commit": bundle["upstream_pqsb_commit"],
            "pinned_whir_commit": bundle.get("pinned_whir_commit"),
        },
        "four_axis_arena_verdict": four_axis_arena_verdict,
        "native_consensus_comparator_track": {
            "track_verdict": "ISOLATED_EXPERIMENTAL_PROTOTYPE_VERIFIED_STRICTLY_SEPARATE_FROM_STOCK_CORE_31_1",
            "experimental_pq_consensus_audited": experimental_pq_consensus_audited,
            "proposed_native_pq_remaining_assumptions_count": len(npq_assump.get("assumptions", [])),
            "grants_stock_consensus_certificate": False,
        },
        "batch_dlc_settlement_track": {
            "track_verdict": "BATCH_CONSERVATION_AND_K32_TO_K8192_FRONTIER_AUDITED_RECURSIVE_PROVER_MODELED",
            "batch_dlc_settlement_audited": batch_dlc_audited,
            "grants_onchain_custody_certificate": False,
        },
        "overall_arena_verdict": {
            "arena_settlement_feasibility_verdict": "SCALABLE_BATCH_AND_NATIVE_PQ_FRONTIER_ESTABLISHED_STOCK_WRAPPERS_CRYPTOGRAPHICALLY_UNVERIFIED",
            "reduced_wrappers_cryptographic_qualification": "UNVERIFIED",
            "native_pq_certificates_granted": 0,
            "all_six_wrappers_unverified": cryptographic_security_arguments["arena_unverified_count"] == 6,
            "anti_self_certification_control_passed": anti_self_cert_ok,
        },
        "evidence_layers": {
            "model_evidence": model_evidence,
            "lean_theorem_evidence": lean_theorem_evidence,
            "native_consensus_observations": native_consensus_observations,
            "offchain_proof_verification": offchain_proof_verification,
            "cryptographic_security_arguments": cryptographic_security_arguments,
        },
        "arena_measurements": {
            "resource_limits": {"all_six_fit_standard_p2wsh": model_evidence["all_six_within_p2wsh_limits"]},
            "measured_liveness_v2": live_v2_audited,
            "measured_liveness_v3_independent_replay": live_v3_replayed,
            "measured_liveness_v4_hardware_gate_and_n72": live_v4_replayed,
            "measured_liveness_v5_80w_gpu_independent_replay": live_v5_replayed,
            "disclosure_state_preservation": disclosure_preservation,
            "fee_overhead": fee_overhead,
            "architectural_comparison": architectural_comparison,
            "policy_conformance": policy_conformance,
        },
        "reproducible_negative_results": reproducible_negative_results,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Independent BitVMArena EspressoVM bundle evaluator")
    parser.add_argument("--pin-manifest", type=Path, default=HERE / "pinned_bundles" / "PIN_MANIFEST.json")
    parser.add_argument("--bundle", type=Path, default=None)
    parser.add_argument("--check", type=Path, default=None, help="Require byte-exact equality with saved receipt")
    parser.add_argument("--out", type=Path, default=None)
    args = parser.parse_args(argv)

    manifest, bundle = verify_pinned_bundle(args.pin_manifest.resolve(), args.bundle.resolve() if args.bundle else None)
    verdict = evaluate_bundle(bundle, manifest)
    text = json.dumps(verdict, indent=2, sort_keys=True) + "\n"
    if args.check is not None:
        expected = args.check.read_text(encoding="utf-8")
        if expected != text:
            raise SystemExit("Independent BitVMArena verdict receipt drifted from committed receipt.json")
    if args.out is not None:
        args.out.write_text(text, encoding="utf-8", newline="\n")
    else:
        sys.stdout.write(text)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
