"""CLI for the BitVMArena WHIR-GPU-ZOO-02 Comparative Compiler Laboratory.

Subcommands:
  audit     -- fail-closed audit of the archived ZOO-02 registry, Pareto frontier, and regtest receipt
  variants  -- list registered verifier architectures with evidence class, setup cost, and flags
  pareto    -- show stock-Bitcoin vs conditional Pareto frontiers and 10x/100x/1,000x thresholds
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Sequence

from verifier_zoo import zoo
from verifier_zoo.compiler_lab import economics

DEFAULT_REGISTRY = zoo.ROOT / "evidence" / "whir_gpu_zoo_02_variant_registry.json"
DEFAULT_PARETO = zoo.ROOT / "evidence" / "whir_gpu_zoo_02_pareto_frontier.json"
DEFAULT_REGTEST = zoo.ROOT / "evidence" / "whir_gpu_zoo_02_regtest_dispute.json"


def _load(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


def main(argv: Sequence[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    sub = ap.add_subparsers(dest="cmd", required=True)

    for name in ("audit", "variants", "pareto"):
        p = sub.add_parser(name)
        p.add_argument("--registry", type=Path, default=DEFAULT_REGISTRY)
        p.add_argument("--pareto", type=Path, default=DEFAULT_PARETO)
        p.add_argument("--regtest", type=Path, default=DEFAULT_REGTEST)

    args = ap.parse_args(argv)
    reg = _load(args.registry)
    par = _load(args.pareto)

    if args.cmd == "audit":
        summary = economics.audit_zoo02_artifacts(reg, par)
        rt = _load(args.regtest)
        zoo.require(rt.get("stock_consensus_only") is True, "regtest must be stock_consensus_only")
        zoo.require(rt.get("production_ready") is False, "regtest production_ready must be false")
        zoo.require(rt.get("funded_verdict_binding") is False, "regtest funded_verdict_binding must be false")
        summary["regtest_stock_consensus_only"] = True
        print(json.dumps(summary, indent=2, sort_keys=True))
        return 0

    if args.cmd == "variants":
        rows = []
        for v in reg["variants"]:
            cb = v["cost_breakdown"]
            rows.append({
                "variant_id": v["variant_id"],
                "evidence_class": v["evidence_class"],
                "whir_profile": v["whir_profile"],
                "soundness_assumption": v["soundness_assumption"],
                "offline_setup_tib": cb["per_settlement_offline_setup_tib"],
                "reduction_vs_naive_x": v["reduction_vs_naive_333tib_x"],
                "worst_case_dispute_mib": cb["worst_case_dispute_bandwidth_mib"],
                "bitcoin_dispute_wu": cb["bitcoin_dispute_weight_units"],
                "requires_bitcoin_consensus_extension": v["requires_bitcoin_consensus_extension"],
                "requires_additional_crypto_assumptions": v["requires_additional_crypto_assumptions"],
                "production_ready": v["production_ready"],
                "funded_verdict_binding": v["funded_verdict_binding"],
            })
        print(json.dumps({"variant_count": len(rows), "variants": rows}, indent=2, sort_keys=True))
        return 0

    if args.cmd == "pareto":
        out = {
            "objective_dimensions_minimize": par["objective_dimensions_minimize"],
            "pareto_frontier_stock_bitcoin_no_unproven_assumptions": par[
                "pareto_frontier_stock_bitcoin_no_unproven_assumptions"
            ],
            "pareto_frontier_all_variants_including_conditional": par[
                "pareto_frontier_all_variants_including_conditional"
            ],
            "f5_reduction_threshold_analysis": par["f5_reduction_threshold_analysis"],
            "production_ready": par["production_ready"],
            "funded_verdict_binding": par["funded_verdict_binding"],
        }
        print(json.dumps(out, indent=2, sort_keys=True))
        return 0

    return 2


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
