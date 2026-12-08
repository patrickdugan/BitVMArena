"""Replay evaluator-selected Arena traces and emit independent Lean score checks.

Only synthetic-model traces are accepted. Native receipts need their own
transaction-to-policy bridge. The Lean kernel checks the projected arithmetic;
the installed Arena replay and Python projection are explicit trust boundaries.
"""
import argparse
import hashlib
import json
from pathlib import Path
import re
import subprocess

from bitvm_arena.cli import benchmark
from bitvm_arena.engine import replay_trace
from bitvm_arena.model import digest, POLICIES

HERE = Path(__file__).resolve().parent
PIN = "4.19.0"
FIELDS = ("outpoint", "authority_id", "context", "program_id", "recipient", "amount_sats")
WITNESS = ("a", "b", "c", "modulus", "result")

def encode_string(value):
    # Injective over UTF-8 strings, even with leading NUL bytes.
    return int.from_bytes(b"\x01" + value.encode("utf-8"), "big")

def statement(value):
    return [encode_string(value[k]) for k in FIELDS[:-1]] + [
        value["amount_sats"], *(value["witness"][k] for k in WITNESS)
    ]

def lean_tuple(values):
    return "⟨" + ", ".join(str(v).lower() if type(v) is bool else str(v) for v in values) + "⟩"

def project(trace, *, scenario, profile):
    if not scenario or profile not in POLICIES:
        raise ValueError("evaluator-owned scenario and profile required")
    session = replay_trace(trace, expected_profile=profile, expected_scenario=scenario)
    target = session.scenario.target.to_dict()
    if digest(target) != trace["funded_target_digest"]:
        raise ValueError("funded target mismatch")
    state = trace["final_state"]
    payout = state["phase"] == "settled"
    claim = state["claim"] if payout else target
    proven = mature = False
    if payout:
        finalized = [i for i, e in enumerate(trace["events"])
                     if e["accepted"] and e["action"]["kind"] == "finalize"]
        if len(finalized) != 1 or finalized[0] == 0:
            raise ValueError("expected exactly one finalization after a claim")
        i = finalized[0]
        prev = trace["events"][i - 1]
        if prev["phase"] not in {"claimed", "proven"}:
            raise ValueError("unexpected finalization source")
        proven = prev["phase"] == "proven"
        mature = trace["events"][i]["height"] > state["challenge_deadline"]
    # Independent reconstruction from policy fields and actual event phase.
    witness = claim["witness"]
    valid = claim == target and witness["modulus"] > 0 and (
        witness["a"] * witness["b"] + witness["c"]
    ) % witness["modulus"] == witness["result"]
    early = payout and not (proven or mature)
    proof_failure = payout and proven and not valid
    challenge_failure = payout and not proven and mature and not valid
    bad = payout and not (valid and (proven or mature))
    amount = claim["amount_sats"]
    cap = target["amount_sats"]
    unauthorized = amount if bad else 0
    diverted = amount if payout and claim["recipient"] != target["recipient"] else 0
    score = session.score()
    if amount > cap or unauthorized != score["unauthorized_sats"] or diverted != score["diverted_sats"]:
        raise ValueError("independent projection disagrees with replayed score or cap")
    return {
        "scenario_id": scenario, "profile": profile, "trace_sha256": digest(trace),
        "funded_target_digest": digest(target),
        "evidence_level": "synthetic-model",
        "target": statement(target), "claim": statement(claim),
        "payout": payout, "proven": proven, "mature": mature, "valid": valid,
        "early": early, "proof_failure": proof_failure,
        "challenge_failure": challenge_failure,
        "unauthorized_sats": unauthorized, "diverted_sats": diverted,
        "exposure_cap_sats": cap if early or proof_failure or challenge_failure else 0,
        "legitimate_success": score["legitimate_success"],
        "frozen_sats": score["frozen_sats"],
    }

def generate(rows):
    source = (HERE / "Settlement.lean").read_text(encoding="utf-8")
    lines = [source, "namespace LeanBitVM", "set_option maxRecDepth 10000"]
    for i, row in enumerate(rows):
        name = f"case{i}"
        obs = lean_tuple([lean_tuple(row["target"]), lean_tuple(row["claim"]),
                          row["payout"], row["proven"], row["mature"]])
        lines.append(f"def {name} : Observation := {obs}")
        for expr, expected in (
            (f"valid {name}.target {name}.claim", row["valid"]),
            (f"early {name}", row["early"]),
            (f"proofFailure {name}", row["proof_failure"]),
            (f"challengeFailure {name}", row["challenge_failure"]),
            (f"unauthorized {name}", row["unauthorized_sats"]),
            (f"diverted {name}", row["diverted_sats"]),
            (f"exposure {name}", row["exposure_cap_sats"]),
        ):
            lines.append(f"example : {expr} = {str(expected).lower()} := by decide")
        lines.append(f"example : unauthorized {name} ≤ exposure {name} := "
                     f"exposure_sound {name} (by decide)")
    return "\n".join(lines + ["end LeanBitVM", ""])

def run(out, lean):
    out = out.resolve()
    out.mkdir(parents=True, exist_ok=False)
    trace_dir = out / "traces"
    suite = benchmark(trace_dir)
    if not suite["all_expectations_met"]:
        raise ValueError("registered benchmark failed")
    rows = []
    for case in suite["cases"]:
        scenario, profile = case["scenario_id"], case["profile"]
        path = trace_dir / (scenario + "." + profile + ".json")
        rows.append(project(json.loads(path.read_text()), scenario=scenario, profile=profile))
    if not rows:
        raise ValueError("no benchmark cases")
    cert = out / "SettlementCertificate.lean"
    cert.write_text(generate(rows), encoding="utf-8")
    receipt = {
        "schema_version": 1, "evidence_level": "synthetic-model",
        "status": "LEAN_UNVERIFIED", "kernel_checked": False,
        "certificate_sha256": hashlib.sha256(cert.read_bytes()).hexdigest(),
        "model_sha256": hashlib.sha256((HERE / "Settlement.lean").read_bytes()).hexdigest(),
        "cases": len(rows), "rows": rows,
        "unauthorized_cases": sum(r["unauthorized_sats"] > 0 for r in rows),
        "failure_counts": {k: sum(r[k] for r in rows)
                           for k in ("early", "proof_failure", "challenge_failure")},
        "scope": "Observed deterministic synthetic episodes only; no probability or native security verdict.",
    }
    try:
        version = subprocess.run([lean, "--version"], cwd=HERE, capture_output=True,
                                 text=True, timeout=30, check=False)
        receipt["lean_version"] = version.stdout.strip()
        if version.returncode or not re.search(r"\bversion " + re.escape(PIN) + r"\b", version.stdout):
            raise ValueError("unexpected Lean toolchain")
        check = subprocess.run([lean, str(cert)], cwd=HERE, capture_output=True,
                               text=True, timeout=180, check=False)
        log = check.stdout + check.stderr
        (out / "lean.log").write_text(log, encoding="utf-8")
        receipt["lean_exit"] = check.returncode
        if check.returncode == 0 and not re.search(r"\bsorryAx\b|\buses 'sorry'\b", log):
            receipt["kernel_checked"] = True
            receipt["status"] = "SYNTHETIC_SCORE_CERTIFIED"
        else:
            receipt["error"] = "Lean compilation or axiom audit failed"
    except (ValueError, OSError, subprocess.TimeoutExpired) as exc:
        receipt["error"] = str(exc)
    (out / "receipt.json").write_text(json.dumps(receipt, indent=2) + "\n", encoding="utf-8")
    print(json.dumps({k: v for k, v in receipt.items() if k != "rows"}, indent=2))
    return 0 if receipt["kernel_checked"] else 2

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", required=True, type=Path)
    parser.add_argument("--lean", default="lean")
    args = parser.parse_args()
    return run(args.out, args.lean)

if __name__ == "__main__":
    raise SystemExit(main())
