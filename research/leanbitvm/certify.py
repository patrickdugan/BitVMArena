"""Generate a host-owned, exact deadline certificate; execute Lean to verify it."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import subprocess

HERE = Path(__file__).resolve().parent
PIN = "4.19.0"
MAX_BLOCKS = 10**9

def bounded_nat(value):
    if type(value) is not int or not 0 <= value <= MAX_BLOCKS:
        raise ValueError("expected a bounded natural number of blocks")
    return value

def certificate(source, window, stages, boundary):
    window = bounded_nat(window)
    if len(stages) != 4:
        raise ValueError("four stage bounds required")
    stages = tuple(bounded_nat(x) for x in stages)
    if boundary not in {"strict", "inclusive"}:
        raise ValueError("unknown boundary")
    good = sum(stages) < window if boundary == "strict" else sum(stages) <= window
    predicate = "strictCheck" if boundary == "strict" else "inclusiveCheck"
    args = ", ".join(map(str, stages))
    result = str(good).lower()
    generated = source + (
        "\nnamespace LeanBitVM\n"
        f"def submittedBudget : Latency := ⟨{args}⟩\n"
        f"example : {predicate} submittedBudget {window} = {result} := by decide\n"
        "end LeanBitVM\n"
    )
    return generated, good

def digest(data):
    return hashlib.sha256(data).hexdigest()

def run(args):
    source = (HERE / "Envelope.lean").read_bytes()
    stages = [args.data, args.evaluation, args.broadcast, args.inclusion]
    generated, good = certificate(source.decode("utf-8"), args.window, stages, args.boundary)
    out = args.out.resolve()
    out.mkdir(parents=True, exist_ok=False)
    claim = out / "Certificate.lean"
    claim.write_bytes(generated.encode("utf-8"))
    receipt = {
        "evidence": "abstract-deadline-model",
        "model_sha256": digest(source),
        "certificate_sha256": digest(claim.read_bytes()),
        "window_blocks": args.window,
        "stage_bounds_blocks": stages,
        "boundary": args.boundary,
        "predicted_pass": good,
        "kernel_checked": False,
        "status": "LEAN_UNVERIFIED",
        "lean_pin": PIN,
        "assumptions": [
            "Each submitted stage number is an independently justified upper bound.",
            "A valid dispute path is available and uses this deadline convention.",
            "The funded target, spending conditions and chain semantics are authenticated elsewhere.",
        ],
    }
    try:
        version = subprocess.run([args.lean, "--version"], cwd=HERE,
                                 text=True, capture_output=True, timeout=30, check=False)
        receipt["lean_version"] = version.stdout.strip()
        if version.returncode or not re.search(r"\bversion " + re.escape(PIN) + r"\b", version.stdout):
            receipt["error"] = "Lean version unavailable or does not match pin"
        else:
            check = subprocess.run([args.lean, str(claim)], cwd=HERE,
                                   text=True, capture_output=True, timeout=180, check=False)
            receipt["lean_exit"] = check.returncode
            log = check.stdout + check.stderr
            (out / "lean.log").write_text(log, encoding="utf-8")
            # The checked file is host-generated. Reject placeholders and
            # admitted axioms instead of accepting a successful elaboration alone.
            disallowed = re.search(r"\bsorryAx\b|\bdeclaration uses 'sorry'\b|\buses 'sorry'\b", log)
            if check.returncode == 0 and not disallowed:
                receipt["kernel_checked"] = True
                receipt["status"] = "BOUND_PASS" if good else "BOUND_FAIL"
            else:
                receipt["error"] = "Lean compilation or axiom audit failed"
    except (OSError, subprocess.TimeoutExpired) as exc:
        receipt["error"] = str(exc)
    (out / "receipt.json").write_text(json.dumps(receipt, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(receipt, indent=2))
    return 0 if receipt["status"] == "BOUND_PASS" else (1 if receipt["kernel_checked"] else 2)

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--window", type=int, required=True)
    for stage in ("data", "evaluation", "broadcast", "inclusion"):
        parser.add_argument("--" + stage, type=int, required=True)
    parser.add_argument("--boundary", choices=("strict", "inclusive"), default="strict")
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--lean", default="lean")
    return run(parser.parse_args())

if __name__ == "__main__":
    raise SystemExit(main())
