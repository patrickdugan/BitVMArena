"""Scoped sample coverage for the verifier zoo. No universal qualification."""
from __future__ import annotations

import argparse
import json
import re
from pathlib import Path

try:
    from . import zoo
except ImportError:
    import zoo

# A mapping means a sampled observation relevant to an axis, not full coverage.
# Cross-opcode pooled controls cannot establish per-opcode coverage.
CONTRACTS = {
    "set-constant-local": {
        "whir.v2.candidate.set-const-u0": {
            "honest_reference_parity": "four real pins, honest and coherent sticky-false",
            "semantic_negative": "four pins x fourteen named successor/ROM negatives",
            "authenticated_context": "fixed ROM pin and altered code path/flags only",
            "cost_and_resource": "counted local non-free gates only",
        },
    },
    "proof-read-local": {
        "whir.v2.candidate.proof-read-word": {
            "honest_reference_parity": "two real pins and synthetic local variants",
            "semantic_negative": "two pins x twenty-two named negatives",
            "canonical_encoding_bounds": "eight offsets, cursor bounds, committed noncanonical word",
            "authenticated_context": "in-range proof chunk/path/root and ROM mutation samples",
            "cost_and_resource": "counted local non-free gates only",
        },
    },
    "constant-macro-0": {
        "whir.v2.macro.shared": {
            "honest_reference_parity": "window 0 baseline arm and registered verdict",
            "semantic_negative": "window 0 baseline macro controls",
            "authenticated_context": "window 0 ROM and boundary mutation samples",
            "cost_and_resource": "window 0 counted gates and actual ciphertext",
            "fresh_garbling_parity": "two ordinary same-process public garblings",
        },
        "whir.v2.macro.set-constant": {
            "honest_reference_parity": "window 0 candidate arm and registered verdict",
            "semantic_negative": "window 0 candidate macro controls",
            "authenticated_context": "window 0 ROM and boundary mutation samples",
            "cost_and_resource": "window 0 counted gates and actual ciphertext",
            "fresh_garbling_parity": "two ordinary same-process public garblings",
        },
    },
    "constant-macro-32": {
        "whir.v2.macro.shared": {
            "honest_reference_parity": "unchanged window 32 control",
            "semantic_negative": "window 32 endpoint and interior controls",
            "cost_and_resource": "window 32 counted gates only",
        },
        "whir.v2.macro.set-constant": {
            "honest_reference_parity": "no-specialization window 32 control",
            "semantic_negative": "window 32 endpoint and interior controls",
            "cost_and_resource": "window 32 counted gates only; zero replacements",
        },
    },
    **{
        f"operation-ledger-{start}": {
            target: {
                "honest_reference_parity": f"window {start} honest and registered verdict",
                "semantic_negative": f"window {start} endpoint mutation only",
                "cost_and_resource": f"window {start} measured macro non-free gates",
            }
            for target in ("whir.v2.macro.repeated", "whir.v2.macro.shared")
        } for start in (0, 32)
    },
    **{
        f"rom-constant-{start}": {
            "whir.v2.macro.rom-constant": {
                "honest_reference_parity": f"window {start} registered verdict",
                "semantic_negative": f"window {start} eleven named mutations",
                "authenticated_context": f"window {start} original ROM field and code-path controls",
                "cost_and_resource": f"window {start} measured gate count; candidate retired",
            },
        } for start in (0, 32)
    },
}


# Exact, individually identified local rows in the two operation-ledger windows.
# Their endpoint mutations apply to the macro, not to every local opcode.
for start, names in ((0, ("reg-route","set-const-u0")),
                     (32, ("branch","proof-read-word","assert-u-eq-mem","r-alu"))):
    for name in names:
        CONTRACTS[f"operation-ledger-{start}"][f"whir.v2.pinned.{name}"] = {
            "honest_reference_parity": f"window {start} individually pinned native/circuit honest local rows",
            "cost_and_resource": f"window {start} exact per-opcode local non-free counts; estimated bytes only",
        }


def check_contracts(catalog):
    suites = {s["id"] for s in catalog["suites"]}
    targets = {r["id"]: r for r in catalog["targets"]}
    for sid, mapping in CONTRACTS.items():
        zoo.require(sid in suites, "unregistered evidence suite")
        for target, axes in mapping.items():
            zoo.require(target in targets and sid in targets[target]["suites"], "unregistered target link")
            zoo.require(set(axes) <= set(targets[target]["stress_axes"]), "unknown coverage axis")
            zoo.require(all(isinstance(v, str) and v for v in axes.values()), "missing scope")


def upstream_samples(catalog):
    data = json.loads((zoo.ROOT / "upstream_evidence.json").read_text(encoding="utf-8"))
    zoo.require(data["schema"] == "bitvm-arena/verifier-zoo-upstream-evidence/v1", "upstream schema")
    suites = {s["id"]: s for s in catalog["suites"]}
    samples = []
    seen = set()
    for e in data["results"]:
        sid = e["suite"]
        zoo.require(sid in suites and sid not in seen, "upstream inventory")
        seen.add(sid)
        zoo.require(e["evidence_level"] == "upstream_log_derived_public_fixture" and
                    e["run_id"] == suites[sid]["upstream_run"], "upstream identity")
        summary = zoo.audit_receipt(suites[sid], e["receipt"])
        samples.append({"suite":sid, "level":e["evidence_level"], "source_revision":e["source_revision"],
                        "run_id":e["run_id"],"summary":summary})
    zoo.require(seen == set(suites), "incomplete upstream sample set")
    return samples


def check_replay(catalog, data):
    """Check the structure and scoped metrics of an Arena replay receipt.

    This is a content audit; a file by itself does not authenticate its author
    or prove execution. Use only evaluator-owned outputs or checked CI provenance.
    """
    zoo.require(data["schema"] == "bitvm-arena/verifier-zoo-replay/v1", "replay schema")
    zoo.require(data["source_revision"] == catalog["source"]["commit"], "replay source")
    zoo.require(data["catalog_sha256"] == zoo.sha256_file(zoo.ROOT/"catalog.json"), "catalog digest")
    zoo.require(data["production_ready"] is False and data["funded_verdict_binding"] is False, "scope flags")
    suites = {s["id"]:s for s in catalog["suites"]}
    prior = {s["suite"]:s["summary"] for s in upstream_samples(catalog)}
    samples, failures = [], []
    seen = set()
    zoo.require(bool(data["results"]), "empty replay")
    for row in data["results"]:
        sid = row["suite"]
        zoo.require(sid in suites and sid not in seen, "replay suite inventory")
        seen.add(sid)
        zoo.require(row["source_revision"] == catalog["source"]["commit"], "row source")
        if row["status"] == "failed":
            zoo.require(row["evidence_level"] == "arena_replay_failure", "failure level")
            failures.append({"suite":sid,"reason":row["reason"]})
            continue
        zoo.require(row["status"] == "passed" and row["evidence_level"] == "arena_replayed_public_fixture", "replay level")
        zoo.require(row["production_ready"] is False and row["funded_verdict_binding"] is False, "row scope")
        for key in ("binary_sha256","cargo_lock_sha256","test_output_sha256"):
            zoo.require(re.fullmatch(r"[0-9a-f]{64}", row[key]), "missing digest")
        zoo.require(row["test_filter"] == suites[sid]["filter"] and row["fixture_env"] == suites[sid]["env"], "fixture identity")
        zoo.require(row["summary"] == prior[sid], "matched summary drift")
        samples.append({"suite":sid,"level":"arena_replay_receipt_content_checked",
                        "source_revision":row["source_revision"],"binary_sha256":row["binary_sha256"]})
    zoo.require(data["all_passed"] is (not failures), "aggregate result mismatch")
    return samples, failures


def coverage(catalog, replay_receipts=()):
    check_contracts(catalog)
    samples = upstream_samples(catalog)
    failures = []
    for data in replay_receipts:
        observed, errors = check_replay(catalog,data)
        samples.extend(observed)
        failures.extend(errors)
    cells = {(cell["target"],cell["axis"]): {**cell,"samples":[]} for cell in zoo.plan(catalog)["cells"]}
    for sample in samples:
        sid = sample["suite"]
        for target, axes in CONTRACTS.get(sid,{}).items():
            for axis, scope in axes.items():
                row = {k:v for k,v in sample.items() if k!="summary"}
                row["scope"] = scope
                cells[(target,axis)]["samples"].append(row)
    values = list(cells.values())
    return {"schema":"bitvm-arena/verifier-zoo-coverage/v1",
            "source_revision":catalog["source"]["commit"],"target_count":len(catalog["targets"]),
            "cell_count":len(values),"open_cells":len(values),
            "cells_with_upstream_samples":sum(any(x["level"].startswith("upstream") for x in c["samples"]) for c in values),
            "cells_with_replay_receipt_content_checked":sum(any(x["level"]=="arena_replay_receipt_content_checked" for x in c["samples"]) for c in values),
            "cells_without_samples":sum(not c["samples"] for c in values),
            "replay_failures":failures,"cells":values,
            "scope":"Finite sample map; no cell is qualified or closed. Imported replay files need independent provenance."}


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--replay-receipt",action="append",default=[],type=Path)
    args=parser.parse_args()
    receipts=[json.loads(path.read_text(encoding="utf-8")) for path in args.replay_receipt]
    print(json.dumps(coverage(zoo.load_catalog(),receipts),indent=2))


if __name__=="__main__":
    main()
