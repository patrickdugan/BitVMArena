"""Scoped sample coverage for the verifier zoo. No universal qualification."""
from __future__ import annotations

import argparse
import json
import re
from pathlib import Path

# Also support the existing direct-script CLI invocation.
if not __package__:
    import sys
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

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


def panel_samples(catalog, data):
    """Content-check an Arena-authored panel; provenance is checked separately."""
    from verifier_zoo.fresh_fixtures import panel
    require=zoo.require
    require(data["schema"]=="bitvm-arena/zoo-fixtures01/v1", "panel receipt schema")
    require(data["source_revision"]==catalog["source"]["commit"], "panel source pin")
    require(data["overlay_sha256"]==zoo.sha256_file(panel.HERE/"zoo_fixtures01.rs"), "panel overlay pin")
    require(data["evidence_level"]=="arena_authored_public_fixture_panel", "panel evidence level")
    require(data["source_clean_after"] is True and data["all_passed"] is True, "panel completion")
    require(all(data[k] is False for k in ("new_proof_roots","production_ready","funded_verdict_binding")), "panel scope")
    require([r["fixture"] for r in data["results"]]==list(panel.PINS), "panel fixture inventory")
    kinds=("poseidon2-w16","poseidon2-w24","quintic-arith","whir-fold","merkle-opening","mem-and-transcript")
    ids={r["id"]:r for r in catalog["targets"]}
    opids={(r["id"].split(".")[2],r["opcode"]):r["id"]
           for r in catalog["targets"] if r["unit"]=="opcode_coverage"}
    axes={
        "honest_reference_parity":"honest local transition against native reference",
        "semantic_negative":"recomputed incorrect successor step index only",
        "authenticated_context":"changed code-path bit only",
        "cost_and_resource":"counted non-free gates; ciphertext bytes estimated",
    }
    samples=[]
    for result in data["results"]:
        fixture=result["fixture"]
        require(result["status"]=="passed", "panel fixture failed")
        require(result["summary"]==panel.audit(result["receipt"],fixture), "panel summary drift")
        for key in ("binary_sha256","lock_sha256"):
            require(re.fullmatch(r"[0-9a-f]{64}",result[key]), "panel binary/lock digest")
        require(type(result["peak_process_rss_kib"]) is int and result["peak_process_rss_kib"]>0, "panel RSS")
        for row in result["receipt"]["rows"]:
            for arm in row["arms"]:
                targets=[]
                if arm["mode"]=="generic":
                    targets.append("whir.v2.kind."+kinds[row["kind"]])
                if row["kind"]==5:
                    family="generic" if arm["mode"]=="generic" else "pinned"
                    targets.append(opids[(family,row["opcode"])])
                for target in targets:
                    require(target in ids and set(axes)<=set(ids[target]["stress_axes"]), "panel target link")
                    for axis,scope in axes.items():
                        samples.append({"target":target,"axis":axis,"suite":"zoo-fixtures01",
                            "level":"arena_panel_receipt_content_checked","source_revision":data["source_revision"],
                            "binary_sha256":result["binary_sha256"],"fixture":fixture,
                            "step":row["step"],"pc":row["pc"],"selection":row["selection"],
                            "mode":arm["mode"],"scope":scope,"nonfree":arm["nonfree"]})
    return samples


def garbling_samples(catalog, data):
    """Map same-process public fixture measurements only to exercised local arms."""
    from verifier_zoo.garbling import panel
    require=zoo.require
    require(data["schema"]=="bitvm-arena/zoo-garbling01/v1", "garbling receipt schema")
    require(data["source_revision"]==catalog["source"]["commit"], "garbling source pin")
    require(data["overlay_sha256"]==zoo.sha256_file(panel.HERE/"zoo_garbling01.rs"), "garbling overlay pin")
    require(data["archived_panel_sha256"]==zoo.sha256_file(panel.ARCHIVE), "garbling reference archive pin")
    require(data["evidence_level"]=="arena_public_fixture_garbling_panel", "garbling evidence level")
    require(data["source_clean_after"] is True and data["all_passed"] is True, "garbling completion")
    require(all(data[k] is False for k in ("new_proof_roots","production_ready","funded_verdict_binding")), "garbling scope")
    result=data["result"]
    require(result["status"]=="passed", "garbling result failed")
    require(result["summary"]==panel.audit(result["receipt"]), "garbling summary drift")
    for key in ("binary_sha256","lock_sha256","test_log_sha256"):
        require(isinstance(result[key],str) and re.fullmatch(r"[0-9a-f]{64}",result[key]), "garbling digest")
    require(type(result["peak_process_rss_kib"]) is int and result["peak_process_rss_kib"]>0,"garbling RSS")
    kinds=("poseidon2-w16","poseidon2-w24","quintic-arith","whir-fold","merkle-opening","mem-and-transcript")
    ids={r["id"]:r for r in catalog["targets"]}
    opids={(r["id"].split(".")[2],r["opcode"]):r["id"]
           for r in catalog["targets"] if r["unit"]=="opcode_coverage"}
    samples=[]
    for row in result["receipt"]["rows"]:
        for arm in row["arms"]:
            targets=[]
            if arm["mode"]=="generic":
                targets.append("whir.v2.kind."+kinds[row["kind"]])
            if row["kind"]==5:
                family="generic" if arm["mode"]=="generic" else "pinned"
                targets.append(opids[(family,row["opcode"])])
            for target in targets:
                for axis,scope in (
                    ("fresh_garbling_parity","two fresh same-process public fixture garblings; honest and incorrect successor step"),
                    ("cost_and_resource","actual serialized ciphertext bytes per local invocation; count and commitment readback checked")):
                    require(target in ids and axis in ids[target]["stress_axes"], "garbling target link")
                    samples.append({"target":target,"axis":axis,"suite":"zoo-garbling01",
                        "level":"arena_garbling_receipt_content_checked","source_revision":data["source_revision"],
                        "binary_sha256":result["binary_sha256"],"fixture":panel.FIXTURE,
                        "step":row["step"],"pc":row["pc"],"mode":arm["mode"],"scope":scope,
                        "nonfree":arm["nonfree"],"estimated_bytes":arm["estimated_bytes"],
                        "actual_ciphertext_bytes":arm["controls"][0]["ciphertext_bytes"],
                        "fresh_garblings":2})
    return samples


def coverage(catalog, replay_receipts=(), panel_receipts=(), garbling_receipts=()):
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
    for receipt in panel_receipts:
        for sample in panel_samples(catalog,receipt):
            cells[(sample["target"],sample["axis"])]["samples"].append(
                {k:v for k,v in sample.items() if k not in ("target","axis")})
    for receipt in garbling_receipts:
        for sample in garbling_samples(catalog,receipt):
            cells[(sample["target"],sample["axis"])]["samples"].append(
                {k:v for k,v in sample.items() if k not in ("target","axis")})
    values = list(cells.values())
    return {"schema":"bitvm-arena/verifier-zoo-coverage/v1",
            "source_revision":catalog["source"]["commit"],"target_count":len(catalog["targets"]),
            "cell_count":len(values),"open_cells":len(values),
            "cells_with_upstream_samples":sum(any(x["level"].startswith("upstream") for x in c["samples"]) for c in values),
            "cells_with_replay_receipt_content_checked":sum(any(x["level"]=="arena_replay_receipt_content_checked" for x in c["samples"]) for c in values),
            "cells_with_panel_receipt_content_checked":sum(any(x["level"]=="arena_panel_receipt_content_checked" for x in c["samples"]) for c in values),
            "cells_with_garbling_receipt_content_checked":sum(any(x["level"]=="arena_garbling_receipt_content_checked" for x in c["samples"]) for c in values),
            "cells_with_arena_receipt_content_checked":sum(any(x["level"] in ("arena_replay_receipt_content_checked","arena_panel_receipt_content_checked","arena_garbling_receipt_content_checked") for x in c["samples"]) for c in values),
            "cells_without_samples":sum(not c["samples"] for c in values),
            "replay_failures":failures,"cells":values,
            "scope":"Finite sample map; no cell is qualified or closed. Imported replay files need independent provenance."}


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--replay-receipt",action="append",default=[],type=Path)
    parser.add_argument("--panel-receipt",action="append",default=[],type=Path)
    parser.add_argument("--garbling-receipt",action="append",default=[],type=Path)
    parser.add_argument("--archived",action="store_true",help="include repository-owned archived receipts")
    args=parser.parse_args()
    receipts=[json.loads(path.read_text(encoding="utf-8")) for path in args.replay_receipt]
    panels=[json.loads(path.read_text(encoding="utf-8")) for path in args.panel_receipt]
    garblings=[json.loads(path.read_text(encoding="utf-8")) for path in args.garbling_receipt]
    if args.archived:
        for name in ("replay01_hosted.json","replay02_hosted.json"):
            receipts.append(json.loads((zoo.ROOT/"evidence"/name).read_text(encoding="utf-8"))["receipt"])
        panels.append(json.loads((zoo.ROOT/"evidence/fixtures01_hosted.json").read_text(encoding="utf-8"))["receipt"])
        garblings.append(json.loads((zoo.ROOT/"evidence/garbling01_hosted.json").read_text(encoding="utf-8"))["receipt"])
    print(json.dumps(coverage(zoo.load_catalog(),receipts,panels,garblings),indent=2))


if __name__=="__main__":
    main()
