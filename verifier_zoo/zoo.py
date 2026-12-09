#!/usr/bin/env python3
"""Pinned public-fixture verifier inventory and explicit, offline-by-default replay."""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import subprocess
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent
PIN = "c206024010dd04d505f89e2802d5b4b87a0e8574"
ALLOWED_TARGETS = {"whir_bitvm", "trace05c_opcode_specialization",
                   "trace05c_pinned_rom", "trace08b_operation_ledger"}
ALLOWED_MARKERS = {"TRACE08A_RECEIPT", "TRACE05CB_OPCODE_RESULT", "TRACE05CC_ROM_RESULT",
                   "TRACE08B_RECEIPT", "TRACE08C_RECEIPT", "TRACE08D_RECEIPT",
                   "TRACE08E_RECEIPT", "TRACE08G_RECEIPT"}
ALLOWED_ENV = {"TRACE08B_START", "TRACE08C_START", "TRACE08E_START"}
SET_NEGATIVES = {"u0","u1","q","r","transcript","memory_root","leaf24",
                 "proof_cursor","pc","step_index","latch","halted","flags","code_path"}
PROOF_EXTRA_NEGATIVES = {"proof_chunk","proof_path","proof_root","end_proof_cursor",
                         "end_latch","end_u0","noncanonical_latch","noncanonical_u0"}
ROM_NEGATIVES = {"instruction_kind","instruction_opcode","instruction_flags","instruction_aux",
                 "instruction_imm0","instruction_imm1","instruction_next_pc","instruction_branch_pc",
                 "code_path","interior_boundary","terminal_endpoint"}


class ZooError(ValueError):
    pass


def require(condition, message):
    if not condition:
        raise ZooError(message)


def load_catalog():
    catalog = json.loads((ROOT / "catalog.json").read_text(encoding="utf-8"))
    validate_catalog(catalog)
    return catalog


def validate_catalog(c):
    require(c["schema"] == "bitvm-arena/verifier-zoo/v1", "catalog schema")
    require(c["source"]["commit"] == PIN, "unregistered source pin")
    require(c["source"]["repository"] == "patrickdugan/zk-rusto-no-bitcoino", "source repository")
    require(c["source"]["cargo_directory"] == "integrations/bitvm3-nova/whir-bitvm", "crate path")
    for key in ("cargo_lock_git_blob", "fixture_manifest_git_blob"):
        require(re.fullmatch(r"[0-9a-f]{40}", c["source"][key]), "git blob identity")
    ids = [s["id"] for s in c["suites"]]
    require(len(set(ids)) == len(ids), "duplicate suite ID")
    for s in c["suites"]:
        require(s["target"] in ALLOWED_TARGETS and s["marker"] in ALLOWED_MARKERS, "unknown replay target")
        require(s["kind"] in ("lib", "test") and
                (s["kind"] == "lib") == (s["target"] == "whir_bitvm"), "target kind")
        require(re.fullmatch(r"[a-zA-Z0-9_:]+", s["filter"]), "invalid test filter")
        require(type(s["ignored"]) is bool, "ignored flag")
        require(type(s["timeout_seconds"]) is int and 0 < s["timeout_seconds"] <= 900, "timeout")
        require(set(s["env"]) <= ALLOWED_ENV and all(v in ("0", "32") for v in s["env"].values()), "fixture env")
    targets = c["targets"]
    require(len({r["id"] for r in targets}) == len(targets), "duplicate target ID")
    for r in targets:
        require(r["scheme"] == "spartan-whir-v2", "unknown target scheme")
        require(r["status"] in ("inventory", "upstream_sampled", "retired", "planned"), "target status")
        require(set(r["suites"]) <= set(ids), "unknown suite link")
        require(set(r["stress_axes"]) == set(c["stress_axes"]), "stress axis drift")
        require(r["status"] != "planned" or not r["suites"], "planned target has replay suite")
    for kind in ("generic", "pinned"):
        rows = [r for r in targets if r["id"].startswith(f"whir.v2.{kind}.")]
        require(sorted(r["opcode"] for r in rows) == list(range(15)), "opcode inventory")
    require(sum(r["unit"] == "step_kind" for r in targets) == 6, "step kind inventory")


def plan(c):
    """Every axis stays unqualified until an independently scoped receipt maps to it."""
    cells = []
    for row in c["targets"]:
        for axis in row["stress_axes"]:
            cells.append({"target": row["id"], "axis": axis,
                          "status": "open", "source_status": row["status"],
                          "candidate_suites": row["suites"]})
    return {"schema": "bitvm-arena/verifier-zoo-plan/v1", "source_commit": c["source"]["commit"],
            "target_count": len(c["targets"]), "cell_count": len(cells),
            "cells": cells, "separate_layers": c["separate_layers"]}


def sha256_file(path):
    h = hashlib.sha256()
    with path.open("rb") as f:
        for block in iter(lambda: f.read(1 << 20), b""):
            h.update(block)
    return h.hexdigest()


def run_command(argv, cwd, env=None, timeout=30):
    return subprocess.run(argv, cwd=cwd, env=env, timeout=timeout,
                          stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                          text=True, encoding="utf-8", errors="replace", check=False)


def checked_git(source, *args):
    result = run_command(["git", *args], source)
    require(result.returncode == 0, "git provenance check failed")
    return result.stdout.strip()


def verify_source(c, source):
    source = source.resolve(strict=True)
    require(checked_git(source, "rev-parse", "HEAD") == c["source"]["commit"], "wrong HEAD")
    require(not checked_git(source, "status", "--porcelain", "--untracked-files=all"), "source checkout is dirty")
    crate = (source / c["source"]["cargo_directory"]).resolve(strict=True)
    require(crate.is_relative_to(source), "crate escapes checkout")
    for name, key in (("Cargo.lock", "cargo_lock_git_blob"),
                      ("receipts/trace06b_terminal_manifest.json", "fixture_manifest_git_blob")):
        file = (crate / name).resolve(strict=True)
        require(file.is_relative_to(crate), "fixture escapes crate")
        require(checked_git(source, "hash-object", str(file)) == c["source"][key], f"{name} drift")
    return crate


def extract_receipt(log, marker):
    rows = []
    for line in log.splitlines():
        if marker + " " in line:
            try:
                row = json.loads(line.split(marker + " ", 1)[1])
            except json.JSONDecodeError as e:
                raise ZooError("invalid receipt JSON") from e
            require(isinstance(row, dict), "receipt must be an object")
            rows.append(row)
    require(len(rows) == 1, "expected exactly one receipt")
    return rows[0]


def audit_receipt(s, r):
    """Verify actual receipt fields, not test exit status or self-reported gate alone.
    Return selected scalar counts only. Never export raw fixture labels or proofs.
    """
    marker = s["marker"]
    if marker == "TRACE08A_RECEIPT":
        require(r["schema"] == "whir-trace08a/authentication-cost/v1", "schema")
        rows = r["gadgets"]
        require(len(rows) == 4 and {g["gadget"] for g in rows} ==
                {"header", "registers", "transcript", "leaf24"}, "gadget inventory")
        require(all(g["native_parity"] == g["wrong_digest_rejected"] == 2 and
                    g["nonfree_gate_count"] > 0 and
                    g["estimated_ciphertext_bytes"] == 16*g["nonfree_gate_count"] for g in rows), "digest parity")
        return {"positive": 8, "negative": 8, "counts": {g["gadget"]:g["nonfree_gate_count"] for g in rows}}
    if marker in ("TRACE05CB_OPCODE_RESULT", "TRACE05CC_ROM_RESULT"):
        require(r["schema"] == ("whir-trace05c/opcode-specialization/v1" if marker.startswith("TRACE05CB")
                                  else "whir-trace05c/pinned-rom-local/v1"), "schema")
        require({g["opcode"] for g in r["families"]} == {11,13,14} and len(r["families"]) == 3, "family inventory")
        require(r["positive_checks"] > 0 and r["negative_checks"] > 0 and r["production_ready"] is False, "family parity")
        return {"positive":r["positive_checks"],"negative":r["negative_checks"],"families":3}
    if marker in ("TRACE08D_RECEIPT", "TRACE08G_RECEIPT"):
        proof = marker == "TRACE08G_RECEIPT"
        schema = "proof-read-local" if proof else "set-constant-local"
        require(r["schema"] == f"whir-trace08{'g' if proof else 'd'}/{schema}/v1", "schema")
        pins = [34,39] if proof else [1,3,5,7]
        require([x["step"] for x in r["rows"]] == pins, "pin inventory")
        positive = negative = 0
        expected_candidate = 1209706 if proof else 492002
        for row in r["rows"]:
            require(row["baseline_nonfree"] == 2489380 and row["candidate_nonfree"] == expected_candidate, "gate pin drift")
            controls = row["controls"]
            require(len(controls) == (37 if proof else 16) and
                    len({x["variant"] for x in controls}) == len(controls), "control inventory")
            positives={"honest","sticky_false"}
            negatives=set(SET_NEGATIVES)
            if proof:
                positives |= {"at_end","beyond_end","maximum_cursor","unused_opening_at_end","committed_noncanonical"} | {f"offset_{i}" for i in range(8)}
                negatives |= PROOF_EXTRA_NEGATIVES
            require({x["variant"] for x in controls}==positives|negatives, "named control inventory")
            require(all(x["expected"] is (x["variant"] in positives) and x["native"] is x["expected"] and
                        x["baseline"] is x["expected"] and x["candidate"] is x["expected"] for x in controls), "verdict parity")
            p = sum(x["expected"] for x in controls)
            require(p == (15 if proof else 2), "positive inventory")
            positive += p
            negative += len(controls)-p
            require(row["gate_passed"] is True and row["estimated_candidate_bytes"] == 16*expected_candidate, "candidate gate")
        require(r["advancement_gate_passed"] is True and r["production_relation_changed"] is False and
                r["actual_ciphertext_measured"] is False and r["security_promoted"] is False, "scope flags")
        return {"pins":pins,"positive":positive,"negative":negative,
                "baseline_nonfree":2489380,"candidate_nonfree":expected_candidate,"actual_ciphertext_measured":False}
    start = int(next(iter(s["env"].values())))
    require(r["case_id"] == f"shard0_cpu-{start}" and r["reference_steps"] == 7137082, "fixture identity")
    require(r["security_promoted"] is False, "security claim drift")
    baseline = 10293259 if start == 0 else 8274971
    a,b = r["arms"]
    if marker == "TRACE08B_RECEIPT":
        require(r["schema"] == "whir-trace08b/operation-ledger/v1", "schema")
        expected = ([(i, i, 11 if i % 2 == 0 else 10) for i in range(8)] if start == 0
                    else list(zip(range(32,40), [32,28,29,30,31,32,28,29], [14,14,0,8,13,14,14,0])))
        costs = {0:2489380,8:2489380,10:2489380,11:498366,13:493160,14:492849}
        local = r["local"]
        require([(x["step"],x["pc"],x["opcode"]) for x in local] == expected, "local opcode/PC inventory")
        require(all(x["verdict"] is True and x["nonfree"] == costs[x["opcode"]] and
                    x["estimated_bytes"] == 16*x["nonfree"] and
                    x["family"] == ("specialized" if x["opcode"] in (11,13,14) else "generic_fallback")
                    for x in local), "local parity or cost drift")
        require(a["shared"] is False and b["shared"] is True and b["nonfree"] == baseline, "macro baseline")
        require(all(x["honest_verdict"] is True and x["negative_verdict"] is False and
                    x["registered_verdict"] is (start==0) and x["gate_invariance"] is True for x in (a,b)), "macro parity")
        require(a["nonfree"] - b["nonfree"] == r["shared_savings"] == 1690178 and
                sum(x["nonfree"] for x in r["local"]) == r["local_sum"], "ledger arithmetic")
        return {"local_positive":8,"repeated_nonfree":a["nonfree"],"shared_nonfree":b["nonfree"],
                "local":[{k:x[k] for k in ("step","pc","opcode","family","nonfree")} for x in local]}
    require(a["candidate"] is False and b["candidate"] is True and a["nonfree"] == baseline, "baseline identity")
    if marker == "TRACE08C_RECEIPT":
        require(r["schema"] == "whir-trace08c/rom-constant-diagnostic/v1", "schema")
        require(all(x["honest_verdict"] is True and x["registered_verdict"] is (start==0) and
                    len(x["negative_controls"]) == 11 and
                    {n["mutation"] for n in x["negative_controls"]} == ROM_NEGATIVES and
                    all(n["rejected"] is True and n["gate_invariance"] is True for n in x["negative_controls"]) for x in (a,b)), "retired contrast parity")
        require(b["nonfree"] == (10206794 if start==0 else 8217690) and r["case_gate_passed"] is False, "retired result drift")
        return {"negative":22,"baseline_nonfree":baseline,"candidate_nonfree":b["nonfree"],"advancement":False}
    require(marker == "TRACE08E_RECEIPT" and r["schema"] == "whir-trace08e/set-constant-macro/v1", "schema")
    for arm in (a,b):
        controls=arm["controls"]
        expected={"honest":True,"operator":start==0,"terminal_endpoint":False,"interior_boundary":False}
        if start==0:
            expected.update({n:False for n in SET_NEGATIVES})
        require(len(controls)==len(expected) and {x["case"] for x in controls}==set(expected), "macro inventory")
        require(all(x["expected"] is expected[x["case"]] and x["verdict"] is x["expected"] for x in controls), "macro controls")
    garblings=r["garblings"]
    if start==0:
        require(b["nonfree"] == 3269563 and r["replaced_steps"] == 4 and r["advancement_gate_passed"] is True, "macro count")
        require(len(garblings)==4 and {(x["candidate"],x["expected"]) for x in garblings}==
                {(False,False),(False,True),(True,False),(True,True)}, "garbling inventory")
        for g in garblings:
            require(g["actual_output_commitment_match"] is True and g["verified_full_ciphertext"] is True and
                    g["verdict"] is g["expected"] and g["same_process_fixture"] is True, "garbling parity")
            require(g["ciphertext_bytes"] == (52312944 if g["candidate"] else 164691888) and
                    g["ciphertext_bytes"] == 16*g["ciphertext_count"], "ciphertext count")
        return {"baseline_nonfree":baseline,"candidate_nonfree":b["nonfree"],"fresh_garblings":4,
                "baseline_ciphertext_bytes":164691888,"candidate_ciphertext_bytes":52312944}
    require(b["nonfree"] == baseline and r["unchanged_control"] is True and r["replaced_steps"] == 0 and garblings == [], "unchanged control")
    return {"baseline_nonfree":baseline,"candidate_nonfree":baseline,"fresh_garblings":0,"unchanged_control":True}


def build_binary(s, crate, target, env, allow_fetch):
    argv=["cargo","test","--release","--locked","-j","2"]
    if not allow_fetch:
        argv.append("--offline")
    argv += (["--lib"] if s["kind"]=="lib" else ["--test",s["target"]])
    argv += [s["filter"],"--no-run","--message-format=json"]
    result=run_command(argv,crate,env,timeout=1200)
    require(result.returncode==0, f"locked build failed (exit {result.returncode}, output sha256 {hashlib.sha256(result.stdout.encode()).hexdigest()})")
    candidates=set()
    for line in result.stdout.splitlines():
        try:
            event=json.loads(line)
        except json.JSONDecodeError:
            continue
        if (event.get("reason")=="compiler-artifact" and event.get("target",{}).get("name")==s["target"]
            and event.get("profile",{}).get("test") is True and event.get("executable")):
            candidates.add(event["executable"])
    require(len(candidates)==1,"expected one test executable")
    binary=Path(next(iter(candidates))).resolve(strict=True)
    require(binary.is_relative_to(target.resolve()),"test executable outside scratch target")
    return binary,argv


def run_suite(c,s,source,crate,target,scratch,allow_fetch):
    # Source is independently pinned. Build dependencies may require network
    # only if the caller explicitly selects --allow-fetch. No wallet/node tools.
    env={k:v for k,v in os.environ.items() if k in
         {"PATH","HOME","USERPROFILE","SYSTEMROOT","TEMP","TMP","CARGO_HOME","RUSTUP_HOME","RUSTUP_TOOLCHAIN"}}
    env.update(CARGO_TARGET_DIR=str(target),CUDA_VISIBLE_DEVICES="",RAYON_NUM_THREADS="2",TMPDIR=str(scratch))
    env.update(s["env"])
    if s["marker"]=="TRACE08E_RECEIPT":
        env["TRACE08E_SCRATCH"]=str(scratch)
    binary,build_argv=build_binary(s,crate,target,env,allow_fetch)
    argv=[str(binary),s["filter"],"--nocapture","--test-threads=1"]
    if s["ignored"]:
        argv.append("--ignored")
    binary_digest=sha256_file(binary)
    started=time.monotonic()
    result=run_command(argv,crate,env,timeout=s["timeout_seconds"])
    require(sha256_file(binary)==binary_digest,"test executable changed during replay")
    log_digest=hashlib.sha256(result.stdout.encode()).hexdigest()
    require(result.returncode==0,f"test failed (exit {result.returncode}, log sha256 {log_digest})")
    require(re.search(r"test result: ok\. 1 passed; 0 failed;",result.stdout),"expected exactly one passing test")
    summary=audit_receipt(s,extract_receipt(result.stdout,s["marker"]))
    require(checked_git(source,"rev-parse","HEAD")==c["source"]["commit"],"source moved during replay")
    require(not checked_git(source,"status","--porcelain","--untracked-files=all"),"replay modified source")
    return {"suite":s["id"],"status":"passed","evidence_level":"arena_replayed_public_fixture",
            "source_revision":c["source"]["commit"],"binary_sha256":binary_digest,
            "cargo_lock_sha256":sha256_file(crate/"Cargo.lock"),"build_argv":build_argv,
            "test_filter":s["filter"],"fixture_env":s["env"],"seconds":time.monotonic()-started,
            "test_output_sha256":log_digest,"summary":summary,
            "production_ready":False,"funded_verdict_binding":False}


def replay(c,source,out,suite_ids,allow_fetch):
    source=source.resolve(strict=True)
    out=out.resolve()
    require(not out.is_relative_to(source),"receipt must be outside source checkout")
    require(not out.exists(),"receipt path must be fresh")
    crate=verify_source(c,source)
    suites={s["id"]:s for s in c["suites"]}
    require(bool(suite_ids),"at least one suite is required")
    require(len(suite_ids)==len(set(suite_ids)) and all(x in suites for x in suite_ids),"unknown or duplicate suite")
    rows=[]
    with tempfile.TemporaryDirectory(prefix="bva-verifier-zoo-") as tmp:
        target=Path(tmp)/"target"
        for sid in suite_ids:
            scratch=Path(tmp)/sid
            scratch.mkdir()
            try:
                row=run_suite(c,suites[sid],source,crate,target,scratch,allow_fetch)
            except (ZooError,OSError,subprocess.TimeoutExpired,KeyError,TypeError,ValueError) as exc:
                # Do not dump raw subprocess output or candidate-supplied data.
                row={"suite":sid,"status":"failed","source_revision":PIN,
                     "evidence_level":"arena_replay_failure","reason":str(exc)[:500]}
            rows.append(row)
    receipt={"schema":"bitvm-arena/verifier-zoo-replay/v1","source_revision":PIN,
             "catalog_sha256":sha256_file(ROOT/"catalog.json"),"allow_dependency_fetch":allow_fetch,
             "results":rows,"all_passed":all(r["status"]=="passed" for r in rows),
             "production_ready":False,"funded_verdict_binding":False}
    out.parent.mkdir(parents=True,exist_ok=True)
    with out.open("x",encoding="utf-8") as f:
        json.dump(receipt,f,indent=2,sort_keys=True)
        f.write("\n")
    return receipt


def main():
    p=argparse.ArgumentParser(description=__doc__)
    sub=p.add_subparsers(dest="command",required=True)
    sub.add_parser("list")
    sub.add_parser("plan")
    run=sub.add_parser("replay")
    run.add_argument("--source",type=Path,required=True,help="disposable clean checkout at pinned HEAD")
    run.add_argument("--out",type=Path,required=True)
    run.add_argument("--suite",action="append",required=True)
    run.add_argument("--allow-fetch",action="store_true",help="explicit permission to fetch Cargo dependencies")
    a=p.parse_args()
    c=load_catalog()
    if a.command=="list":
        print(json.dumps({"source":c["source"],"schemes":c["schemes"],"targets":c["targets"],"suites":c["suites"]},indent=2))
    elif a.command=="plan":
        print(json.dumps(plan(c),indent=2))
    else:
        ids=[s["id"] for s in c["suites"]] if a.suite==["all"] else a.suite
        r=replay(c,a.source,a.out,ids,a.allow_fetch)
        print(json.dumps({"receipt":str(a.out),"passed":sum(x["status"]=="passed" for x in r["results"]),
                          "failed":sum(x["status"]!="passed" for x in r["results"])}))
        return 0 if r["all_passed"] else 1
    return 0


if __name__=="__main__":
    try:
        raise SystemExit(main())
    except (ZooError,OSError,subprocess.TimeoutExpired) as exc:
        raise SystemExit(f"verifier zoo: {exc}")
