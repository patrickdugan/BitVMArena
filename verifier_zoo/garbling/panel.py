"""Bounded public-fixture garbling measurements; disposable source checkout only."""
from __future__ import annotations

import argparse
import hashlib
import json
import math
import os
import re
import shutil
import subprocess
import tempfile
from pathlib import Path

from verifier_zoo import zoo
from verifier_zoo.fresh_fixtures import panel as fixtures

HERE = Path(__file__).resolve().parent
ARCHIVE = HERE.parent / "evidence" / "fixtures01_hosted.json"
OVERLAY = "tests/zoo_garbling01.rs"
FIXTURE = "shard1_cpu"
MAX_BYTES = 64 * 1024 * 1024
IDENTITY = ("step", "pc", "kind", "opcode")


def archived_rows():
    """Freeze site/arm identities and plain counts against Fixtures 01 evidence."""
    evidence = json.loads(ARCHIVE.read_text(encoding="utf-8"))
    receipt = evidence["receipt"]
    zoo.require(receipt["source_revision"] == zoo.PIN, "archived source pin")
    zoo.require(receipt["all_passed"] is True and receipt["source_clean_after"] is True,
                "archived panel status")
    rows = [r for r in receipt["results"] if r["fixture"] == FIXTURE]
    zoo.require(len(rows) == 1 and rows[0]["status"] == "passed", "archived fixture status")
    reference = rows[0]["receipt"]
    zoo.require(fixtures.audit(reference, FIXTURE) == rows[0]["summary"], "archived summary drift")
    return [r for r in reference["rows"] if r["selection"] == "coverage"]


def audit(r):
    require = zoo.require
    require(r["schema"] == "bitvm-arena/zoo-garbling01-native/v1", "garbling schema")
    require(r["fixture"] == FIXTURE and r["reference_accepted"] is True, "fixture identity")
    require(r["program_id"] == fixtures.PROGRAM and r["code_root"] == fixtures.CODE_ROOT
            and r["vk_sha256"] == fixtures.VK, "program pins")
    require(all(r[k] == v for k, v in fixtures.PINS[FIXTURE].items()), "reference pins")
    require(r["actual_ciphertext_measured"] is True and
            all(r[k] is False for k in ("new_proof_roots", "production_relation_changed",
                                       "funded_verdict_binding")), "scope flags")
    reference = archived_rows()
    expected_sites = {tuple(row[k] for k in IDENTITY): row for row in reference}
    rows = r["rows"]
    require(len(rows) == 20 and len(expected_sites) == 20, "site inventory")
    require({tuple(row[k] for k in IDENTITY) for row in rows} == set(expected_sites),
            "site identity")
    require(len({row["step"] for row in rows}) == 20, "duplicate site")
    digests = set()
    total_bytes = 0
    total_estimated_bytes = 0
    positive = negative = arms = 0
    for row in rows:
        prior = expected_sites[tuple(row[k] for k in IDENTITY)]
        require([a["mode"] for a in row["arms"]] == [a["mode"] for a in prior["arms"]],
                "arm inventory")
        for arm, old in zip(row["arms"], prior["arms"]):
            require(type(arm["nonfree"]) is int and arm["nonfree"] == old["nonfree"]
                    and arm["estimated_bytes"] == 16 * old["nonfree"], "plain count drift")
            controls = arm["controls"]
            expected = {"honest": True, "successor_step": False}
            require(len(controls) == 2 and {c["name"] for c in controls} == set(expected),
                    "control inventory")
            require(controls[0]["ciphertext_bytes"] == controls[1]["ciphertext_bytes"],
                    "ciphertext count invariance")
            for c in controls:
                verdict = expected[c["name"]]
                require(all(c[k] is verdict for k in ("expected", "native", "plain_verdict", "verdict")),
                        "verdict parity")
                require(all(c[k] is True for k in ("verified_full_ciphertext",
                                                  "actual_output_commitment_match",
                                                  "same_process_fixture")), "readback or output agreement")
                count, n = c["ciphertext_count"], c["ciphertext_bytes"]
                require(type(count) is int and type(n) is int and 0 < n <= MAX_BYTES
                        and n == 16 * count, "serialized size")
                for key in ("ciphertext_sha256", "ciphertext_merkle_root"):
                    require(isinstance(c[key], str) and re.fullmatch(r"[0-9a-f]{64}", c[key]),
                            "ciphertext digest")
                require(c["ciphertext_sha256"] not in digests, "repeated ciphertext digest")
                digests.add(c["ciphertext_sha256"])
                for key in ("garble_seconds", "evaluate_seconds", "seconds"):
                    require(type(c[key]) in (int, float) and math.isfinite(c[key]) and c[key] >= 0,
                            "timing field")
                require(c["seconds"] >= c["garble_seconds"] and c["seconds"] >= c["evaluate_seconds"],
                        "timing order")
                total_bytes += n
                total_estimated_bytes += arm["estimated_bytes"]
                positive += int(verdict)
                negative += int(not verdict)
            arms += 1
    require((arms, positive, negative, len(digests)) == (35, 35, 35, 70), "run inventory")
    return {"fixture": FIXTURE, "sites": 20, "arms": arms, "fresh_garblings": len(digests),
            "positive_checks": positive, "negative_checks": negative,
            "total_serialized_bytes": total_bytes, "total_estimated_bytes": total_estimated_bytes,
            "scope": "sum of separate public fixture runs; not whole-proof or funded setup cost"}


def run(source, out, allow_fetch=False):
    source = source.resolve(strict=True)
    out = out.resolve()
    zoo.require(not out.exists() and not out.is_relative_to(source), "fresh external receipt required")
    crate = zoo.verify_source(zoo.load_catalog(), source)
    overlay = crate / OVERLAY
    zoo.require(not overlay.exists() and not overlay.is_symlink(), "overlay path exists")
    expected_status = "?? " + overlay.relative_to(source).as_posix()
    original = HERE / "zoo_garbling01.rs"
    overlay_sha = zoo.sha256_file(original)
    archive_sha = zoo.sha256_file(ARCHIVE)
    archived_rows()
    result = {"status": "failed", "phase": "not_started"}
    created = False
    with tempfile.TemporaryDirectory(prefix="bva-zoo-garbling-") as tmp:
        scratch = Path(tmp)
        target = scratch / "target"
        data_dir = scratch / "data"
        data_dir.mkdir()
        env = {k: v for k, v in os.environ.items() if k in
               {"PATH", "HOME", "USERPROFILE", "SYSTEMROOT", "TEMP", "TMP",
                "CARGO_HOME", "RUSTUP_HOME", "RUSTUP_TOOLCHAIN"}}
        env.update(CARGO_TARGET_DIR=str(target), CUDA_VISIBLE_DEVICES="", RAYON_NUM_THREADS="2",
                   TMPDIR=tmp, LC_ALL="C", ZOO_GARBLE_SCRATCH=str(data_dir))
        phase = "overlay"
        try:
            with overlay.open("xb") as f:
                created = True
                f.write(original.read_bytes())
            zoo.require(zoo.checked_git(source, "status", "--porcelain", "--untracked-files=all")
                        == expected_status, "unexpected source overlay")
            zoo.require(zoo.sha256_file(overlay) == overlay_sha, "overlay digest")
            phase = "build"
            binary, argv = zoo.build_binary({"target": "zoo_garbling01", "kind": "test",
                                              "filter": "zoo_garbling01"},
                                             crate, target, env, allow_fetch)
            digest = zoo.sha256_file(binary)
            phase = "execute"
            zoo.require(shutil.which("/usr/bin/time"), "GNU time required")
            timefile = scratch / "resource.time"
            command = ["/usr/bin/time", "-v", "-o", str(timefile), str(binary),
                       "zoo_garbling01", "--nocapture", "--test-threads=1"]
            p = zoo.run_command(command, crate, env, timeout=1800)
            log_sha = hashlib.sha256(p.stdout.encode("utf-8")).hexdigest()
            zoo.require(p.returncode == 0, f"test exit {p.returncode}; log sha256 {log_sha}")
            zoo.require(re.search(r"test result: ok\. 1 passed; 0 failed;", p.stdout),
                        "expected one passing test")
            phase = "audit"
            r = zoo.extract_receipt(p.stdout, "ZOO_GARBLING01_RECEIPT")
            summary = audit(r)
            m = re.search(r"Maximum resident set size \(kbytes\):\s*(\d+)", timefile.read_text())
            zoo.require(m and int(m.group(1)) > 0, "RSS receipt missing")
            zoo.require(not any(data_dir.iterdir()), "unexpected residual scratch files")
            zoo.require(zoo.sha256_file(binary) == digest and zoo.sha256_file(overlay) == overlay_sha
                        and zoo.sha256_file(ARCHIVE) == archive_sha, "build inputs changed")
            zoo.require(zoo.checked_git(source, "rev-parse", "HEAD") == zoo.PIN, "source moved")
            zoo.require(zoo.checked_git(source, "status", "--porcelain", "--untracked-files=all")
                        == expected_status, "unexpected source changes")
            result = {"status": "passed", "summary": summary, "receipt": r,
                      "peak_process_rss_kib": int(m.group(1)), "binary_sha256": digest,
                      "lock_sha256": zoo.sha256_file(crate / "Cargo.lock"),
                      "build_argv": argv, "test_log_sha256": log_sha}
        except (zoo.ZooError, OSError, subprocess.TimeoutExpired, KeyError, TypeError, ValueError) as exc:
            result = {"status": "failed", "phase": phase, "reason": str(exc)[:400]}
        finally:
            if created and overlay.is_file() and zoo.sha256_file(overlay) == overlay_sha:
                overlay.unlink()
    clean = (zoo.checked_git(source, "rev-parse", "HEAD") == zoo.PIN and
             not zoo.checked_git(source, "status", "--porcelain", "--untracked-files=all"))
    receipt = {"schema": "bitvm-arena/zoo-garbling01/v1", "source_revision": zoo.PIN,
               "overlay_sha256": overlay_sha, "archived_panel_sha256": archive_sha,
               "source_clean_after": clean,
               "all_passed": clean and result["status"] == "passed", "result": result,
               "evidence_level": "arena_public_fixture_garbling_panel",
               "new_proof_roots": False, "production_ready": False, "funded_verdict_binding": False}
    out.parent.mkdir(parents=True, exist_ok=True)
    with out.open("x", encoding="utf-8") as f:
        json.dump(receipt, f, indent=2, sort_keys=True, allow_nan=False)
        f.write("\n")
    return receipt


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--source", required=True, type=Path)
    p.add_argument("--out", required=True, type=Path)
    p.add_argument("--allow-fetch", action="store_true")
    a = p.parse_args()
    r = run(a.source, a.out, a.allow_fetch)
    print("ZOO_GARBLING01_SUMMARY", json.dumps({**r, "result": {
        k: v for k, v in r["result"].items() if k != "receipt"}}, sort_keys=True))
    return 0 if r["all_passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
