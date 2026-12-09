"""Independent bounded public-fixture panel; run only in disposable checkouts."""
from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import subprocess
import tempfile
from pathlib import Path

from verifier_zoo import zoo

HERE=Path(__file__).resolve().parent
OVERLAY="tests/zoo_fixtures01.rs"
PROGRAM="f1a9174352fcebe64bd0cced6a47f05d075e2c8946b7f435609fc703863985d6"
CODE_ROOT="2ac9369ae9defeffdb95e43a0bed9847ffd44bf4bf1740d6ebde557567c7386d"
VK="2c63be2e270271ccb9383ee405a85de095d2f6d381e964d9c54ab24316703271"
PINS={
    "shard0_gpu": {
        "proof_sha256":"fdd95793089b347879854818652e829f5b31d960c468eb62d68854397c6a1a36",
        "public_inputs_sha256":"1d1a4462202a991005d89c2d439bf5bd7855b1af453c08cc0034e0aa7cd6ee4f",
        "trace_root":"d20ae874239521b95011f2f98281e4e7cd8d72bb03dee6154f633e35bbe8424d",
        "reference_steps":7159616,
    },
    "shard1_cpu": {
        "proof_sha256":"7eac331fc9843f90fd27876ccff96b39e014d4119e4034163c978b3422e6f221",
        "public_inputs_sha256":"306d8f1bf2099914609558bec86d33d3ed1c95d5dcf659a68e63c0c649ed47e2",
        "trace_root":"1773e12e8a784f9220e71b5406bdc894c227e48be2917612df7eaccde5ac3094",
        "reference_steps":7170963,
    },
}


def audit(r, fixture):
    require=zoo.require
    require(r["schema"]=="bitvm-arena/zoo-fixtures01-native/v1","panel schema")
    require(r["fixture"]==fixture and r["reference_accepted"] is True,"fixture acceptance")
    require(r["program_id"]==PROGRAM and r["code_root"]==CODE_ROOT and r["vk_sha256"]==VK,"program pins")
    require(all(r[k]==v for k,v in PINS[fixture].items()),"reference pins")
    require(all(r[k] is False for k in ("actual_ciphertext_measured","new_proof_roots",
                  "production_relation_changed","funded_verdict_binding")),"scope flags")
    rows=r["rows"]
    late={r["reference_steps"]*k//9 for k in range(1,9)}
    require(len(rows)==28 and len({x["step"] for x in rows})==28,"site inventory")
    require(set(r["late_indices"])==late and len(r["late_indices"])==8,"late selection")
    coverage=[x for x in rows if x["selection"]=="coverage"]
    later=[x for x in rows if x["selection"]=="late"]
    require(len(coverage)==20 and len(later)==8 and {x["step"] for x in later}==late,"selection inventory")
    keys={(x["kind"], x["opcode"] if x["kind"]==5 else 0) for x in coverage}
    require(keys=={(k,0) for k in range(5)}|{(5,op) for op in range(15)},"coverage keys")
    require(type(r["first_signature_site_count"]) is int and r["first_signature_site_count"]>=20,"signature inventory")
    positive=negative=0
    for row in rows:
        require(type(row["step"]) is int and 0<=row["step"]<r["reference_steps"],"site bounds")
        require(type(row["pc"]) is int and row["pc"]>=0,"PC bounds")
        require(type(row["kind"]) is int and 0<=row["kind"]<=5,"kind")
        require(type(row["opcode"]) is int and 0<=row["opcode"]<=255,"opcode")
        if row["kind"]==5:
            require(row["opcode"]<15,"memory opcode")
        modes=["generic","rom_pinned"] if row["kind"]==5 else ["generic"]
        require([a["mode"] for a in row["arms"]]==modes,"arm inventory")
        for arm in row["arms"]:
            count=arm["nonfree"]
            require(type(count) is int and count>0 and arm["estimated_bytes"]==16*count,"gate count")
            controls=arm["controls"]
            expected={"honest":True,"successor_step":False,"code_path":False}
            require(len(controls)==3 and {x["name"] for x in controls}==set(expected),"control inventory")
            require(all(x["expected"] is expected[x["name"]] and x["native"] is x["expected"]
                        and x["verdict"] is x["expected"] for x in controls),"verdict parity")
            positive+=1
            negative+=2
    return {"fixture":fixture,"sites":28,"coverage_sites":20,"late_sites":8,
            "positive_arm_checks":positive,"negative_arm_checks":negative,
            "memory_opcodes":15,"transition_kinds":6}


def run(source, out, allow_fetch=False):
    source=source.resolve(strict=True)
    out=out.resolve()
    zoo.require(not out.exists() and not out.is_relative_to(source),"fresh external receipt required")
    cat=zoo.load_catalog()
    crate=zoo.verify_source(cat,source)
    overlay=crate/OVERLAY
    zoo.require(not overlay.exists(),"overlay path already exists")
    expected_status="?? "+str(overlay.relative_to(source).as_posix())
    original=HERE/"zoo_fixtures01.rs"
    overlay_sha=zoo.sha256_file(original)
    results=[]
    with tempfile.TemporaryDirectory(prefix="bva-zoo-panel-") as tmp:
        scratch=Path(tmp)
        target=scratch/"target"
        env={k:v for k,v in os.environ.items() if k in
             {"PATH","HOME","USERPROFILE","SYSTEMROOT","TEMP","TMP","CARGO_HOME","RUSTUP_HOME","RUSTUP_TOOLCHAIN"}}
        env.update(CARGO_TARGET_DIR=str(target),CUDA_VISIBLE_DEVICES="",RAYON_NUM_THREADS="2",
                   TMPDIR=tmp,LC_ALL="C")
        try:
            with overlay.open("xb") as f:
                f.write(original.read_bytes())
            zoo.require(zoo.checked_git(source,"status","--porcelain","--untracked-files=all")==expected_status,"unexpected source overlay")
            zoo.require(zoo.sha256_file(overlay)==overlay_sha,"overlay digest")
            binary,argv=zoo.build_binary({"target":"zoo_fixtures01","kind":"test","filter":"zoo_fixtures01"},
                                          crate,target,env,allow_fetch)
            digest=zoo.sha256_file(binary)
            for fixture in PINS:
                timefile=scratch/(fixture+".time")
                try:
                    zoo.require(shutil.which("/usr/bin/time"),"GNU time required")
                    test_env={**env,"ZOO_FIXTURE":fixture}
                    command=["/usr/bin/time","-v","-o",str(timefile),str(binary),
                             "zoo_fixtures01","--nocapture","--test-threads=1"]
                    p=zoo.run_command(command,crate,test_env,timeout=900)
                    zoo.require(p.returncode==0,f"fixture test exit {p.returncode}")
                    zoo.require(re.search(r"test result: ok\. 1 passed; 0 failed;",p.stdout),"expected one passing test")
                    r=zoo.extract_receipt(p.stdout,"ZOO_FIXTURES01_RECEIPT")
                    summary=audit(r,fixture)
                    text=timefile.read_text()
                    m=re.search(r"Maximum resident set size \(kbytes\):\s*(\d+)",text)
                    zoo.require(m and int(m.group(1))>0,"RSS receipt missing")
                    zoo.require(zoo.sha256_file(binary)==digest and zoo.sha256_file(overlay)==overlay_sha,"build inputs changed")
                    zoo.require(zoo.checked_git(source,"rev-parse","HEAD")==zoo.PIN,"source moved")
                    zoo.require(zoo.checked_git(source,"status","--porcelain","--untracked-files=all")==expected_status,"unexpected source changes")
                    results.append({"fixture":fixture,"status":"passed","summary":summary,"receipt":r,
                                    "peak_process_rss_kib":int(m.group(1)),"binary_sha256":digest,
                                    "build_argv":argv,"lock_sha256":zoo.sha256_file(crate/"Cargo.lock")})
                except (zoo.ZooError,OSError,subprocess.TimeoutExpired,KeyError,TypeError,ValueError) as exc:
                    results.append({"fixture":fixture,"status":"failed","reason":str(exc)[:400]})
        except (zoo.ZooError,OSError,subprocess.TimeoutExpired,KeyError,TypeError,ValueError) as exc:
            results.append({"status":"failed","phase":"overlay_or_build","reason":str(exc)[:400]})
        finally:
            if overlay.is_file() and zoo.sha256_file(overlay)==overlay_sha:
                overlay.unlink()
    clean=(zoo.checked_git(source,"rev-parse","HEAD")==zoo.PIN and
           not zoo.checked_git(source,"status","--porcelain","--untracked-files=all"))
    receipt={"schema":"bitvm-arena/zoo-fixtures01/v1","source_revision":zoo.PIN,"overlay_sha256":overlay_sha,
             "evidence_level":"arena_authored_public_fixture_panel","source_clean_after":clean,
             "all_passed":clean and len(results)==len(PINS) and all(r["status"]=="passed" for r in results),
             "results":results,"new_proof_roots":False,"production_ready":False,"funded_verdict_binding":False}
    out.parent.mkdir(parents=True,exist_ok=True)
    with out.open("x",encoding="utf-8") as f:
        json.dump(receipt,f,indent=2,sort_keys=True)
        f.write("\n")
    return receipt


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--source",required=True,type=Path)
    p.add_argument("--out",required=True,type=Path)
    p.add_argument("--allow-fetch",action="store_true")
    a=p.parse_args()
    r=run(a.source,a.out,a.allow_fetch)
    print("ZOO_FIXTURES01_SUMMARY",json.dumps({**r,"results":[{k:v for k,v in row.items() if k!="receipt"} for row in r["results"]]},sort_keys=True))
    return 0 if r["all_passed"] else 1


if __name__=="__main__":
    raise SystemExit(main())
