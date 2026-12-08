"""Bind a pinned BitVM3 regtest report to its original funded vault outputs.

Offline audit is not proof of chain inclusion or worst-case liveness.
No native score is translated into synthetic unauthorized principal.
"""
import argparse
import hashlib
import json
from pathlib import Path

from bitvm_corpus import bitvm3
from bitvm_corpus.bitcoin import Transaction

def inventory(report, expected_sha256, raw):
    actual = hashlib.sha256(raw).hexdigest()
    if actual != expected_sha256:
        raise ValueError("native report differs from evaluator-pinned SHA-256")
    if json.loads(raw) != report:
        raise ValueError("report object differs from pinned bytes")
    if report.get("track") != "bitvm3" or report.get("evidence_level") != "bitcoin-core-regtest-transactions":
        raise ValueError("expected the BitVM3 regtest catalog report")
    cases = report["cases"]
    ids = [c["id"] for c in cases]
    if len(ids) != len(set(ids)) or set(ids) != {r["id"] for r in bitvm3.catalog()}:
        raise ValueError("duplicate or incomplete native catalog")
    problems = bitvm3.audit(report)
    if problems:
        raise ValueError("native audit failed: " + "; ".join(problems[:10]))
    rows = []
    for case in cases:
        vaults = []
        for event in case["steps"]:
            if event["kind"] != "fund" or "vault" not in event["outputs"]:
                continue
            v = event["outputs"]["vault"]
            tx = Transaction.parse(event["raw_transaction"])
            if tx.txid != event["txid"] or tx.txid != v["txid"]:
                raise ValueError("funding transaction identity mismatch")
            idx = v["vout"]
            if type(idx) is not int or not 0 <= idx < len(tx.outputs):
                raise ValueError("invalid funded output index")
            if tx.outputs[idx] != (v["amount"], bytes.fromhex(v["script_pubkey"])):
                raise ValueError("funding amount or script mismatch")
            vaults.append({"txid": tx.txid, "vout": idx, "amount_sats": v["amount"],
                           "script_pubkey": v["script_pubkey"], "fund_label": event["label"]})
        if not vaults or len({(v["txid"], v["vout"]) for v in vaults}) != len(vaults):
            raise ValueError("missing or duplicate original vault")
        rows.append({"case_id": case["id"], "funded_vaults": vaults,
                     "native_outcome": bitvm3.score(case, case["steps"]),
                     "settlement_refinement": "UNRESOLVED"})
    return {"evidence_level": "offline-audited-regtest-receipt",
            "report_sha256": actual, "source_track": "bitvm3", "provenance": report["provenance"],
            "cases": len(rows), "rows": rows,
            "scope": "Recorded native outcomes and funding identity only. No new Core execution, chain authentication, security probability or unauthorized-sats certificate."}

def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("report", type=Path)
    p.add_argument("--expected-sha256", required=True)
    p.add_argument("--out", type=Path, required=True)
    a = p.parse_args()
    raw = a.report.read_bytes()
    result = inventory(json.loads(raw), a.expected_sha256, raw)
    with a.out.open("x", encoding="utf-8") as f:
        json.dump(result, f, indent=2)
        f.write("\n")
    print(f"Offline-audited {result['cases']} native cases; settlement refinement unresolved.")

if __name__ == "__main__":
    main()
