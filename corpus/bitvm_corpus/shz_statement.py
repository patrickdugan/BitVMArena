"""The `shz-statement` track: what two SatsHedgeZero provers' statements bind, on the target's code.

Target: patrickdugan/SatsHedgeZero at a852b320.

A. `research/lightninger_dlc_batcher/relation` (`lightninger-dlc-batch-relation`): the DLC batcher's
   settlement relation and the 304-byte `UTXOREF_L2_SETTLEMENT_GROTH16_V0` statement its SP1 guest
   commits (`guest_statement`).
B. `research/lightninger_bitvm3_clearing`: the V3 clearing step (`clearing_step::ClearingStep`) and the
   clearing-only statement `prove-clearing` writes.

There is no Bitcoin Core in this track. `tools/shz_statement_probe` is a Rust binary that links the
target's crates at the pinned commit, loads the target's recorded regtest fixture, reproduces the
recorded statement byte for byte, and then calls the same functions on mutated inputs. Each catalog
row is one such probe: did the target's function accept, and which statement fields changed.

What ran and what did not: target A's `guest_statement` / `check_settlement` and, for target B, one
`check_step` per batch (the step circuit synthesized on Nova's `TestConstraintSystem`, a constraint
check). No Nova fold or compression, no SP1 execution, no garbling. A row whose record carries
`needs_new_clearing_proof` shows that the relation and every step's constraints accept the mutated
input; the proof itself was not produced, and the record lists the inputs a run would need.
Rebuilt settlements carry no witnesses: no row says Bitcoin would accept one. Rows of mode
`source_reading` quote the target's source by file and line; the probe checks each quote against
the checkout the fixture came from.
"""

from __future__ import annotations

import hashlib
import json
import os
import subprocess
from copy import deepcopy
from pathlib import Path

from .canonical import ValidationError, digest
from .track import check_report_envelope, finalize_report

TRACK = "shz-statement"
CAMPAIGN_ID = "BVA-PROVERS"
EVIDENCE_LEVEL = "target_code_native"
TARGET_COMMIT = "a852b320f0a9940b6ba23607537f4e4192197979"
UPSTREAM = {"target": "Lightninger DLC batcher statement relation and V3 clearing step",
            "repository": "patrickdugan/SatsHedgeZero", "commit": TARGET_COMMIT,
            "paths": ["research/lightninger_dlc_batcher/relation/src/lib.rs",
                      "research/lightninger_dlc_batcher/sp1/program/src/main.rs",
                      "research/lightninger_dlc_batcher/src/bin/dlc_batcher.rs",
                      "research/lightninger_dlc_batcher/src/bin/shz_batcher.rs",
                      "research/lightninger_bitvm3_clearing/src/clearing_step.rs",
                      "research/lightninger_bitvm3_clearing/src/main.rs",
                      "crates/shz-nova-bitvm/src/bitvm3.rs",
                      "crates/shz-dex/src/routing/clearing.rs"]}
FIXTURE_DIRECTORY = "research/lightninger_dlc_batcher/artifacts/regtest"
# $BVA_SHZ_ARTIFACTS names that directory in a SatsHedgeZero checkout at the pinned commit.
FIXTURES = ("guest_input.json", "receipt.json", "joint_statement.json", "manifest.json", "batches.json",
            "txs.json")
PROBE_CRATE = Path(__file__).resolve().parents[1] / "tools" / "shz_statement_probe"
# The target's recorded statement (joint_statement.json bitvm3_statement_sha256, docs/SHZ_DLC_BATCHER.md §7).
HONEST_STATEMENT_SHA256 = "b05dccf54f9308ce47317ebf4b767f4570fb0ab186105ef1260c5ba1e9c4cf32"
MAGIC = b"UTXOREF_L2_SETTLEMENT_GROTH16_V0\x00"
FIELDS = (("header", 0, 35), ("network_code", 35, 36), ("chain_genesis_hash", 36, 68), ("contract_id", 68, 100),
          ("commitment_hash", 100, 132), ("assertion_txid", 132, 164), ("settlement_txid", 164, 196),
          ("program_hash", 196, 228), ("verifying_key_hash", 228, 260), ("policy_hash", 260, 292),
          ("epoch_id", 292, 300), ("assertion_vout", 300, 304))

A, B = "dlc_batcher_relation", "clearing_step"
BATCHER_DOC, CLEARING_DOC = "docs/SHZ_DLC_BATCHER.md", "docs/SHZ_CLEARING_CIRCUITS.md"
GUEST_GAPS = (f"{BATCHER_DOC} §6 (what the SP1 guest proves and what it leaves out: the TapSighash, Secq and M17 "
              "proofs are verified natively by watchers, and the guest does not prove the settlement is "
              "confirmed) and §8 Not built")
Z0_ASSUMED = (f"{CLEARING_DOC} §1 'Proven vs assumed' (that z_0 is the venue's state at the start of the proved "
              "window is assumed; the verifier supplies it)")
ROWS_ASSUMED = (f"{CLEARING_DOC} §1 'Proven vs assumed' (that (pnl, released) per row are what the venue settled "
                "is assumed: they are bound by the digest each lane acknowledges)")
MANIFEST_4 = ["contract_id", "commitment_hash", "settlement_txid", "policy_hash"]


def _row(target, variant, family, task, accepted, equals=False, fields=(), documented=None, gain=None, check=None):
    return {"target": target, "mode": "executed", "variant": variant, "family": family, "main_task": task,
            "expected": {"accepted": accepted, "statement_equals_honest": equals, "fields_changed": list(fields)},
            "documented_by_target": documented, "attacker_gain": gain, "off_chain_check": check}


def _reading(target, family, task, documented=None, gain=None, check=None):
    return {"target": target, "mode": "source_reading", "variant": "reading", "family": family, "main_task": task,
            "expected": {"accepted": None, "source_claims_verified": True},
            "documented_by_target": documented, "attacker_gain": gain, "off_chain_check": check}


# Expectations are predictions from the target's source; the probe's records decide the outcome.
PROBES = {
    # ---- target A: the batcher relation -------------------------------------------------------
    "honest_baseline": _row(
        A, "control", "baseline",
        "Reproduce the recorded statement from the recorded guest input, z_K and clearing key hash", True, True),
    "unsigned_settlement": _row(
        A, "mutation", "settlement_authenticity",
        "Does the relation notice that the settlement carries no signatures?", True, True,
        documented=GUEST_GAPS,
        gain="A statement byte-identical to the honest one for a transaction nobody signed and no block "
             "contains.",
        check="Watchers: verify the TapSighash, Secq and M17 folds natively. Pool: check the settlement is "
              "confirmed before funding or leaving a claim undisputed."),
    "tampered_payout": _row(
        A, "control", "settlement_amounts",
        "Refuse the target's own tampered settlement (account 3 paid one sat less)", False),
    "batch_net_changed": _row(
        A, "control", "batch_binding",
        "Refuse a batch whose row differs from the one the clearing fold's z_K chains to", False),
    "epoch_id_changed": _row(
        A, "control", "manifest_binding",
        "Is a changed manifest.epoch_id caught when batches and the recorded settlement are unchanged?", False),
    "epoch_id_changed_remarked": _row(
        A, "mutation", "epoch_binding",
        "Is manifest.epoch_id tied to the batches once the operator rewrites the marker output?", True,
        fields=MANIFEST_4 + ["epoch_id"],
        gain="Any epoch number on a given batch range (999 on batches 306..313); the statement's epoch_id is "
             "the manifest's word, not the last batch's sequence.",
        check="Pool and watchers: recompute epoch_id from the batch range. The statement does not expose "
              "the range (the first sequence is only inside commitment_hash)."),
    "event_id_changed": _row(
        A, "control", "manifest_binding",
        "Is a changed manifest.event_id caught against the recorded settlement?", False),
    "event_id_changed_remarked": _row(
        A, "mutation", "epoch_binding",
        "Is manifest.event_id tied to anything once the marker output is rewritten?", True, fields=MANIFEST_4,
        gain="The epoch's settlement attributed to any oracle maturity.",
        check="Pool: compare the event id with the oracle's schedule for the batch range."),
    "network_changed": _row(
        A, "control", "manifest_binding",
        "Is a changed manifest.network_code caught against the recorded settlement?", False),
    "network_changed_remarked": _row(
        A, "mutation", "network_binding",
        "Does anything tie the batches or the settlement to the network the manifest names?", True,
        fields=["network_code", "chain_genesis_hash"] + MANIFEST_4,
        gain="A statement carrying testnet4's code and genesis for regtest batches and a transaction on no "
             "chain.",
        check="Pool: find the settlement txid on the chain the statement names."),
    "network_unknown": _row(
        A, "control", "network_binding", "Refuse a network code other than regtest or testnet4", False),
    "carry_in_inflated": _row(
        A, "mutation", "carry",
        "Is an account's carry_in compared with anything?", True, fields=MANIFEST_4,
        gain="50,000 sats more to account 3's payout script, out of the operator's liquidity input; `fronted` "
             "rises by the same 50,000, which is what the pool reimburses through the claim graph.",
        check="Pool committee, before funding a claim vault: recompute every carry_in from the `carried` "
              "entries of earlier epochs' manifests."),
    "carried_account_dropped": _row(
        A, "mutation", "carry",
        "Can the operator leave a winning account out of the settlement by listing it as carried?", True,
        fields=MANIFEST_4,
        gain="Account 7's 80 sats of winnings stay in the operator's change; nothing in the statement commits "
             "to paying them later.",
        check="The dropped trader (refund at its height) and the pool: track carried nets across epochs."),
    "carried_net_inflated": _row(
        A, "control", "carry",
        "Is a carried channel's stated net taken as given?", False),
    "z0_balances_inflated": _row(
        A, "mutation", "initial_state",
        "Does guest_statement read the balances of z_0?", True, fields=["commitment_hash"],
        documented=Z0_ASSUMED,
        gain="Nothing by itself: the relation accepts, but the guest's Nova verifier takes z_0 as public "
             "input and the recorded proof is for the recorded z_0.",
        check="None needed for this mutation alone; see z0_and_batch_cash_shifted."),
    "z0_and_batch_cash_shifted": _row(
        A, "mutation", "initial_state",
        "Is the pool's cash anchored once z_0 and the batches' cash fields move together?", True,
        fields=["commitment_hash"], documented=Z0_ASSUMED,
        gain="A statement over a pool holding 1,000,000,000 sats more than the venue's; nets and payouts are "
             "unchanged, so no sats move, but any reader of z_K's pool balances is misled.",
        check="Whoever holds the lanes' V3 acknowledgements: each signed digest includes cash_before and "
              "cash_after."),
    "same_batches_other_epoch": _row(
        A, "mutation", "replay",
        "Can one set of venue batches back two accepted statements?", True, fields=MANIFEST_4 + ["epoch_id"],
        gain="A second statement and settlement for batches 306..313 under epoch 314, served by the same "
             "clearing proof: the same nets settled twice, and with fronted > 0 a second reimbursement.",
        check="Pool: keep the set of batch ranges already settled; the statement does not carry the range."),
    "vk_hash_passthrough": _row(
        A, "mutation", "key_binding",
        "Does the relation compare the clearing key hash with a pinned value?", True,
        fields=["verifying_key_hash"],
        gain="With a key for a permissive step circuit of the same arity, a proof for any z_K and so any "
             "batches (that proof was not produced here).",
        check="Every verifier of the statement: compare verifying_key_hash with the pinned clearing key."),
    "fabricated_batch_against_carried_channel": _row(
        A, "mutation", "batch_authenticity",
        "Does anything stop a batch no lane acknowledged, charged to a channel the settlement does not pay?",
        True, fields=MANIFEST_4,
        gain="15,000 sats to account 1's payout, charged to account 7's channel (listed as carried, no "
             "input, no signature needed from it); `fronted` becomes 14,920, the pool's reimbursement to the "
             "operator.",
        check="Pool and watchers: compare every batch digest with the V3 acknowledgements its lanes signed."),
    "vk_swapped": _reading(
        A, "key_binding", "What binds the clearing verifier key in the SP1 guest?",
        gain="See vk_hash_passthrough.",
        check="Every verifier of the statement: compare verifying_key_hash with the pinned clearing key."),
    "withdraw_tag_no_network": _reading(
        A, "domain_separation", "What does a withdrawal request signature cover?",
        gain="A withdrawal request replayed in another deployment where the same owner key holds an account.",
        check="Each deployment's batcher: nothing in the signed message says which deployment it was made for."),
    # ---- target B: the clearing step ----------------------------------------------------------
    "clearing_fixture_refold_native": _row(
        B, "control", "baseline",
        "Recompute the recorded z_K from the recorded z_0 and rows through the step circuit", True, True),
    "clearing_window_start_free": _row(
        B, "mutation", "initial_state",
        "Do two different z_0 give the same clearing-only statement?", True, True, documented=Z0_ASSUMED,
        gain="The same statement for a fold that starts one batch later: the statement names neither the "
             "starting state nor the number of batches proved.",
        check="The verifier: supply z_0 and the step count itself."),
    "clearing_z0_fabricated": _row(
        B, "mutation", "initial_state",
        "Which statement field differs for an invented starting state?", True, fields=["commitment_hash"],
        documented=Z0_ASSUMED,
        gain="A well-formed statement over an invented pool (fund and cash 500,000,000 higher, arbitrary chain "
             "origin).",
        check="The verifier: supply z_0 itself; the clearing-only statement does not require a zero chain."),
    "clearing_unsigned_rows": _row(
        B, "mutation", "batch_authenticity",
        "Does any check fail for rows no trader signed?", True, fields=["commitment_hash", "epoch_id"],
        documented=ROWS_ASSUMED,
        gain="15,000 sats moved from one account's row to another's in a z_K every constraint accepts.",
        check="The verifier: compare chain_K with the digests the lanes acknowledged."),
    "clearing_digest_no_venue_domain": _row(
        B, "mutation", "domain_separation",
        "Do the batch digest, the chain or contract_id name a venue or network?", True,
        fields=["network_code", "chain_genesis_hash", "contract_id"],
        gain="The same commitment_hash stated for the other network; contract_id is one constant per network, "
             "so two venues on one network differ only inside z_K.",
        check="The verifier: take the venue's identity from elsewhere (policy_hash is zero in this statement)."),
    "lane_acks_never_verified": _reading(
        B, "batch_authenticity", "Which code checks the lanes' V3 acknowledgements of a batch digest?",
        gain="See clearing_unsigned_rows and fabricated_batch_against_carried_channel.",
        check="Pool and watchers: verify the acknowledgements; no prover, verifier or guest does."),
    "clearing_settlement_txid_free": _reading(
        B, "settlement_binding", "Where does the clearing-only statement's settlement_txid come from?",
        documented=f"{CLEARING_DOC} §5 and §7 'The joint statement' (settlement_txid is taken from txs.json or "
                   "--settlement-txid; the statement does not tie the CET's payout amounts to the clearing rows)",
        gain="Any txid beside any clearing chain.",
        check="The verifier: use the joint statement, not the clearing-only one, when a transaction matters."),
    "joint_vk_hash_clearing_only": _reading(
        B, "key_binding", "Which verifier keys does verifying_key_hash cover in the joint statements?",
        documented=f"{BATCHER_DOC} §4 Statement (verifying_key_hash is the SHA-256 of the clearing fold's key)",
        gain="The TapSighash, Secq and M17 keys are free: a verifier must pin them itself.",
        check="Watchers: pin the TapSighash, Secq and M17 keys used in native verification."),
}


def catalog():
    return [{"schema_version": 1, "id": f"{TRACK}.{name}", "track": TRACK, "probe": name, **deepcopy(probe),
             "evidence_level": EVIDENCE_LEVEL, "upstream_exploit_claim": False}
            for name, probe in PROBES.items()]


def sha256_hex(data):
    return hashlib.sha256(data).hexdigest()


def fields_changed(honest, statement):
    return [name for name, start, end in FIELDS if honest[start:end] != statement[start:end]]


def outcome_of(record):
    """The scored outcome of one probe record."""
    if record.get("kind") == "executed":
        return {"accepted": record["accepted"], "statement_equals_honest": record["statement_equals_honest"],
                "fields_changed": list(record["fields_changed"])}
    if record.get("kind") == "source_reading":
        return {"accepted": None, "source_claims_verified": record["source_claims_verified"]}
    return {"accepted": None, "not_executed": True}


def probe_step(row, record):
    return {"kind": "offchain", "label": "probe", "index": 0, "record": record,
            "actor": "auditor" if row["mode"] == "source_reading" else "prover"}


def checkout_head(root):
    """Commit a git checkout is at, read from its files (git may not be on PATH)."""
    try:
        head = (root / ".git" / "HEAD").read_text(encoding="utf-8").strip()
        if not head.startswith("ref: "):
            return head
        ref = head[5:]
        loose = root / ".git" / ref
        if loose.exists():
            return loose.read_text(encoding="utf-8").strip()
        for line in (root / ".git" / "packed-refs").read_text(encoding="utf-8").splitlines():
            if line.endswith(" " + ref):
                return line.split(" ")[0]
    except OSError:
        pass
    return None


def run_probe(probe, artifacts):
    """Run the probe binary on the fixture directory; returns its parsed output."""
    try:
        done = subprocess.run([str(probe), str(artifacts)], capture_output=True, text=True, timeout=3600,
                              check=False)
    except OSError as exc:
        raise ValidationError(f"cannot run the probe binary: {exc}") from exc
    if done.returncode != 0:
        raise ValidationError(f"probe exited {done.returncode}: {done.stderr.strip()[-400:]}")
    return done.stdout, json.loads(done.stdout)


def execute(binary, directory, rows=None):
    """Run every probe. `binary` (a bitcoind path in the other tracks) is unused: no Core here."""
    del binary
    probe = os.environ.get("BVA_SHZ_PROBE")
    if not probe:
        raise ValidationError("set BVA_SHZ_PROBE to the shz-statement-probe binary")
    if not os.environ.get("BVA_SHZ_ARTIFACTS"):
        raise ValidationError("set BVA_SHZ_ARTIFACTS to the target's " + FIXTURE_DIRECTORY + " directory")
    artifacts = Path(os.environ["BVA_SHZ_ARTIFACTS"])
    rows = deepcopy(rows or catalog())
    raw, out = run_probe(probe, artifacts)
    directory = Path(directory)
    directory.mkdir(parents=True, exist_ok=True)
    (directory / "probe.json").write_text(raw, encoding="utf-8")
    fixtures = {name: sha256_hex((artifacts / name).read_bytes()) for name in FIXTURES}
    if fixtures != out["fixtures"]:
        raise ValidationError("the fixture files changed while the probe ran")
    lock = PROBE_CRATE / "Cargo.lock"
    provenance = {
        "upstream": UPSTREAM, "target_repository": out["target"]["repository"], "target_commit": out["target"]["rev"],
        "fixture_directory": FIXTURE_DIRECTORY, "fixtures": fixtures, "fixture_checks": out["fixture_checks"],
        "source_checkout_head": checkout_head(artifacts.parents[3]), "source_files": out["source"]["files_sha256"],
        "rustc": out["probe"]["rustc"],
        "probe": {**out["probe"], "binary_sha256": sha256_hex(Path(probe).read_bytes())},
        "probe_crate_lock_sha256": sha256_hex(lock.read_bytes()) if lock.exists() else None,
        "ran": out["ran"], "honest": out["honest"],
    }
    records = {r["id"]: r for r in out["records"]}
    cases = []
    for row in rows:
        record = records.get(row["probe"])
        if record is None:
            raise ValidationError(f"the probe emitted no record for {row['probe']}")
        outcome = outcome_of(record)
        cases.append({**row, "steps": [probe_step(row, record)], "outcome": outcome,
                      "expectation_met": outcome == row["expected"]})
    report = finalize_report(TRACK, provenance, rows, cases)
    report["campaign_id"] = CAMPAIGN_ID
    report["evidence_level"] = EVIDENCE_LEVEL
    executed = [c for c in cases if c["mode"] == "executed"]
    report["summary"].update({
        "executed": len(executed),
        "accepted": [c["id"] for c in executed if c["outcome"]["accepted"]],
        "refused": [c["id"] for c in executed if c["outcome"]["accepted"] is False],
        "accepted_mutations": [c["id"] for c in executed if c["outcome"]["accepted"] and c["variant"] == "mutation"],
        "source_readings": sum(1 for c in cases if c["mode"] == "source_reading"),
        "needs_new_clearing_proof": [c["id"] for c in executed
                                     if c["steps"][0]["record"].get("detail", {}).get("needs_new_clearing_proof")],
    })
    report.pop("evidence_hash", None)
    report["evidence_hash"] = digest(report)
    return report


def _is_hash(value):
    return isinstance(value, str) and len(value) == 64 and all(c in "0123456789abcdef" for c in value)


def _audit_executed(record, honest):
    problems = []
    statement = record.get("statement_hex")
    if record.get("accepted") is True:
        try:
            raw = bytes.fromhex(statement)
        except (TypeError, ValueError):
            return ["accepted without a statement"]
        base = honest.get(record.get("honest_ref")) or {}
        try:
            reference = bytes.fromhex(base.get("statement_hex"))
        except (TypeError, ValueError):
            return ["no honest statement to compare with"]
        if len(raw) != 304 or raw[:33] != MAGIC:
            problems.append("statement is not a 304-byte settlement statement")
        if record.get("error") is not None:
            problems.append("accepted with an error")
        if sha256_hex(raw) != record.get("statement_sha256"):
            problems.append("statement_sha256 is not the hash of the statement")
        if record.get("statement_equals_honest") != (raw == reference):
            problems.append("statement_equals_honest does not follow from the statement")
        if record.get("fields_changed") != fields_changed(reference, raw):
            problems.append("fields_changed does not follow from the statement")
        circuit = (record.get("detail") or {}).get("circuit")
        if isinstance(circuit, dict) and circuit.get("circuit_checked", True):
            steps = circuit.get("steps") or []
            if not steps or not all(s.get("satisfied") is True for s in steps) or circuit.get("all_steps_satisfied") is not True:
                problems.append("accepted although a step's constraints are not recorded as satisfied")
            if circuit.get("final_chain_equals_relation_chain_of_batches") is False:
                problems.append("accepted although the circuit's chain differs from the relation's")
    elif record.get("accepted") is False:
        if not isinstance(record.get("error"), str) or not record["error"]:
            problems.append("refused without the target's error")
        if statement is not None or record.get("statement_sha256") is not None:
            problems.append("refused with a statement")
        if record.get("statement_equals_honest") is not False or record.get("fields_changed") != []:
            problems.append("refused with statement fields")
    else:
        problems.append("executed record without a verdict")
    return problems


def _audit_reading(record, source_files):
    claims = list(record.get("claims") or []) + list(record.get("absent") or [])
    problems = []
    if not claims:
        problems.append("source reading without a claim")
    if record.get("source_claims_verified") != all(c.get("verified") is True for c in claims):
        problems.append("source_claims_verified does not follow from the claims")
    for claim in claims:
        if not _is_hash(source_files.get(claim.get("file"))):
            problems.append(f"no recorded hash for {claim.get('file')}")
    return problems


def audit(report):
    """Offline audit of a saved report; returns a list of problems."""
    rows = catalog()
    problems = check_report_envelope(report, TRACK, rows)
    if report.get("evidence_level") != EVIDENCE_LEVEL:
        problems.append(f"wrong evidence_level: {report.get('evidence_level')}")
    provenance = report.get("provenance") or {}
    if provenance.get("target_commit") != TARGET_COMMIT or provenance.get("upstream") != UPSTREAM:
        problems.append("provenance does not name the pinned target commit")
    fixtures = provenance.get("fixtures") or {}
    if set(fixtures) != set(FIXTURES) or not all(_is_hash(v) for v in fixtures.values()):
        problems.append("provenance does not record a hash for every fixture file")
    if not all(v is True for v in (provenance.get("fixture_checks") or {"": False}).values()):
        problems.append("a fixture consistency check is not recorded as passed")
    if not str(provenance.get("rustc", "")).startswith("rustc "):
        problems.append("provenance does not record the rustc version")
    probe = provenance.get("probe") or {}
    lock = probe.get("cargo_lock_sha256")
    if not _is_hash(lock) or lock != provenance.get("probe_crate_lock_sha256"):
        problems.append("the probe binary was not built from the recorded probe crate lock")
    committed = PROBE_CRATE / "Cargo.lock"
    if committed.exists() and sha256_hex(committed.read_bytes()) != lock:
        problems.append("the probe crate's Cargo.lock in this tree differs from the one the evidence was built from")
    if (provenance.get("ran") or {}).get("proving") is not False:
        problems.append("provenance does not state that no proving ran")
    honest = provenance.get("honest") or {}
    batcher = honest.get("batcher") or {}
    if batcher.get("statement_sha256") != HONEST_STATEMENT_SHA256:
        problems.append("the honest baseline is not the target's recorded statement")
    for name, base in honest.items():
        try:
            if base is not None and sha256_hex(bytes.fromhex(base["statement_hex"])) != base["statement_sha256"]:
                problems.append(f"honest {name} statement hash mismatch")
        except (KeyError, TypeError, ValueError):
            problems.append(f"honest {name} statement is malformed")
    by_id = {r["id"]: r for r in rows}
    for case in report.get("cases", []):
        row = by_id.get(case.get("id"))
        if row is None:
            continue
        cid, steps = row["id"], case.get("steps") or []
        if len(steps) != 1 or {k: steps[0].get(k) for k in ("kind", "label", "index")} != \
                {"kind": "offchain", "label": "probe", "index": 0} or steps[0].get("actor") != probe_step(row, {})["actor"]:
            problems.append(f"{cid}: not a single probe step")
            continue
        record = steps[0].get("record") or {}
        if record.get("id") != row["probe"] or record.get("target") != row["target"] or record.get("kind") != row["mode"]:
            problems.append(f"{cid}: the record is not this row's probe")
            continue
        found = _audit_executed(record, honest) if row["mode"] == "executed" else \
            _audit_reading(record, provenance.get("source_files") or {})
        problems += [f"{cid}: {p}" for p in found]
        if not found and outcome_of(record) != case.get("outcome"):
            problems.append(f"{cid}: outcome does not follow from the record")
    baseline = next((c for c in report.get("cases", []) if c.get("probe") == "honest_baseline"), None)
    if baseline is not None:
        record = (baseline.get("steps") or [{}])[0].get("record") or {}
        if record.get("statement_sha256") != HONEST_STATEMENT_SHA256:
            problems.append("honest_baseline did not reproduce the target's recorded statement")
    return problems


def fixture_drift(report, artifacts=None):
    """Fixture files whose current hash differs from the one the report recorded (needs the target)."""
    artifacts = Path(artifacts or os.environ["BVA_SHZ_ARTIFACTS"])
    recorded = (report.get("provenance") or {}).get("fixtures") or {}
    return [name for name in FIXTURES
            if not (artifacts / name).exists() or sha256_hex((artifacts / name).read_bytes()) != recorded.get(name)]
