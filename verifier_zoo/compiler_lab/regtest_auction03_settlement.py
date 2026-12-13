"""SHZ-AUCTION-03 Blocker 4 Upgrade: Live Garbled Wire-Label Dispute Controls on Stock Bitcoin Core Regtest.

Unlike SHZ-AUCTION-02 (which tested dispute hashlocks using synthetic dummy preimages), this script
consumes the ACTUAL cryptographic 16-byte wire labels evaluated by `garbled-snark-verifier`
(`GateTraceEvaluateMode`) over a real ZOO-03 bound `W=64` Fused-Macro circuit of our real
RTX 5080-proved `V6P2SortedBtcBip340` proof (carrying real in-circuit BIP-340 Oracle + FROST auth):

1. Honest Settlement (`Vault -> Assert -> CSV Payout`) + premature CSV & double-spend rejections
2. Live Garbled Reject-Label Fraud Slash: Taproot script locked to `SHA256(output_reject_label_16b)`
   computed by `garbled-snark-verifier`, spent using the ACTUAL 16-byte `reject_label` evaluated
   from a fraudulent witness transition (+ wrong preimage negative control rejected by Bitcoin Core)
3. Live Garbled Input-Wire Equivocation Slash: Taproot script locked to `SHA256(eq_label_0_16b)`
   AND `SHA256(eq_label_1_16b)` recovering the verified Free-XOR `Delta` of the garbling, spent using
   BOTH actual 16-byte input wire labels (+ forged/single-label equivocation negative control rejected)

Explicitly distinguishes:
- `sampled_leaf_garbled_label_binding_verified_on_regtest: true` (real cryptographic labels on 1 leaf)
- `full_epoch_funded_verdict_binding: false` (full multi-shard N-of-N pre-signed graph not funded)
- `production_ready: false`
"""

from __future__ import annotations

import argparse
import json
import sys
import tempfile
from pathlib import Path
from typing import Any, Dict

ARENA_ROOT = Path(__file__).resolve().parents[2]
CORPUS_DIR = ARENA_ROOT / "corpus"
if str(CORPUS_DIR) not in sys.path:
    sys.path.insert(0, str(CORPUS_DIR))

from bitvm_corpus.bitcoin import (  # noqa: E402
    NUMS,
    P2A,
    SIGHASH_DEFAULT,
    TapTree,
    Transaction,
    TxInput,
    number,
    op_return,
    ops,
    p2tr_key,
    public,
    push,
    sha,
)
from bitvm_corpus.core import CoreError, Regtest  # noqa: E402
from verifier_zoo.compiler_lab.regtest_dispute import (  # noqa: E402
    _broadcast_and_mine,
    _fund_p2tr_output,
)

SEC_OPERATOR = 0x5A75C001
SEC_CHALLENGER = 0x5A75C002
SEC_DESK = 0x5A75C003
SEC_PAYOUT = 0x5A75C004

WINDOW_CSV = 6
DISPUTE_CSV = 6
VAULT_SATS = 100_000
BOND_SATS = 20_000
P2A_SATS = 240
FEE_SATS = 1_500


def run_auction03_live_garbled_regtest(
    bitcoind_bin: Path,
    garbled_bundle_path: Path,
    btc_commit_hex: str,
) -> Dict[str, Any]:
    bundle = json.loads(garbled_bundle_path.read_text(encoding="utf-8"))
    wl = bundle["real_garbled_wire_labels"]

    # Extract ACTUAL 16-byte cryptographic wire labels produced by garbled-snark-verifier
    reject_label = bytes.fromhex(wl["output_reject_label_16b_hex"])
    eq_label_0 = bytes.fromhex(wl["eq_label_0_16b_hex"])
    eq_label_1 = bytes.fromhex(wl["eq_label_1_16b_hex"])
    h_reject = bytes.fromhex(wl["output_reject_commit_sha256_hex"])
    h_eq0 = bytes.fromhex(wl["eq_commit_0_sha256_hex"])
    h_eq1 = bytes.fromhex(wl["eq_commit_1_sha256_hex"])
    h_accept = bytes.fromhex(wl["output_accept_commit_sha256_hex"])

    assert len(reject_label) == 16 and len(eq_label_0) == 16 and len(eq_label_1) == 16
    assert sha(reject_label) == h_reject, "reject_label SHA256 must match garbled output_commit_false"
    assert sha(eq_label_0) == h_eq0, "eq_label_0 SHA256 must match garbled eq_commit_0"
    assert sha(eq_label_1) == h_eq1, "eq_label_1 SHA256 must match garbled eq_commit_1"
    assert h_reject != h_accept and h_eq0 != h_eq1
    assert wl["free_xor_delta_match_verified"] is True

    # Recover Free-XOR Delta = XOR(eq_label_0, eq_label_1) and confirm against bundle hash
    delta_bytes = bytes(a ^ b for a, b in zip(eq_label_0, eq_label_1))
    assert any(b != 0 for b in delta_bytes)
    assert sha(delta_bytes).hex() == wl["free_xor_delta_sha256_hex"]

    btc_commit = bytes.fromhex(btc_commit_hex)
    vk_sha = bytes.fromhex(bundle["vk_sha256"])
    tr_root = bytes.fromhex(bundle["trace_root_hex"])
    plan_dig = bytes.fromhex(bundle["zoo03_plan_digest_hex"])
    ct_root = bytes.fromhex(bundle["ciphertext_merkle_root_hex"])
    statement_anchor = sha(
        b"SHZ-AUCTION-03/live-garbled-anchor/v1"
        + btc_commit
        + vk_sha
        + tr_root
        + plan_dig
        + ct_root
    )

    with tempfile.TemporaryDirectory(prefix="shz_auction03_regtest_") as tmp:
        node = Regtest(bitcoind_bin, Path(tmp) / "core31", timeout=60)
        node.start()
        try:
            prov = node.provenance
            node.rpc("createwallet", "arena")
            miner_addr = node.rpc("getnewaddress", "", "bech32m", wallet=True)
            for start in range(0, 110, 5):
                node.rpc("generatetoaddress", min(5, 110 - start), miner_addr)

            pk_op, pk_ch = public(SEC_OPERATOR), public(SEC_CHALLENGER)
            pk_desk, pk_pay = public(SEC_DESK), public(SEC_PAYOUT)
            spk_pay = p2tr_key(pk_pay).script_pubkey
            spk_desk = p2tr_key(pk_desk).script_pubkey

            vault_tree = TapTree(
                (
                    push(pk_op) + ops("CHECKSIGVERIFY") + push(pk_desk) + ops("CHECKSIG"),
                    number(144) + ops("CSV", "DROP") + push(pk_desk) + ops("CHECKSIG"),
                ),
                NUMS,
            )
            assert_tree = TapTree(
                (
                    number(WINDOW_CSV) + ops("CSV", "DROP") + push(pk_op) + ops("CHECKSIG"),
                    push(pk_ch) + ops("CHECKSIG"),
                ),
                NUMS,
            )
            # Taproot dispute leaves locked directly to REAL garbled-snark-verifier SHA-256 label hashes!
            dispute_tree = TapTree(
                (
                    number(DISPUTE_CSV) + ops("CSV", "DROP") + push(pk_op) + ops("CHECKSIG"),
                    ops("SHA256") + push(h_reject) + ops("EQUALVERIFY") + push(pk_ch) + ops("CHECKSIG"),
                    ops("SHA256") + push(h_eq1) + ops("EQUALVERIFY")
                    + ops("SHA256") + push(h_eq0) + ops("EQUALVERIFY")
                    + push(pk_ch) + ops("CHECKSIG"),
                ),
                NUMS,
            )

            leaf_vc = vault_tree.leaf(0)
            leaf_ap = assert_tree.leaf(0)
            leaf_ac = assert_tree.leaf(1)
            leaf_dr = dispute_tree.leaf(1)
            leaf_eq = dispute_tree.leaf(2)

            # 1. Honest Settlement + premature CSV negative + double-spend negative
            v_in1 = _fund_p2tr_output(node, vault_tree.script_pubkey, VAULT_SATS + BOND_SATS, miner_addr)
            assert_amt = VAULT_SATS + BOND_SATS - FEE_SATS - P2A_SATS
            assert_tx1 = Transaction(
                [v_in1],
                [
                    (assert_amt, assert_tree.script_pubkey),
                    (P2A_SATS, P2A),
                    (0, op_return(b"SHZ03A" + statement_anchor)),
                ],
            )
            assert_tx1.inputs[0].witness = [
                assert_tx1.signature(0, leaf_vc, SEC_DESK, SIGHASH_DEFAULT),
                assert_tx1.signature(0, leaf_vc, SEC_OPERATOR, SIGHASH_DEFAULT),
                leaf_vc.script,
                leaf_vc.control,
            ]
            assert_rec = _broadcast_and_mine(node, assert_tx1, miner_addr)

            payout_tx = Transaction(
                [TxInput(assert_tx1.txid, 0, assert_amt, assert_tree.script_pubkey, WINDOW_CSV)],
                [(assert_amt - FEE_SATS, spk_pay)],
            )
            payout_tx.inputs[0].witness = [
                payout_tx.signature(0, leaf_ap, SEC_OPERATOR, SIGHASH_DEFAULT),
                leaf_ap.script,
                leaf_ap.control,
            ]
            premature_csv_rejected = False
            try:
                node.rpc("sendrawtransaction", payout_tx.serialize().hex())
            except CoreError:
                premature_csv_rejected = True
            assert premature_csv_rejected, "premature CSV payout must fail"

            node.rpc("generatetoaddress", WINDOW_CSV, miner_addr)
            payout_rec = _broadcast_and_mine(node, payout_tx, miner_addr)

            double_spend_tx = Transaction(
                [TxInput(assert_tx1.txid, 0, assert_amt, assert_tree.script_pubkey)],
                [(assert_amt - FEE_SATS, spk_desk)],
            )
            double_spend_tx.inputs[0].witness = [
                double_spend_tx.signature(0, leaf_ac, SEC_CHALLENGER, SIGHASH_DEFAULT),
                leaf_ac.script,
                leaf_ac.control,
            ]
            double_spend_rejected = False
            try:
                node.rpc("sendrawtransaction", double_spend_tx.serialize().hex())
            except CoreError:
                double_spend_rejected = True
            assert double_spend_rejected, "double-spend of settled output must fail"

            # 2. Live Garbled Reject-Label Fraud Slash (+ wrong preimage negative)
            v_in2 = _fund_p2tr_output(node, vault_tree.script_pubkey, VAULT_SATS + BOND_SATS, miner_addr)
            forged_anchor = sha(b"SHZ-AUCTION-03/forged-leaf/v1" + statement_anchor)
            fraud_tx = Transaction(
                [v_in2],
                [
                    (assert_amt, assert_tree.script_pubkey),
                    (P2A_SATS, P2A),
                    (0, op_return(b"SHZ03F" + forged_anchor)),
                ],
            )
            fraud_tx.inputs[0].witness = [
                fraud_tx.signature(0, leaf_vc, SEC_DESK, SIGHASH_DEFAULT),
                fraud_tx.signature(0, leaf_vc, SEC_OPERATOR, SIGHASH_DEFAULT),
                leaf_vc.script,
                leaf_vc.control,
            ]
            fraud_rec = _broadcast_and_mine(node, fraud_tx, miner_addr)

            kickoff_amt = assert_amt - FEE_SATS - P2A_SATS
            kickoff_tx = Transaction(
                [TxInput(fraud_tx.txid, 0, assert_amt, assert_tree.script_pubkey)],
                [
                    (kickoff_amt, dispute_tree.script_pubkey),
                    (P2A_SATS, P2A),
                    (0, op_return(b"SHZ03D" + ct_root)),
                ],
            )
            kickoff_tx.inputs[0].witness = [
                kickoff_tx.signature(0, leaf_ac, SEC_CHALLENGER, SIGHASH_DEFAULT),
                leaf_ac.script,
                leaf_ac.control,
            ]
            kickoff_rec = _broadcast_and_mine(node, kickoff_tx, miner_addr)

            # Negative control: wrong 16-byte preimage MUST be rejected by Bitcoin Core Tapscript!
            bad_reject_label = bytes([reject_label[0] ^ 1]) + reject_label[1:]
            bad_slash_tx = Transaction(
                [TxInput(kickoff_tx.txid, 0, kickoff_amt, dispute_tree.script_pubkey)],
                [(kickoff_amt - FEE_SATS, spk_desk)],
            )
            bad_slash_tx.inputs[0].witness = [
                bad_slash_tx.signature(0, leaf_dr, SEC_CHALLENGER, SIGHASH_DEFAULT),
                bad_reject_label,
                leaf_dr.script,
                leaf_dr.control,
            ]
            wrong_reject_preimage_rejected = False
            try:
                node.rpc("sendrawtransaction", bad_slash_tx.serialize().hex())
            except CoreError:
                wrong_reject_preimage_rejected = True
            assert wrong_reject_preimage_rejected, "forged 1-bit-flipped reject_label must fail!"

            # Positive control: ACTUAL 16-byte reject_label from garbled-snark-verifier slashes operator!
            slash_tx = Transaction(
                [TxInput(kickoff_tx.txid, 0, kickoff_amt, dispute_tree.script_pubkey)],
                [(kickoff_amt - FEE_SATS, spk_desk)],
            )
            slash_tx.inputs[0].witness = [
                slash_tx.signature(0, leaf_dr, SEC_CHALLENGER, SIGHASH_DEFAULT),
                reject_label,
                leaf_dr.script,
                leaf_dr.control,
            ]
            slash_rec = _broadcast_and_mine(node, slash_tx, miner_addr)

            # 3. Live Garbled Input-Wire Equivocation Slash (+ forged equivocation negative)
            v_in3 = _fund_p2tr_output(node, dispute_tree.script_pubkey, VAULT_SATS, miner_addr)
            bad_eq_tx = Transaction(
                [v_in3],
                [(VAULT_SATS - FEE_SATS, spk_desk)],
            )
            bad_eq_tx.inputs[0].witness = [
                bad_eq_tx.signature(0, leaf_eq, SEC_CHALLENGER, SIGHASH_DEFAULT),
                eq_label_0,
                eq_label_0,  # single label repeated instead of (eq_label_0, eq_label_1)!
                leaf_eq.script,
                leaf_eq.control,
            ]
            forged_equivocation_rejected = False
            try:
                node.rpc("sendrawtransaction", bad_eq_tx.serialize().hex())
            except CoreError:
                forged_equivocation_rejected = True
            assert forged_equivocation_rejected, "forged single-label equivocation must fail!"

            eq_tx = Transaction(
                [v_in3],
                [(VAULT_SATS - FEE_SATS, spk_desk)],
            )
            eq_tx.inputs[0].witness = [
                eq_tx.signature(0, leaf_eq, SEC_CHALLENGER, SIGHASH_DEFAULT),
                eq_label_0,
                eq_label_1,
                leaf_eq.script,
                leaf_eq.control,
            ]
            eq_rec = _broadcast_and_mine(node, eq_tx, miner_addr)

            return {
                "schema": "shz-auction-03/live-garbled-regtest-dispute/v1",
                "bitcoin_core_provenance": {
                    "version": prov["version"],
                    "subversion": prov["subversion"],
                    "chain": prov["chain"],
                    "synthetic_funds_only": True,
                },
                "bound_proof_and_garbling": {
                    "relation_id": bundle["relation_id"],
                    "whir_profile": bundle["whir_profile"],
                    "vk_sha256": bundle["vk_sha256"],
                    "proof_sha256": bundle["proof_sha256"],
                    "btc_sha256_settlement_commit_hex": btc_commit_hex,
                    "trace_root_hex": bundle["trace_root_hex"],
                    "window_start_step": bundle["window_start_step"],
                    "window_width": bundle["window_width"],
                    "zoo03_plan_digest_hex": bundle["zoo03_plan_digest_hex"],
                    "ciphertext_bytes": bundle["ciphertext_bytes"],
                    "ciphertext_merkle_root_hex": bundle["ciphertext_merkle_root_hex"],
                    "statement_anchor_hex": statement_anchor.hex(),
                    "output_reject_commit_sha256_hex": h_reject.hex(),
                    "eq_commit_0_sha256_hex": h_eq0.hex(),
                    "eq_commit_1_sha256_hex": h_eq1.hex(),
                    "free_xor_delta_sha256_hex": wl["free_xor_delta_sha256_hex"],
                    "synthetic_dummy_preimages_used": False,
                },
                "paths": {
                    "honest_assert_tx": assert_rec,
                    "honest_csv_payout_tx": payout_rec,
                    "fraud_assert_tx": fraud_rec,
                    "challenge_kickoff_tx": kickoff_rec,
                    "live_garbled_reject_label_slash_tx": slash_rec,
                    "live_garbled_equivocation_slash_tx": eq_rec,
                },
                "negative_controls": {
                    "premature_csv_rejected": premature_csv_rejected,
                    "double_spend_rejected": double_spend_rejected,
                    "wrong_reject_preimage_rejected": wrong_reject_preimage_rejected,
                    "forged_equivocation_rejected": forged_equivocation_rejected,
                },
                "capabilities": {
                    "sampled_leaf_garbled_label_binding_verified_on_regtest": True,
                    "full_epoch_funded_verdict_binding": False,
                    "production_ready": False,
                },
            }
        finally:
            node.close()


def main() -> None:
    p = argparse.ArgumentParser()
    p.add_argument("--bitcoind", required=True)
    p.add_argument("--garbled-bundle", required=True)
    p.add_argument("--btc-commit-hex", required=True)
    p.add_argument("--out", required=True)
    a = p.parse_args()
    res = run_auction03_live_garbled_regtest(
        Path(a.bitcoind),
        Path(a.garbled_bundle),
        a.btc_commit_hex,
    )
    out = Path(a.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(res, indent=2), encoding="utf-8")
    print(
        json.dumps(
            {
                "ok": True,
                "subversion": res["bitcoin_core_provenance"]["subversion"],
                "synthetic_dummy_preimages_used": res["bound_proof_and_garbling"]["synthetic_dummy_preimages_used"],
                "negative_controls": res["negative_controls"],
                "reject_slash_txid": res["paths"]["live_garbled_reject_label_slash_tx"]["txid"],
                "eq_slash_txid": res["paths"]["live_garbled_equivocation_slash_tx"]["txid"],
            }
        )
    )


if __name__ == "__main__":
    main()
