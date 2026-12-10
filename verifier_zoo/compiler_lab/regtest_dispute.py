"""Phase D: End-to-End WHIR-Backed Settlement Dispute on Stock Bitcoin Core Regtest.

Executes a real, isolated stock Bitcoin Core v31.1.0 regtest settlement dispute
bound to a real WHIR-GPU-ZOO-01 held-out settlement batch (`zoo_1r_05`, family
`F06_heldout_stress_fees`) using BIP-341 Taproot script-path spending, NUMS
unspendable internal keys, BIP-68 CSV relative timelocks, P2A keyless fee-bump
anchors, OP_RETURN statement anchoring, SHA256 reject-label hashlock disprove,
and input-wire equivocation slashing.

Measures exact Bitcoin Core consensus-verified transaction weights (WU), vsizes,
witness byte sizes, and block heights across:
1. Honest settlement path (Vault -> Assert -> CSV Payout, plus negative premature payout rejection).
2. Fraudulent claim -> Challenge Kickoff -> Bisection Commitment -> Disputed-Leaf
   Reject-Label Slash (plus negative wrong-preimage rejection).
3. Input-wire equivocation slash (revealing conflicting label_0 & label_1 preimages).

Explicitly preserves `production_ready: false` and `funded_verdict_binding: false`,
recording every consensus gap that stock Bitcoin Core cannot enforce natively.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
import tempfile
from decimal import Decimal
from pathlib import Path
from typing import Any, Dict, List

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

# Deterministic public test-only secrets (NEVER real keys!)
SEC_OPERATOR = 0x5A750001
SEC_CHALLENGER = 0x5A750002
SEC_DESK = 0x5A750003
SEC_PAYOUT = 0x5A750004

WINDOW_CSV = 6
DISPUTE_CSV = 6
VAULT_SATS = 100_000
BOND_SATS = 20_000
P2A_SATS = 240
FEE_SATS = 1_500


def _encode_bech32m_p2tr_regtest(witness_program: bytes) -> str:
    """Minimal BIP-350 bech32m encoder for regtest P2TR (`bcrt1p...`) funding addresses."""
    charset = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"

    def polymod(values: List[int]) -> int:
        gen = [0x3B6A57B2, 0x26508E6D, 0x1EA119FA, 0x3D4233DD, 0x2A1462B3]
        chk = 1
        for v in values:
            b = chk >> 25
            chk = ((chk & 0x1FFFFFF) << 5) ^ v
            for i in range(5):
                chk ^= gen[i] if ((b >> i) & 1) else 0
        return chk

    def hrp_expand(hrp: str) -> List[int]:
        return [ord(x) >> 5 for x in hrp] + [0] + [ord(x) & 31 for x in hrp]

    def convertbits(data: bytes, frombits: int, tobits: int) -> List[int]:
        acc, bits, ret, maxv = 0, 0, [], (1 << tobits) - 1
        for value in data:
            acc = (acc << frombits) | value
            bits += frombits
            while bits >= tobits:
                bits -= tobits
                ret.append((acc >> bits) & maxv)
        if bits:
            ret.append((acc << (tobits - bits)) & maxv)
        return ret

    hrp = "bcrt"
    data = [1] + convertbits(witness_program, 8, 5)
    pm = polymod(hrp_expand(hrp) + data + [0, 0, 0, 0, 0, 0]) ^ 0x2BC830A3
    checksum = [(pm >> 5 * (5 - i)) & 31 for i in range(6)]
    return hrp + "1" + "".join(charset[d] for d in data + checksum)


def _broadcast_and_mine(node: Regtest, tx: Transaction, miner_addr: str) -> Dict[str, Any]:
    raw_hex = tx.serialize().hex()
    txid = node.rpc("sendrawtransaction", raw_hex)
    assert txid == tx.txid, f"txid mismatch {txid} != {tx.txid}"
    blk = node.rpc("generatetoaddress", 1, miner_addr)[0]
    info = node.rpc("getrawtransaction", txid, True, blk)
    raw_bytes = tx.serialize()
    base_bytes = tx.serialize(witness=False)
    witness_bytes = len(raw_bytes) - len(base_bytes)
    return {
        "txid": txid,
        "wtxid": tx.wtxid,
        "block_hash": blk,
        "confirmations": int(info["confirmations"]),
        "size_bytes": int(info["size"]),
        "vsize": int(info["vsize"]),
        "weight_units": int(info["weight"]),
        "witness_bytes": witness_bytes,
    }


def _fund_p2tr_output(node: Regtest, script_pubkey: bytes, amount_sats: int, miner_addr: str) -> TxInput:
    assert len(script_pubkey) == 34 and script_pubkey[:2] == b"\x51\x20"
    addr = _encode_bech32m_p2tr_regtest(script_pubkey[2:])
    txid = node.rpc("sendtoaddress", addr, format(Decimal(amount_sats) / Decimal(100_000_000), "f"), wallet=True)
    node.rpc("generatetoaddress", 1, miner_addr)
    decoded = node.rpc("getrawtransaction", txid, True)
    for out in decoded["vout"]:
        if out["scriptPubKey"]["hex"] == script_pubkey.hex():
            return TxInput(txid, int(out["n"]), amount_sats, script_pubkey)
    raise RuntimeError("funded output not found")


def run_whir_regtest_dispute(
    bitcoind_bin: Path,
    manifest_path: Path,
) -> Dict[str, Any]:
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    batch = next(b for b in manifest["shz_batches"] if b["run_name"] == "zoo_1r_05")
    shard = next(p for p in manifest["shz_proofs"] if p["artifact_id"] == "zoo_1r_05/shard-000")

    batch_commit = bytes.fromhex(batch["batch_commitment_root_hex"])
    trace_root = bytes.fromhex(shard["trace_root"])
    vk_sha = bytes.fromhex(shard["vk_sha256"])
    statement_anchor = sha(b"WHIR-GPU-ZOO-02/stmt/v1" + batch_commit + trace_root + vk_sha)

    # Synthetic public test labels modeling garbled circuit output & equivocated wire commitments
    # (explicitly synthetic test preimages; funded garbled-circuit binding remains unbuilt!).
    reject_label = sha(b"WHIR-GPU-ZOO-02/test-reject-label/v1" + statement_anchor)[:16]
    accept_label = sha(b"WHIR-GPU-ZOO-02/test-accept-label/v1" + statement_anchor)[:16]
    h_reject = sha(reject_label)
    eq_label_0 = sha(b"WHIR-GPU-ZOO-02/test-wire0/v1" + statement_anchor)[:16]
    eq_label_1 = sha(b"WHIR-GPU-ZOO-02/test-wire1/v1" + statement_anchor)[:16]
    h_eq0, h_eq1 = sha(eq_label_0), sha(eq_label_1)

    pk_op = public(SEC_OPERATOR)
    pk_ch = public(SEC_CHALLENGER)
    pk_desk = public(SEC_DESK)
    pk_pay = public(SEC_PAYOUT)
    spk_pay = p2tr_key(pk_pay).script_pubkey
    spk_desk = p2tr_key(pk_desk).script_pubkey

    # Vault tree (NUMS internal key -> script-path only!)
    vault_claim_leaf = push(pk_op) + ops("CHECKSIGVERIFY") + push(pk_desk) + ops("CHECKSIG")
    vault_reclaim_leaf = number(144) + ops("CSV", "DROP") + push(pk_desk) + ops("CHECKSIG")
    vault_tree = TapTree((vault_claim_leaf, vault_reclaim_leaf), NUMS)

    # Assertion escrow tree (NUMS internal key):
    # - Leaf 0: CSV timeout payout to operator
    # - Leaf 1: Challenger kickoff into disputed-leaf resolution
    assert_payout_leaf = number(WINDOW_CSV) + ops("CSV", "DROP") + push(pk_op) + ops("CHECKSIG")
    assert_challenge_leaf = push(pk_ch) + ops("CHECKSIG")
    assert_tree = TapTree((assert_payout_leaf, assert_challenge_leaf), NUMS)

    # Disputed-leaf resolution tree (NUMS internal key):
    # - Leaf 0: Operator timeout reclaim if challenger fails to reveal reject label
    # - Leaf 1: Disprove slash revealing SHA256 preimage `reject_label`
    # - Leaf 2: Equivocation slash revealing BOTH `eq_label_0` and `eq_label_1`
    disp_timeout_leaf = number(DISPUTE_CSV) + ops("CSV", "DROP") + push(pk_op) + ops("CHECKSIG")
    disp_reject_leaf = ops("SHA256") + push(h_reject) + ops("EQUALVERIFY") + push(pk_ch) + ops("CHECKSIG")
    disp_equiv_leaf = (
        ops("SHA256") + push(h_eq1) + ops("EQUALVERIFY")
        + ops("SHA256") + push(h_eq0) + ops("EQUALVERIFY")
        + push(pk_ch) + ops("CHECKSIG")
    )
    dispute_tree = TapTree((disp_timeout_leaf, disp_reject_leaf, disp_equiv_leaf), NUMS)

    with tempfile.TemporaryDirectory(prefix="whir_zoo02_regtest_") as tmp:
        node = Regtest(bitcoind_bin, Path(tmp) / "core31", timeout=60)
        node.start()
        try:
            prov = node.provenance
            node.rpc("createwallet", "arena")
            miner_addr = node.rpc("getnewaddress", "", "bech32m", wallet=True)
            for start in range(0, 101, 5):
                node.rpc("generatetoaddress", min(5, 101 - start), miner_addr)

            # ------------------------------------------------------------------
            # Scenario 1: Honest Settlement Path (Vault -> Assert -> CSV Payout)
            # ------------------------------------------------------------------
            v_in1 = _fund_p2tr_output(node, vault_tree.script_pubkey, VAULT_SATS + BOND_SATS, miner_addr)
            assert_tx1 = Transaction(
                [v_in1],
                [
                    (VAULT_SATS + BOND_SATS - FEE_SATS - P2A_SATS, assert_tree.script_pubkey),
                    (P2A_SATS, P2A),
                    (0, op_return(b"WHIR2A" + statement_anchor)),
                ],
            )
            leaf_vc = vault_tree.leaf(0)
            sig_desk_1 = assert_tx1.signature(0, leaf_vc, SEC_DESK, SIGHASH_DEFAULT)
            sig_op_1 = assert_tx1.signature(0, leaf_vc, SEC_OPERATOR, SIGHASH_DEFAULT)
            assert_tx1.inputs[0].witness = [sig_desk_1, sig_op_1, leaf_vc.script, leaf_vc.control]
            assert1_rec = _broadcast_and_mine(node, assert_tx1, miner_addr)

            # Negative control 1: premature payout before CSV window MUST fail closed!
            payout_tx = Transaction(
                [TxInput(assert_tx1.txid, 0, VAULT_SATS + BOND_SATS - FEE_SATS - P2A_SATS, assert_tree.script_pubkey, sequence=WINDOW_CSV)],
                [(VAULT_SATS + BOND_SATS - 2 * FEE_SATS - P2A_SATS, spk_pay)],
            )
            leaf_ap = assert_tree.leaf(0)
            payout_tx.inputs[0].witness = [
                payout_tx.signature(0, leaf_ap, SEC_OPERATOR, SIGHASH_DEFAULT),
                leaf_ap.script,
                leaf_ap.control,
            ]
            premature_rejected = False
            premature_err = ""
            try:
                node.rpc("sendrawtransaction", payout_tx.serialize().hex())
            except CoreError as e:
                premature_rejected = True
                premature_err = str(e)
            assert premature_rejected, "premature CSV payout must be rejected by stock Bitcoin Core"

            # Advance CSV window and settle honestly
            node.rpc("generatetoaddress", WINDOW_CSV - 1, miner_addr)
            payout_rec = _broadcast_and_mine(node, payout_tx, miner_addr)

            # ------------------------------------------------------------------
            # Scenario 2: Fraudulent Claim -> Challenge Kickoff -> Reject-Label Slash
            # ------------------------------------------------------------------
            forged_trace_root = bytes([trace_root[0] ^ 0x01]) + trace_root[1:]
            forged_anchor = sha(b"WHIR-GPU-ZOO-02/stmt/v1" + batch_commit + forged_trace_root + vk_sha)

            v_in2 = _fund_p2tr_output(node, vault_tree.script_pubkey, VAULT_SATS + BOND_SATS, miner_addr)
            fraud_assert_tx = Transaction(
                [v_in2],
                [
                    (VAULT_SATS + BOND_SATS - FEE_SATS - P2A_SATS, assert_tree.script_pubkey),
                    (P2A_SATS, P2A),
                    (0, op_return(b"WHIR2F" + forged_anchor)),
                ],
            )
            sig_desk_2 = fraud_assert_tx.signature(0, leaf_vc, SEC_DESK, SIGHASH_DEFAULT)
            sig_op_2 = fraud_assert_tx.signature(0, leaf_vc, SEC_OPERATOR, SIGHASH_DEFAULT)
            fraud_assert_tx.inputs[0].witness = [sig_desk_2, sig_op_2, leaf_vc.script, leaf_vc.control]
            fraud_assert_rec = _broadcast_and_mine(node, fraud_assert_tx, miner_addr)

            # Challenger kicks off dispute, committing bisection leaf index + (entry_sh, exit_sh) digest!
            bisection_commit = sha(b"WHIR-GPU-ZOO-02/bisect-leaf/v1" + forged_anchor + (0).to_bytes(4, "little"))
            kickoff_amt = VAULT_SATS + BOND_SATS - 2 * FEE_SATS - 2 * P2A_SATS
            kickoff_tx = Transaction(
                [TxInput(fraud_assert_tx.txid, 0, VAULT_SATS + BOND_SATS - FEE_SATS - P2A_SATS, assert_tree.script_pubkey)],
                [
                    (kickoff_amt, dispute_tree.script_pubkey),
                    (P2A_SATS, P2A),
                    (0, op_return(b"WHIR2D" + bisection_commit)),
                ],
            )
            leaf_ac = assert_tree.leaf(1)
            kickoff_tx.inputs[0].witness = [
                kickoff_tx.signature(0, leaf_ac, SEC_CHALLENGER, SIGHASH_DEFAULT),
                leaf_ac.script,
                leaf_ac.control,
            ]
            kickoff_rec = _broadcast_and_mine(node, kickoff_tx, miner_addr)

            # Negative control 2: wrong reject-label preimage (accept_label) MUST fail closed!
            leaf_dr = dispute_tree.leaf(1)
            bad_disprove_tx = Transaction(
                [TxInput(kickoff_tx.txid, 0, kickoff_amt, dispute_tree.script_pubkey)],
                [(kickoff_amt - FEE_SATS, spk_desk)],
            )
            bad_disprove_tx.inputs[0].witness = [
                bad_disprove_tx.signature(0, leaf_dr, SEC_CHALLENGER, SIGHASH_DEFAULT),
                accept_label,
                leaf_dr.script,
                leaf_dr.control,
            ]
            wrong_preimage_rejected = False
            wrong_preimage_err = ""
            try:
                node.rpc("sendrawtransaction", bad_disprove_tx.serialize().hex())
            except CoreError as e:
                wrong_preimage_rejected = True
                wrong_preimage_err = str(e)
            assert wrong_preimage_rejected, "wrong reject label preimage must be rejected by stock Bitcoin Core"

            # Valid disprove slash revealing true `reject_label` preimage!
            disprove_tx = Transaction(
                [TxInput(kickoff_tx.txid, 0, kickoff_amt, dispute_tree.script_pubkey)],
                [(kickoff_amt - FEE_SATS, spk_desk)],
            )
            disprove_tx.inputs[0].witness = [
                disprove_tx.signature(0, leaf_dr, SEC_CHALLENGER, SIGHASH_DEFAULT),
                reject_label,
                leaf_dr.script,
                leaf_dr.control,
            ]
            disprove_rec = _broadcast_and_mine(node, disprove_tx, miner_addr)

            # ------------------------------------------------------------------
            # Scenario 3: Input-Wire Equivocation Slash (Conflicting Preimages)
            # ------------------------------------------------------------------
            v_in3 = _fund_p2tr_output(node, dispute_tree.script_pubkey, kickoff_amt, miner_addr)
            leaf_eq = dispute_tree.leaf(2)
            equiv_tx = Transaction(
                [v_in3],
                [(kickoff_amt - FEE_SATS, spk_desk)],
            )
            equiv_tx.inputs[0].witness = [
                equiv_tx.signature(0, leaf_eq, SEC_CHALLENGER, SIGHASH_DEFAULT),
                eq_label_0,
                eq_label_1,
                leaf_eq.script,
                leaf_eq.control,
            ]
            equiv_rec = _broadcast_and_mine(node, equiv_tx, miner_addr)

            # Exact measured on-chain weight totals
            honest_total_wu = assert1_rec["weight_units"] + payout_rec["weight_units"]
            dispute_single_leaf_wu = (
                fraud_assert_rec["weight_units"]
                + kickoff_rec["weight_units"]
                + disprove_rec["weight_units"]
            )
            per_bisect_round_wu = kickoff_rec["weight_units"]

            return {
                "schema": "whir-gpu-zoo-02/stock-bitcoin-core-regtest-dispute/v1",
                "bitcoin_core_provenance": prov,
                "bitcoin_core_version": prov["version"],
                "bitcoin_core_subversion": prov["subversion"],
                "chain": prov["chain"],
                "stock_consensus_only": True,
                "hypothetical_opcodes_used": [],
                "bound_zoo01_fixture": {
                    "run_name": "zoo_1r_05",
                    "semantic_family": batch["semantic_family"],
                    "split": batch["split"],
                    "batch_commitment_root_hex": batch["batch_commitment_root_hex"],
                    "shard0_trace_root_hex": shard["trace_root"],
                    "shard0_vk_sha256": shard["vk_sha256"],
                    "statement_anchor_sha256": statement_anchor.hex(),
                },
                "scenarios": {
                    "honest_settlement": {
                        "assert_tx": assert1_rec,
                        "payout_tx": payout_rec,
                        "total_weight_units": honest_total_wu,
                        "total_vsize": assert1_rec["vsize"] + payout_rec["vsize"],
                    },
                    "fraud_dispute_reject_label_slash": {
                        "fraud_assert_tx": fraud_assert_rec,
                        "dispute_kickoff_tx": kickoff_rec,
                        "disprove_slash_tx": disprove_rec,
                        "total_weight_units": dispute_single_leaf_wu,
                        "total_vsize": fraud_assert_rec["vsize"] + kickoff_rec["vsize"] + disprove_rec["vsize"],
                        "per_onchain_bisection_round_weight_units": per_bisect_round_wu,
                    },
                    "equivocation_slash": {
                        "equivocation_slash_tx": equiv_rec,
                    },
                },
                "negative_consensus_controls": {
                    "premature_csv_payout_rejected": premature_rejected,
                    "premature_csv_error": premature_err,
                    "wrong_reject_preimage_rejected": wrong_preimage_rejected,
                    "wrong_reject_preimage_error": wrong_preimage_err,
                },
                "consensus_gaps_preventing_production": [
                    "Stock Bitcoin Script enforces SHA256 reject-label and equivocation hashlocks, CSV timelocks, and Taproot script-path spends, NOT in-Script WHIR/Poseidon2 or Trace-VM V2 evaluation.",
                    "Binding the reject-label hashlock H(reject_label) to an honest garbling of the specific WHIR-ZOO-02 circuit requires a pre-funding 1-of-N presigning + cut-and-choose / DV-SNARK setup ceremony.",
                    "Off-chain garbled-table and input-label data availability (withholding by a malicious operator) is NOT enforceable by stock Bitcoin consensus alone.",
                    "Dynamic on-chain bisection across arbitrary trace lengths requires either pre-signed fixed-topology transaction trees (N-round presigning) or covenant opcodes (OP_CAT / OP_CTV / OP_CSFS), which are not active on stock Bitcoin.",
                ],
                "production_ready": False,
                "funded_verdict_binding": False,
            }
        finally:
            node.close()


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--bitcoind", required=True, type=Path)
    ap.add_argument(
        "--manifest",
        default=ARENA_ROOT / "verifier_zoo" / "evidence" / "whir_gpu_zoo_01_corpus_manifest.json",
        type=Path,
    )
    ap.add_argument("--out", required=True, type=Path)
    args = ap.parse_args()
    receipt = run_whir_regtest_dispute(args.bitcoind, args.manifest)
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(receipt, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(
        json.dumps(
            {
                "ok": True,
                "bitcoin_core_subversion": receipt["bitcoin_core_subversion"],
                "honest_wu": receipt["scenarios"]["honest_settlement"]["total_weight_units"],
                "dispute_wu": receipt["scenarios"]["fraud_dispute_reject_label_slash"]["total_weight_units"],
                "equivocation_wu": receipt["scenarios"]["equivocation_slash"]["equivocation_slash_tx"]["weight_units"],
                "negatives_rejected": (
                    receipt["negative_consensus_controls"]["premature_csv_payout_rejected"]
                    and receipt["negative_consensus_controls"]["wrong_reject_preimage_rejected"]
                ),
                "out": str(args.out),
            },
            indent=2,
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
