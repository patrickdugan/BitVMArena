"""SHZ-AUCTION-01 Phase E: Stock Bitcoin Core Regtest Settlement & BitVM3 Dispute Controls.

Executes bounded, synthetic-fund stock Bitcoin Core v31.1.0 regtest controls measuring exact
consensus-verified transaction weights (WU), vsizes, witness bytes, and fees across:
1. Bilateral DLC CET settlement (N independent 1-in, 2-out P2TR CET transactions)
2. Account-Level Netted atomic settlement (1 P2TR tx with per-active-account inputs/outputs + OP_RETURN)
3. UTXORef Multilateral Clearing:
   - Full cashout (vault inputs -> vault continuations + net winner direct P2TR payouts + P2A + OP_RETURN)
   - Vault-retained rebalancing (vault inputs -> vault continuation outputs + P2A + OP_RETURN)
4. BitVM3 Optimistic Auction-Epoch Dispute Control bound to a real GPU-proved, pure-CPU
   cold-verified SHZ-AUCTION-01 settlement proof commitment (`epoch_settlement_root`, `vk_sha256`,
   `trace_root`):
   - Honest settlement (`Vault -> Assert -> CSV Payout`, plus premature CSV negative control)
   - Fraudulent auction-leaf dispute (`Fraud Assert -> Challenge Kickoff -> Reject-Label Slash`,
     plus wrong-preimage negative control)
   - Input-wire equivocation slash (`eq_label_0` & `eq_label_1`)

Explicitly preserves `production_ready: false` and `funded_verdict_binding: false`.
"""

from __future__ import annotations

import argparse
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
from verifier_zoo.compiler_lab.regtest_dispute import (  # noqa: E402
    _broadcast_and_mine,
    _fund_p2tr_output,
)

SEC_OPERATOR = 0x5A75A001
SEC_CHALLENGER = 0x5A75A002
SEC_DESK = 0x5A75A003
SEC_PAYOUT = 0x5A75A004

WINDOW_CSV = 6
DISPUTE_CSV = 6
VAULT_SATS = 100_000
BOND_SATS = 20_000
P2A_SATS = 240
FEE_SATS = 1_500


def _sign_keypath_inputs(tx: Transaction, secrets: List[int]) -> None:
    """Sign all BIP-341 P2TR key-spend inputs of `tx` (applying BIP-86 empty-root TapTweak)."""
    for idx, sec in enumerate(secrets):
        tweaked = p2tr_key(public(sec)).tweaked_secret(sec)
        sig = tx.signature(idx, None, tweaked, SIGHASH_DEFAULT)
        tx.inputs[idx].witness = [sig]


def run_auction_regtest_controls(
    bitcoind_bin: Path,
    workload_path: Path,
    bitvm_anchor_meta: Dict[str, Any],
) -> Dict[str, Any]:
    workload = json.loads(workload_path.read_text(encoding="utf-8"))
    fills = workload["fills"][:16]  # bounded 16-trade regtest comparison slice
    num_fills = len(fills)
    assert num_fills == 16, f"expected 16 fills for bounded regtest control, got {num_fills}"

    # Compute exact active accounts & net winners on the 16-fill slice
    net_by_acct: Dict[int, int] = {}
    for f in fills:
        la = int(f["long_account_id"])
        sa = int(f["short_account_id"])
        net_by_acct[la] = net_by_acct.get(la, 0) + int(f["long_payout_sats"]) - int(f["long_margin_sats"])
        net_by_acct[sa] = net_by_acct.get(sa, 0) + int(f["short_payout_sats"]) - int(f["short_margin_sats"])
    assert sum(net_by_acct.values()) == 0, "16-fill slice PnL must sum to zero"
    active_accts = sorted(net_by_acct.keys())
    winner_accts = [a for a in active_accts if net_by_acct[a] > 0]
    num_vaults = min(4, max(2, len(active_accts) // 3))

    epoch_settle_root = bytes.fromhex(workload["epoch_settlement_root_hex"])
    vk_sha = bytes.fromhex(bitvm_anchor_meta["vk_sha256"])
    trace_root = bytes.fromhex(bitvm_anchor_meta["trace_root"])
    statement_anchor = sha(b"SHZ-AUCTION-01/epoch-stmt/v1" + epoch_settle_root + trace_root + vk_sha)

    with tempfile.TemporaryDirectory(prefix="shz_auction01_regtest_") as tmp:
        node = Regtest(bitcoind_bin, Path(tmp) / "core31", timeout=60)
        node.start()
        try:
            prov = node.provenance
            node.rpc("createwallet", "arena")
            miner_addr = node.rpc("getnewaddress", "", "bech32m", wallet=True)
            for start in range(0, 110, 5):
                node.rpc("generatetoaddress", min(5, 110 - start), miner_addr)

            # ------------------------------------------------------------------
            # 1. Bilateral DLC CET Settlement (16 independent 1-in 2-out P2TR txs)
            # ------------------------------------------------------------------
            bil_wu = 0
            bil_vsize = 0
            bil_witness_bytes = 0
            bil_txids: List[str] = []
            for i in range(num_fills):
                sec_fund = 0x6100_0001 + i
                spk_fund = p2tr_key(public(sec_fund)).script_pubkey
                spk_long = p2tr_key(public(0x6200_0001 + i)).script_pubkey
                spk_short = p2tr_key(public(0x6300_0001 + i)).script_pubkey
                f_in = _fund_p2tr_output(node, spk_fund, 50_000, miner_addr)
                tx = Transaction(
                    [f_in],
                    [(24_000, spk_long), (25_000, spk_short)],
                )
                _sign_keypath_inputs(tx, [sec_fund])
                rec = _broadcast_and_mine(node, tx, miner_addr)
                bil_wu += rec["weight_units"]
                bil_vsize += rec["vsize"]
                bil_witness_bytes += rec["witness_bytes"]
                bil_txids.append(rec["txid"])

            # ------------------------------------------------------------------
            # 2. Account-Level Netted Atomic Settlement (1 P2TR tx)
            # ------------------------------------------------------------------
            acct_inputs: List[TxInput] = []
            acct_secs: List[int] = []
            acct_outputs = []
            for idx, aid in enumerate(active_accts):
                sec = 0x6400_0001 + idx
                spk = p2tr_key(public(sec)).script_pubkey
                acct_inputs.append(_fund_p2tr_output(node, spk, 50_000, miner_addr))
                acct_secs.append(sec)
                acct_outputs.append((49_000, p2tr_key(public(0x6500_0001 + idx)).script_pubkey))
            acct_outputs.append((P2A_SATS, P2A))
            acct_outputs.append((0, op_return(b"SHZAN1" + epoch_settle_root)))
            acct_tx = Transaction(acct_inputs, acct_outputs)
            _sign_keypath_inputs(acct_tx, acct_secs)
            acct_rec = _broadcast_and_mine(node, acct_tx, miner_addr)

            # ------------------------------------------------------------------
            # 3A. UTXORef Multilateral Full Cashout (num_vaults inputs -> vaults + winners + P2A + OP_RETURN)
            # ------------------------------------------------------------------
            v_inputs_full: List[TxInput] = []
            v_secs_full: List[int] = []
            v_outputs_full = []
            in_per_vault = 200_000
            for v in range(num_vaults):
                sec = 0x6600_0001 + v
                spk = p2tr_key(public(sec)).script_pubkey
                v_inputs_full.append(_fund_p2tr_output(node, spk, in_per_vault, miner_addr))
                v_secs_full.append(sec)
            win_payout = 10_000
            total_win_sats = len(winner_accts) * win_payout
            rem_pool = num_vaults * in_per_vault - total_win_sats - P2A_SATS - 3_000
            each_v_out = rem_pool // num_vaults
            for v in range(num_vaults):
                amt = each_v_out + (rem_pool - each_v_out * num_vaults if v == 0 else 0)
                v_outputs_full.append((amt, p2tr_key(public(0x6700_0001 + v)).script_pubkey))
            for idx, _aid in enumerate(winner_accts):
                v_outputs_full.append((win_payout, p2tr_key(public(0x6800_0001 + idx)).script_pubkey))
            v_outputs_full.append((P2A_SATS, P2A))
            v_outputs_full.append((0, op_return(b"SHZUF1" + epoch_settle_root)))
            utxo_full_tx = Transaction(v_inputs_full, v_outputs_full)
            _sign_keypath_inputs(utxo_full_tx, v_secs_full)
            utxo_full_rec = _broadcast_and_mine(node, utxo_full_tx, miner_addr)

            # ------------------------------------------------------------------
            # 3B. UTXORef Multilateral Vault-Retained Clearing (num_vaults -> num_vaults + P2A + OP_RETURN)
            # ------------------------------------------------------------------
            v_inputs_ret: List[TxInput] = []
            v_secs_ret: List[int] = []
            v_outputs_ret = []
            for v in range(num_vaults):
                sec = 0x6900_0001 + v
                spk = p2tr_key(public(sec)).script_pubkey
                v_inputs_ret.append(_fund_p2tr_output(node, spk, 100_000, miner_addr))
                v_secs_ret.append(sec)
                v_outputs_ret.append((99_000, p2tr_key(public(0x6A00_0001 + v)).script_pubkey))
            v_outputs_ret.append((P2A_SATS, P2A))
            v_outputs_ret.append((0, op_return(b"SHZUR1" + epoch_settle_root)))
            utxo_ret_tx = Transaction(v_inputs_ret, v_outputs_ret)
            _sign_keypath_inputs(utxo_ret_tx, v_secs_ret)
            utxo_ret_rec = _broadcast_and_mine(node, utxo_ret_tx, miner_addr)

            # ------------------------------------------------------------------
            # 4. BitVM3 Optimistic Auction-Epoch Settlement Dispute Control
            # ------------------------------------------------------------------
            reject_label = sha(b"SHZ-AUCTION-01/test-reject-label/v1" + statement_anchor)[:16]
            accept_label = sha(b"SHZ-AUCTION-01/test-accept-label/v1" + statement_anchor)[:16]
            eq_label_0 = sha(b"SHZ-AUCTION-01/test-wire0/v1" + statement_anchor)[:16]
            eq_label_1 = sha(b"SHZ-AUCTION-01/test-wire1/v1" + statement_anchor)[:16]
            h_reject, h_eq0, h_eq1 = sha(reject_label), sha(eq_label_0), sha(eq_label_1)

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

            # 4a. Honest Settlement + premature CSV rejection
            v_in1 = _fund_p2tr_output(node, vault_tree.script_pubkey, VAULT_SATS + BOND_SATS, miner_addr)
            assert_tx1 = Transaction(
                [v_in1],
                [
                    (VAULT_SATS + BOND_SATS - FEE_SATS - P2A_SATS, assert_tree.script_pubkey),
                    (P2A_SATS, P2A),
                    (0, op_return(b"SHZBV1" + statement_anchor)),
                ],
            )
            leaf_vc = vault_tree.leaf(0)
            assert_tx1.inputs[0].witness = [
                assert_tx1.signature(0, leaf_vc, SEC_DESK, SIGHASH_DEFAULT),
                assert_tx1.signature(0, leaf_vc, SEC_OPERATOR, SIGHASH_DEFAULT),
                leaf_vc.script,
                leaf_vc.control,
            ]
            assert1_rec = _broadcast_and_mine(node, assert_tx1, miner_addr)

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
            try:
                node.rpc("sendrawtransaction", payout_tx.serialize().hex())
            except CoreError:
                premature_rejected = True
            assert premature_rejected, "premature CSV payout must fail"
            node.rpc("generatetoaddress", WINDOW_CSV - 1, miner_addr)
            payout_rec = _broadcast_and_mine(node, payout_tx, miner_addr)

            # 4b. Fraudulent Auction Leaf Dispute -> Challenge -> Reject-Label Slash (+ wrong preimage negative)
            v_in2 = _fund_p2tr_output(node, vault_tree.script_pubkey, VAULT_SATS + BOND_SATS, miner_addr)
            forged_anchor = sha(b"SHZ-AUCTION-01/forged-leaf/v1" + statement_anchor)
            fraud_tx = Transaction(
                [v_in2],
                [
                    (VAULT_SATS + BOND_SATS - FEE_SATS - P2A_SATS, assert_tree.script_pubkey),
                    (P2A_SATS, P2A),
                    (0, op_return(b"SHZBF1" + forged_anchor)),
                ],
            )
            fraud_tx.inputs[0].witness = [
                fraud_tx.signature(0, leaf_vc, SEC_DESK, SIGHASH_DEFAULT),
                fraud_tx.signature(0, leaf_vc, SEC_OPERATOR, SIGHASH_DEFAULT),
                leaf_vc.script,
                leaf_vc.control,
            ]
            fraud_rec = _broadcast_and_mine(node, fraud_tx, miner_addr)

            kickoff_amt = VAULT_SATS + BOND_SATS - 2 * FEE_SATS - 2 * P2A_SATS
            kickoff_tx = Transaction(
                [TxInput(fraud_tx.txid, 0, VAULT_SATS + BOND_SATS - FEE_SATS - P2A_SATS, assert_tree.script_pubkey)],
                [
                    (kickoff_amt, dispute_tree.script_pubkey),
                    (P2A_SATS, P2A),
                    (0, op_return(b"SHZBD1" + sha(b"leaf-bisect" + forged_anchor))),
                ],
            )
            leaf_ac = assert_tree.leaf(1)
            kickoff_tx.inputs[0].witness = [
                kickoff_tx.signature(0, leaf_ac, SEC_CHALLENGER, SIGHASH_DEFAULT),
                leaf_ac.script,
                leaf_ac.control,
            ]
            kickoff_rec = _broadcast_and_mine(node, kickoff_tx, miner_addr)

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
            try:
                node.rpc("sendrawtransaction", bad_disprove_tx.serialize().hex())
            except CoreError:
                wrong_preimage_rejected = True
            assert wrong_preimage_rejected, "wrong preimage must be rejected"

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

            # 4c. Input-wire equivocation slash
            v_in3 = _fund_p2tr_output(node, dispute_tree.script_pubkey, kickoff_amt, miner_addr)
            leaf_eq = dispute_tree.leaf(2)
            eq_tx = Transaction(
                [v_in3],
                [(kickoff_amt - FEE_SATS, spk_desk)],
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
                "schema": "shz-auction-01/regtest-settlement-controls/v1",
                "bitcoin_core_provenance": {
                    "version": prov.get("version"),
                    "subversion": prov.get("subversion"),
                    "chain": "regtest",
                    "synthetic_funds_only": True,
                },
                "workload_id": workload["workload_id"],
                "fills_settled_on_regtest": num_fills,
                "active_accounts": len(active_accts),
                "net_winners": len(winner_accts),
                "vaults_used": num_vaults,
                "epoch_settlement_root_hex": epoch_settle_root.hex(),
                "bitvm_statement_anchor_hex": statement_anchor.hex(),
                "bound_proof_metadata": bitvm_anchor_meta,
                "settlement_weight_controls": {
                    "bilateral_16_cets": {
                        "tx_count": num_fills,
                        "total_weight_wu": bil_wu,
                        "total_vsize": bil_vsize,
                        "total_witness_bytes": bil_witness_bytes,
                        "weight_per_fill_wu": round(bil_wu / num_fills, 2),
                        "sample_txids": bil_txids[:3],
                    },
                    "account_level_netting_1tx": {
                        "tx_count": 1,
                        "inputs": len(acct_inputs),
                        "outputs": len(acct_outputs),
                        "weight_wu": acct_rec["weight_units"],
                        "vsize": acct_rec["vsize"],
                        "witness_bytes": acct_rec["witness_bytes"],
                        "weight_reduction_vs_bilateral_pct": round((1.0 - acct_rec["weight_units"] / bil_wu) * 100.0, 2),
                        "txid": acct_rec["txid"],
                    },
                    "utxoref_multilateral_full_cashout_1tx": {
                        "tx_count": 1,
                        "inputs": len(v_inputs_full),
                        "outputs": len(v_outputs_full),
                        "weight_wu": utxo_full_rec["weight_units"],
                        "vsize": utxo_full_rec["vsize"],
                        "witness_bytes": utxo_full_rec["witness_bytes"],
                        "weight_reduction_vs_bilateral_pct": round((1.0 - utxo_full_rec["weight_units"] / bil_wu) * 100.0, 2),
                        "txid": utxo_full_rec["txid"],
                    },
                    "utxoref_multilateral_vault_retained_1tx": {
                        "tx_count": 1,
                        "inputs": len(v_inputs_ret),
                        "outputs": len(v_outputs_ret),
                        "weight_wu": utxo_ret_rec["weight_units"],
                        "vsize": utxo_ret_rec["vsize"],
                        "witness_bytes": utxo_ret_rec["witness_bytes"],
                        "weight_reduction_vs_bilateral_pct": round((1.0 - utxo_ret_rec["weight_units"] / bil_wu) * 100.0, 2),
                        "txid": utxo_ret_rec["txid"],
                    },
                },
                "bitvm3_optimistic_dispute_control": {
                    "honest_assert_wu": assert1_rec["weight_units"],
                    "honest_payout_wu": payout_rec["weight_units"],
                    "honest_total_wu": assert1_rec["weight_units"] + payout_rec["weight_units"],
                    "premature_csv_payout_rejected": premature_rejected,
                    "fraud_assert_wu": fraud_rec["weight_units"],
                    "challenge_kickoff_wu": kickoff_rec["weight_units"],
                    "wrong_preimage_disprove_rejected": wrong_preimage_rejected,
                    "reject_label_slash_wu": disprove_rec["weight_units"],
                    "equivocation_slash_wu": eq_rec["weight_units"],
                    "dispute_total_wu": fraud_rec["weight_units"] + kickoff_rec["weight_units"] + disprove_rec["weight_units"],
                },
                "production_ready": False,
                "funded_verdict_binding": False,
                "unresolved_consensus_gaps": [
                    "Stock Bitcoin Core cannot natively verify WHIR proofs or execute garbled circuits on-chain; reject-label and equivocation hashlocks use synthetic test preimages without funded garbled-circuit binding.",
                    "Tier-2 epoch aggregation does not recursively verify Tier-1 WHIR proofs inside R1CS; full settlement enforcement requires either verifying all leaves or a funded hierarchical leaf-bisection dispute game.",
                    "Participant BIP-340/FROST order authorizations and oracle attestation signatures remain outside the R1CS relation.",
                ],
            }
        finally:
            node.close()


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--bitcoind", required=True)
    ap.add_argument("--workload", required=True)
    ap.add_argument("--vk-sha256", required=True)
    ap.add_argument("--trace-root", required=True)
    ap.add_argument("--relation-id", required=True)
    ap.add_argument("--whir-profile", required=True)
    ap.add_argument("--out", required=True)
    args = ap.parse_args()

    res = run_auction_regtest_controls(
        bitcoind_bin=Path(args.bitcoind),
        workload_path=Path(args.workload),
        bitvm_anchor_meta={
            "relation_id": args.relation_id,
            "whir_profile": args.whir_profile,
            "vk_sha256": args.vk_sha256,
            "trace_root": args.trace_root,
        },
    )
    out_p = Path(args.out)
    out_p.parent.mkdir(parents=True, exist_ok=True)
    out_p.write_text(json.dumps(res, indent=2) + "\n", encoding="utf-8")
    print(
        json.dumps(
            {
                "ok": True,
                "bilateral_wu": res["settlement_weight_controls"]["bilateral_16_cets"]["total_weight_wu"],
                "account_net_wu": res["settlement_weight_controls"]["account_level_netting_1tx"]["weight_wu"],
                "utxoref_full_wu": res["settlement_weight_controls"]["utxoref_multilateral_full_cashout_1tx"]["weight_wu"],
                "utxoref_ret_wu": res["settlement_weight_controls"]["utxoref_multilateral_vault_retained_1tx"]["weight_wu"],
                "bitvm3_dispute_total_wu": res["bitvm3_optimistic_dispute_control"]["dispute_total_wu"],
            },
            indent=2,
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
