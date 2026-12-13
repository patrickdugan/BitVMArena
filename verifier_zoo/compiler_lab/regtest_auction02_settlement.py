"""SHZ-AUCTION-02 Gate E/F: Stock Bitcoin Core Regtest Vault-Retained, Withdrawal & BitVM3 Controls.

Executes bounded, synthetic-fund stock Bitcoin Core v31.1.0 regtest controls anchored directly to
the in-circuit Bitcoin-facing SHA-256 settlement commitment (`btc_sha256_settlement_commit_hex`)
produced by `experimental/shz-auction-ledger-p2-btc/v2` (`V5P2SortedBtcSha`):

1. Bilateral DLC CET baseline (16 independent 1-in, 2-out P2TR CET transactions)
2. UTXORef Vault-Retained Internal Balance Update (1 atomic tx: 4 vault P2TR inputs -> 4 vault
   continuations + P2A + OP_RETURN committing `btc_sha256_settlement_commit`, 0 per-trader outputs)
3. Separate Participant Withdrawal Batches (measured independently from internal balance updates):
   - 10% withdrawal cohort (`1` vault liquidity UTXO -> withdrawing participant P2TR outputs + change + P2A)
   - 50% withdrawal cohort (`1` vault liquidity UTXO -> withdrawing participant P2TR outputs + change + P2A)
4. BitVM3 Optimistic Epoch-Dispute Control bound to `btc_sha256_settlement_commit`, `vk_sha256`,
   `trace_root`, and ZOO-03 `plan_digest`:
   - Honest settle (`Vault -> Assert -> CSV Payout`) + premature CSV negative control
   - Fraudulent shard dispute (`Fraud Assert -> Challenge Kickoff -> Reject-Label Slash`) + wrong-preimage negative control
   - Input-wire equivocation slash (`eq_label_0` & `eq_label_1`) + double-spend negative control

Strictly preserves `production_ready: false` and `funded_verdict_binding: false`.
"""

from __future__ import annotations

import argparse
import json
import sys
import tempfile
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

SEC_OPERATOR = 0x5A75B001
SEC_CHALLENGER = 0x5A75B002
SEC_DESK = 0x5A75B003
SEC_PAYOUT = 0x5A75B004

WINDOW_CSV = 6
DISPUTE_CSV = 6
VAULT_SATS = 100_000
BOND_SATS = 20_000
P2A_SATS = 240
FEE_SATS = 1_500


def _sign_keypath_inputs(tx: Transaction, secrets: List[int]) -> None:
    for idx, sec in enumerate(secrets):
        tweaked = p2tr_key(public(sec)).tweaked_secret(sec)
        sig = tx.signature(idx, None, tweaked, SIGHASH_DEFAULT)
        tx.inputs[idx].witness = [sig]


def run_auction02_regtest_controls(
    bitcoind_bin: Path,
    workload_path: Path,
    btc_commit_hex: str,
    vk_sha256: str,
    trace_root: str,
    zoo03_plan_digest_hex: str,
    relation_id: str,
    whir_profile: str,
) -> Dict[str, Any]:
    workload = json.loads(workload_path.read_text(encoding="utf-8"))
    fills = workload["fills"][:16]
    num_fills = len(fills)
    assert num_fills == 16

    net_by_acct: Dict[int, int] = {}
    total_fee = 0
    for f in fills:
        la = int(f["long_account_id"])
        sa = int(f["short_account_id"])
        net_by_acct[la] = net_by_acct.get(la, 0) + int(f["long_payout_sats"]) - int(f["long_margin_sats"])
        net_by_acct[sa] = net_by_acct.get(sa, 0) + int(f["short_payout_sats"]) - int(f["short_margin_sats"])
        total_fee += int(f["fee_sats"])
    assert sum(net_by_acct.values()) + total_fee == 0, "16-fill slice must conserve trader PnL + fee == 0"
    active_accts = sorted(net_by_acct.keys())
    num_vaults = 4

    btc_commit = bytes.fromhex(btc_commit_hex)
    vk_sha = bytes.fromhex(vk_sha256)
    tr_root = bytes.fromhex(trace_root)
    plan_dig = bytes.fromhex(zoo03_plan_digest_hex)
    assert len(btc_commit) == 32 and len(vk_sha) == 32 and len(tr_root) == 32 and len(plan_dig) == 32
    statement_anchor = sha(b"SHZ-AUCTION-02/epoch-stmt/v2" + btc_commit + tr_root + vk_sha + plan_dig)

    with tempfile.TemporaryDirectory(prefix="shz_auction02_regtest_") as tmp:
        node = Regtest(bitcoind_bin, Path(tmp) / "core31", timeout=60)
        node.start()
        try:
            prov = node.provenance
            node.rpc("createwallet", "arena")
            miner_addr = node.rpc("getnewaddress", "", "bech32m", wallet=True)
            for start in range(0, 110, 5):
                node.rpc("generatetoaddress", min(5, 110 - start), miner_addr)

            # 1. Bilateral DLC CET baseline (16 independent 1-in 2-out P2TR txs)
            bil_wu = bil_vsize = bil_wit = 0
            bil_txids: List[str] = []
            for i in range(num_fills):
                sec_f = 0x7100_0001 + i
                f_in = _fund_p2tr_output(node, p2tr_key(public(sec_f)).script_pubkey, 50_000, miner_addr)
                tx = Transaction(
                    [f_in],
                    [
                        (24_000, p2tr_key(public(0x7200_0001 + i)).script_pubkey),
                        (25_000, p2tr_key(public(0x7300_0001 + i)).script_pubkey),
                    ],
                )
                _sign_keypath_inputs(tx, [sec_f])
                rec = _broadcast_and_mine(node, tx, miner_addr)
                bil_wu += rec["weight_units"]
                bil_vsize += rec["vsize"]
                bil_wit += rec["witness_bytes"]
                bil_txids.append(rec["txid"])

            # 2. UTXORef Vault-Retained Internal Balance Update (4 vault inputs -> 4 vaults + P2A + OP_RETURN)
            v_ins: List[TxInput] = []
            v_secs: List[int] = []
            v_outs = []
            for v in range(num_vaults):
                sec = 0x7400_0001 + v
                v_ins.append(_fund_p2tr_output(node, p2tr_key(public(sec)).script_pubkey, 200_000, miner_addr))
                v_secs.append(sec)
                v_outs.append((199_000, p2tr_key(public(0x7500_0001 + v)).script_pubkey))
            v_outs.append((P2A_SATS, P2A))
            v_outs.append((0, op_return(b"SHZ02V" + btc_commit)))
            ret_tx = Transaction(v_ins, v_outs)
            _sign_keypath_inputs(ret_tx, v_secs)
            ret_rec = _broadcast_and_mine(node, ret_tx, miner_addr)

            # 3A & 3B. Separate Participant Withdrawal Batches (measured independently from internal updates!)
            def run_withdrawal_batch(tag: int, num_withdrawals: int) -> Dict[str, Any]:
                sec_liq = 0x7600_0001 + tag
                in_sats = num_withdrawals * 10_000 + 50_000
                liq_in = _fund_p2tr_output(node, p2tr_key(public(sec_liq)).script_pubkey, in_sats, miner_addr)
                outs = [
                    (10_000, p2tr_key(public(0x7700_0001 + tag * 1000 + j)).script_pubkey)
                    for j in range(num_withdrawals)
                ]
                change_sats = in_sats - num_withdrawals * 10_000 - P2A_SATS - 2_000
                outs.append((change_sats, p2tr_key(public(0x7800_0001 + tag)).script_pubkey))
                outs.append((P2A_SATS, P2A))
                wtx = Transaction([liq_in], outs)
                _sign_keypath_inputs(wtx, [sec_liq])
                wrec = _broadcast_and_mine(node, wtx, miner_addr)
                return {
                    "withdrawing_participants": num_withdrawals,
                    "tx_count": 1,
                    "inputs": 1,
                    "outputs": len(outs),
                    "weight_wu": wrec["weight_units"],
                    "vsize": wrec["vsize"],
                    "witness_bytes": wrec["witness_bytes"],
                    "marginal_vsize_per_withdrawal": round(wrec["vsize"] / max(1, num_withdrawals), 2),
                    "txid": wrec["txid"],
                }

            wd_10pct = run_withdrawal_batch(1, max(2, round(len(active_accts) * 0.10)))
            wd_50pct = run_withdrawal_batch(2, max(6, round(len(active_accts) * 0.50)))

            # 4. BitVM3 Optimistic Dispute Control bound to V5 btc_sha256_settlement_commit + ZOO-03 plan_digest
            reject_label = sha(b"SHZ-AUCTION-02/test-reject-label/v2" + statement_anchor)[:16]
            accept_label = sha(b"SHZ-AUCTION-02/test-accept-label/v2" + statement_anchor)[:16]
            eq_label_0 = sha(b"SHZ-AUCTION-02/test-wire0/v2" + statement_anchor)[:16]
            eq_label_1 = sha(b"SHZ-AUCTION-02/test-wire1/v2" + statement_anchor)[:16]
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

            # 4a. Honest settlement + premature CSV rejection + double-spend rejection
            v_in1 = _fund_p2tr_output(node, vault_tree.script_pubkey, VAULT_SATS + BOND_SATS, miner_addr)
            assert_tx1 = Transaction(
                [v_in1],
                [
                    (VAULT_SATS + BOND_SATS - FEE_SATS - P2A_SATS, assert_tree.script_pubkey),
                    (P2A_SATS, P2A),
                    (0, op_return(b"SHZ02A" + statement_anchor)),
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

            # Negative control: double-spend of already-settled assert UTXO MUST be rejected!
            double_spend_tx = Transaction(
                [TxInput(assert_tx1.txid, 0, VAULT_SATS + BOND_SATS - FEE_SATS - P2A_SATS, assert_tree.script_pubkey)],
                [(VAULT_SATS + BOND_SATS - 2 * FEE_SATS - P2A_SATS, spk_desk)],
            )
            leaf_ac = assert_tree.leaf(1)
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
            assert double_spend_rejected, "double-spend of settled assert output must fail"

            # 4b. Fraudulent shard dispute -> Challenge -> Reject-Label Slash (+ wrong preimage negative)
            v_in2 = _fund_p2tr_output(node, vault_tree.script_pubkey, VAULT_SATS + BOND_SATS, miner_addr)
            forged_anchor = sha(b"SHZ-AUCTION-02/forged-shard/v2" + statement_anchor)
            fraud_tx = Transaction(
                [v_in2],
                [
                    (VAULT_SATS + BOND_SATS - FEE_SATS - P2A_SATS, assert_tree.script_pubkey),
                    (P2A_SATS, P2A),
                    (0, op_return(b"SHZ02F" + forged_anchor)),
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
                    (0, op_return(b"SHZ02D" + sha(b"shard-bisect" + forged_anchor))),
                ],
            )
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
            assert wrong_preimage_rejected, "wrong reject preimage must fail"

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

            # 4c. Input-wire equivocation slash
            v_in3 = _fund_p2tr_output(node, dispute_tree.script_pubkey, VAULT_SATS, miner_addr)
            leaf_eq = dispute_tree.leaf(2)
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
                "schema": "shz-auction-02/regtest-settlement-controls/v1",
                "bitcoin_core_provenance": {
                    "version": prov["version"],
                    "subversion": prov["subversion"],
                    "chain": prov["chain"],
                    "synthetic_funds_only": True,
                },
                "workload_id": workload["workload_id"],
                "fills_settled_on_regtest": num_fills,
                "active_accounts": len(active_accts),
                "total_fee_sats_in_slice": total_fee,
                "vaults_used": num_vaults,
                "in_circuit_btc_sha256_settlement_commit_hex": btc_commit_hex,
                "bitvm_statement_anchor_hex": statement_anchor.hex(),
                "bound_proof_metadata": {
                    "relation_id": relation_id,
                    "whir_profile": whir_profile,
                    "vk_sha256": vk_sha256,
                    "trace_root": trace_root,
                    "zoo03_plan_digest_hex": zoo03_plan_digest_hex,
                },
                "settlement_weight_controls": {
                    "bilateral_16_cets": {
                        "tx_count": num_fills,
                        "total_weight_wu": bil_wu,
                        "total_vsize": bil_vsize,
                        "total_witness_bytes": bil_wit,
                        "weight_per_fill_wu": round(bil_wu / num_fills, 2),
                        "sample_txids": bil_txids[:3],
                    },
                    "utxoref_vault_retained_internal_1tx": {
                        "tx_count": 1,
                        "inputs": num_vaults,
                        "outputs": num_vaults + 2,
                        "weight_wu": ret_rec["weight_units"],
                        "vsize": ret_rec["vsize"],
                        "witness_bytes": ret_rec["witness_bytes"],
                        "weight_reduction_vs_bilateral_pct": round(
                            100.0 * (1.0 - ret_rec["weight_units"] / bil_wu), 2
                        ),
                        "txid": ret_rec["txid"],
                    },
                    "separate_participant_withdrawals_10pct_1tx": wd_10pct,
                    "separate_participant_withdrawals_50pct_1tx": wd_50pct,
                },
                "bitvm3_optimistic_dispute_control": {
                    "honest_assert_wu": assert1_rec["weight_units"],
                    "honest_payout_wu": payout_rec["weight_units"],
                    "honest_total_wu": assert1_rec["weight_units"] + payout_rec["weight_units"],
                    "premature_csv_payout_rejected": premature_rejected,
                    "settled_utxo_double_spend_rejected": double_spend_rejected,
                    "fraud_assert_wu": fraud_rec["weight_units"],
                    "challenge_kickoff_wu": kickoff_rec["weight_units"],
                    "wrong_preimage_disprove_rejected": wrong_preimage_rejected,
                    "reject_label_slash_wu": slash_rec["weight_units"],
                    "equivocation_slash_wu": eq_rec["weight_units"],
                    "dispute_total_wu": fraud_rec["weight_units"]
                    + kickoff_rec["weight_units"]
                    + slash_rec["weight_units"],
                },
                "production_ready": False,
                "funded_verdict_binding": False,
                "unresolved_consensus_gaps": [
                    "Stock Bitcoin Core cannot natively verify WHIR proofs or execute garbled circuits on-chain; reject-label and equivocation hashlocks use synthetic test preimages without funded garbled-circuit binding.",
                    "Complete-epoch verification across 1,024-fill (8x128) and 8,192-fill (64x128) chained shards remains non-recursive under the 6 GiB host RSS envelope.",
                    "Participant BIP-340/FROST order authorizations and oracle attestation signatures remain outside the R1CS relation.",
                ],
            }
        finally:
            node.close()


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--bitcoind", required=True)
    ap.add_argument("--workload", required=True)
    ap.add_argument("--btc-commit-hex", required=True)
    ap.add_argument("--vk-sha256", required=True)
    ap.add_argument("--trace-root", required=True)
    ap.add_argument("--zoo03-plan-digest-hex", required=True)
    ap.add_argument("--relation-id", default="experimental/shz-auction-ledger-p2-btc/v2")
    ap.add_argument("--whir-profile", default="r2_f6_4_p24")
    ap.add_argument("--out", required=True)
    args = ap.parse_args()

    res = run_auction02_regtest_controls(
        bitcoind_bin=Path(args.bitcoind),
        workload_path=Path(args.workload),
        btc_commit_hex=args.btc_commit_hex,
        vk_sha256=args.vk_sha256,
        trace_root=args.trace_root,
        zoo03_plan_digest_hex=args.zoo03_plan_digest_hex,
        relation_id=args.relation_id,
        whir_profile=args.whir_profile,
    )
    out_p = Path(args.out)
    out_p.parent.mkdir(parents=True, exist_ok=True)
    out_p.write_text(json.dumps(res, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(res, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
