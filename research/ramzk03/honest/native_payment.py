"""Honest, isolated regtest payment inclusion demonstration using Bitcoin Core."""
import argparse
from decimal import Decimal
import hashlib
import json
from pathlib import Path
import socket
import subprocess
import tempfile

AMOUNT = 10_000
DEPTH = 6


def require(ok, message):
    if not ok:
        raise RuntimeError(message)


def sha256d(data):
    return hashlib.sha256(hashlib.sha256(data).digest()).digest()


def merkle_root(txids):
    require(bool(txids), "empty block")
    level = [bytes.fromhex(txid)[::-1] for txid in txids]
    require(all(len(x) == 32 for x in level), "invalid transaction hash")
    while len(level) > 1:
        if len(level) % 2:
            level.append(level[-1])
        level = [sha256d(level[i] + level[i + 1]) for i in range(0, len(level), 2)]
    return level[0][::-1].hex()


def satoshis(btc):
    value = Decimal(str(btc)) * 100_000_000
    require(value == value.to_integral_value(), "nonintegral satoshi amount")
    return int(value)


def collect_payment(rpc, txid, blockhash, script, amount=AMOUNT, depth=DEPTH):
    """Read-only observation of a payment against a stable active-chain snapshot."""
    before = rpc("getblockchaininfo")
    require(before["chain"] == "regtest", "regtest required")
    header = rpc("getblockheader", blockhash)
    require(header["confirmations"] >= depth, "confirmation policy unmet")
    require(rpc("getblockhash", str(header["height"])) == blockhash, "block outside active chain")
    block = rpc("getblock", blockhash, "2")
    txids = [tx["txid"] for tx in block["tx"]]
    require(txids.count(txid) == 1, "payment transaction missing")
    tx = next(tx for tx in block["tx"] if tx["txid"] == txid)
    matches = [out for out in tx["vout"] if out["scriptPubKey"]["hex"] == script
               and satoshis(out["value"]) == amount]
    require(len(matches) == 1, "expected unique exact invoice payment")
    out = matches[0]
    root = merkle_root(txids)
    raw_header = rpc("getblockheader", blockhash, "false")
    header_bytes = bytes.fromhex(raw_header)
    require(len(header_bytes) == 80, "header size mismatch")
    require(sha256d(header_bytes)[::-1].hex() == blockhash, "header hash mismatch")
    require(root == header["merkleroot"] == header_bytes[36:68][::-1].hex(),
            "block Merkle root mismatch")
    proof = rpc("gettxoutproof", json.dumps([txid]), blockhash)
    require(bytes.fromhex(proof)[:80] == header_bytes, "proof header mismatch")
    require(rpc("verifytxoutproof", proof) == [txid], "Core inclusion verification failed")
    raw_tx = rpc("getrawtransaction", txid, "false", blockhash)
    decoded = rpc("decoderawtransaction", raw_tx)
    require(decoded["txid"] == txid and decoded["vout"] == tx["vout"],
            "raw transaction differs from block transaction")
    after = rpc("getblockchaininfo")
    require(after["chain"] == "regtest" and before["bestblockhash"] == after["bestblockhash"],
            "chain snapshot changed; rerun observation")
    return {
        "schema": "ramzk03.honest_native_payment.v1",
        "execution_layer": "bitcoin_core_regtest_payment_inclusion",
        "chain": "regtest", "txid": txid, "vout": out["n"],
        "invoice_script_hex": script, "amount_sat": amount,
        "blockhash": blockhash, "height": header["height"],
        "confirmations": header["confirmations"], "required_confirmations": depth,
        "tip": after["bestblockhash"], "transaction_count": len(txids),
        "transaction_index": txids.index(txid), "block_txids": txids,
        "merkle_root": root, "header_hex": raw_header, "raw_transaction_hex": raw_tx,
        "core_txoutproof_hex": proof, "core_txoutproof_bytes": len(bytes.fromhex(proof)),
        "core_inclusion_verified": True, "independent_merkle_root_verified": True,
        "exact_invoice_verified": True, "active_chain_snapshot_verified": True,
        "zk_proof_executed": False, "bitvm_settlement_executed": False,
        "post_quantum_security_claim": False,
    }


def run(bitcoind, cli):
    bitcoind, cli = Path(bitcoind).resolve(strict=True), Path(cli).resolve(strict=True)
    with tempfile.TemporaryDirectory(prefix="ramzk03-regtest-") as datadir:
        with socket.socket() as sock:
            sock.bind(("127.0.0.1", 0))
            port = sock.getsockname()[1]
        common = ["-regtest", "-datadir=" + datadir, "-rpcport=" + str(port)]
        node = subprocess.Popen([str(bitcoind), *common, "-server=1",
                                 "-listen=0", "-connect=0", "-dnsseed=0", "-discover=0",
                                 "-fallbackfee=0.0002", "-printtoconsole=0"],
                                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

        def rpc(method, *args, wallet=False):
            command = [str(cli), *common, "-rpcwait", "-rpcwaittimeout=30"]
            if wallet:
                command.append("-rpcwallet=payment_fixture")
            result = subprocess.run([*command, method, *args], check=True,
                                    capture_output=True, text=True, timeout=120).stdout.strip()
            try:
                return json.loads(result, parse_float=Decimal)
            except json.JSONDecodeError:
                return result

        try:
            require(rpc("getblockchaininfo")["chain"] == "regtest", "regtest required")
            rpc("createwallet", "payment_fixture")
            miner = rpc("getnewaddress", wallet=True)
            rpc("generatetoaddress", "101", miner)
            invoice = rpc("getnewaddress", wallet=True)
            script = rpc("getaddressinfo", invoice, wallet=True)["scriptPubKey"]
            txid = rpc("sendtoaddress", invoice, "0.00010000", wallet=True)
            blocks = rpc("generatetoaddress", str(DEPTH), miner)
            receipt = collect_payment(rpc, txid, blocks[0], script)
            receipt["core_version"] = rpc("getnetworkinfo")["version"]
            receipt["binary_sha256"] = {}
            for label, binary in (("bitcoind", bitcoind), ("bitcoin-cli", cli)):
                with binary.open("rb") as stream:
                    receipt["binary_sha256"][label] = hashlib.file_digest(stream, "sha256").hexdigest()
            return receipt
        finally:
            try:
                if node.poll() is None:
                    rpc("stop")
                node.wait(timeout=30)
            finally:
                if node.poll() is None:
                    node.kill()
                    node.wait()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bitcoind", required=True)
    parser.add_argument("--bitcoin-cli", required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    receipt = run(args.bitcoind, args.bitcoin_cli)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(receipt, sort_keys=True, indent=2) + "\n", encoding="utf-8")
    print("Core verified an exact 10,000 sat regtest payment at six confirmations")


if __name__ == "__main__":
    main()
