import json
from pathlib import Path
import unittest
from native_payment import merkle_root, satoshis, sha256d, collect_payment


class HonestTests(unittest.TestCase):
    def test_satoshi_conversion(self):
        self.assertEqual(satoshis("0.00010000"), 10000)
        self.assertEqual(satoshis("1.23456789"), 123456789)

    def test_single_transaction_root(self):
        txid = "12" * 32
        self.assertEqual(merkle_root([txid]), txid)

    def test_odd_tree_root(self):
        leaves = [bytes([i]) * 32 for i in (1, 2, 3)]
        expected = sha256d(sha256d(leaves[0] + leaves[1]) +
                           sha256d(leaves[2] + leaves[2]))[::-1].hex()
        self.assertEqual(merkle_root([x[::-1].hex() for x in leaves]), expected)

    def test_read_only_observation(self):
        txid = "12" * 32
        header = bytes(36) + bytes.fromhex(txid)[::-1] + bytes(12)
        blockhash = sha256d(header)[::-1].hex()
        script = "0014" + "23" * 20
        out = {"n": 0, "value": "0.00010000", "scriptPubKey": {"hex": script}}
        tx = {"txid": txid, "vout": [out]}
        snapshot = {"chain": "regtest", "bestblockhash": "34" * 32}
        answers = {
            ("getblockchaininfo",): snapshot,
            ("getblockheader", blockhash): {"confirmations": 6, "height": 102, "merkleroot": txid},
            ("getblockhash", "102"): blockhash,
            ("getblock", blockhash, "2"): {"tx": [tx]},
            ("getblockheader", blockhash, "false"): header.hex(),
            ("gettxoutproof", json.dumps([txid]), blockhash): header.hex() + "00",
            ("verifytxoutproof", header.hex() + "00"): [txid],
            ("getrawtransaction", txid, "false", blockhash): "00",
            ("decoderawtransaction", "00"): tx,
        }
        receipt = collect_payment(lambda *args: answers[args], txid, blockhash, script)
        self.assertEqual(receipt["amount_sat"], 10000)
        self.assertTrue(receipt["core_inclusion_verified"])
        self.assertFalse(receipt["zk_proof_executed"])

    def test_source_bundle(self):
        root = Path(__file__).resolve().parent
        bundle = json.loads((root / "source_bundle.json").read_text(encoding="utf-8"))
        self.assertEqual(bundle["schema"], "ramzk03.honest_source_bundle.v1")
        for name, source in bundle["files"].items():
            self.assertEqual((root / name).read_text(encoding="utf-8"), source)


if __name__ == "__main__":
    unittest.main()
