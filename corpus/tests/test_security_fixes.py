import importlib.util
import os
import stat
import struct
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from bitvm_corpus import bitcoin, ceremony, cli, stego, testnet4, track, wots
from bitvm_corpus.canonical import ValidationError

ROOT = Path(__file__).resolve().parents[1]


def _load_m14_collect():
    spec = importlib.util.spec_from_file_location("m14_collect", ROOT / "tools" / "m14_collect.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class CeremonyHostSecurityTests(unittest.TestCase):
    def test_wsl_distro_rejects_option_injection_and_malformed_names(self):
        self.assertEqual(ceremony.host_command("wsl")[0][:2], ["wsl.exe", "-e"])
        self.assertEqual(ceremony.host_command("wsl:Ubuntu-22.04")[0][:3], ["wsl.exe", "-d", "Ubuntu-22.04"])
        for bad in ("wsl:", "wsl:-u", "wsl:--exec", "wsl:Ubuntu --exec id", "wsl:Ubuntu\nid", "wsl:../bad"):
            with self.assertRaises(ValidationError, msg=bad):
                ceremony.host_command(bad)

    def test_ssh_target_uses_option_terminator_and_rejects_metacharacters(self):
        argv, shipped = ceremony.host_command("ssh:ubuntu@example.org")
        self.assertTrue(shipped)
        self.assertEqual(argv[-3:-1], ["--", "ubuntu@example.org"])
        for bad in (
            "ssh:",
            "ssh:-oProxyCommand=id",
            "ssh:user@-evil",
            "ssh:-user@example.org",
            "ssh:ssh://user@example.org",
            "ssh:user@example.org;id",
            "ssh:user@example.org\nid",
            "ssh:a b",
        ):
            with self.assertRaises(ValidationError, msg=bad):
                ceremony.host_command(bad)
        with self.assertRaises(ValidationError):
            ceremony.host_command("ssh:ubuntu@example.org", ssh_config="bad\npath")
        with self.assertRaises(ValidationError):
            ceremony.host_command("ssh:ubuntu@example.org", ssh_identity="bad\x00key")

    def test_party_process_rejects_traversal_role(self):
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(ValidationError):
                ceremony.PartyProcess("../escape", "local", log_dir=tmp)


class StagingNodeSecurityTests(unittest.TestCase):
    def test_rejects_non_loopback_host_and_invalid_port(self):
        for bad_host in ("192.168.1.10", "example.com", "0.0.0.0", "10.0.0.1", ""):
            with self.assertRaises(ValidationError, msg=bad_host):
                testnet4.StagingNode(18443, "cookie", "arena", host=bad_host)
        for ok_host in ("127.0.0.1", "::1", "localhost"):
            node = testnet4.StagingNode(18443, "cookie", "arena", host=ok_host)
            self.assertEqual(node.host, ok_host)
        for bad_port in (0, -1, 65536, True, "abc"):
            with self.assertRaises(ValidationError, msg=repr(bad_port)):
                testnet4.StagingNode(bad_port, "cookie", "arena")

    def test_rejects_wallet_path_and_header_injection(self):
        for bad_wallet in ("../other", "a/b", "a\\b", "w?x=1", "w#frag", "w\r\nX-Test: 1", "w\x00x"):
            with self.assertRaises(ValidationError, msg=repr(bad_wallet)):
                testnet4.StagingNode(18443, "cookie", bad_wallet)

    def test_url_encodes_wallet_and_rejects_empty_wallet_rpc(self):
        with tempfile.TemporaryDirectory() as tmp:
            cookie = Path(tmp) / ".cookie"
            cookie.write_text("__cookie__:secret", encoding="ascii")
            empty_node = testnet4.StagingNode(18443, cookie, "")
            with self.assertRaises(ValidationError):
                empty_node.rpc("getwalletinfo", wallet=True)

            captured = {}

            class FakeResponse:
                status = 200

                def read(self, _limit):
                    return b'{"jsonrpc":"2.0","id":1,"result":{"walletname":"my wallet"},"error":null}'

            class FakeConn:
                def __init__(self, host, port, timeout=None):
                    captured["host"] = host
                    captured["port"] = port

                def request(self, method, path, body, headers):
                    captured["path"] = path

                def getresponse(self):
                    return FakeResponse()

                def close(self):
                    pass

            node = testnet4.StagingNode(18443, cookie, "my wallet")
            with mock.patch("http.client.HTTPConnection", FakeConn):
                result = node.rpc("getwalletinfo", wallet=True)
            self.assertEqual(result["walletname"], "my wallet")
            self.assertEqual(captured["path"], "/wallet/my%20wallet")


class SecretFileSecurityTests(unittest.TestCase):
    def test_write_secret_file_is_exclusive_and_restrictive(self):
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "wave" / "stage.json"
            cli._write_secret_file(target, '{"secrets": {}}')
            self.assertEqual(target.read_text(encoding="utf-8"), '{"secrets": {}}')
            if os.name != "nt":
                self.assertEqual(stat.S_IMODE(target.stat().st_mode), 0o600)
                self.assertEqual(stat.S_IMODE(target.parent.stat().st_mode), 0o700)
            with self.assertRaises(ValidationError):
                cli._write_secret_file(target, '{"secrets": {"overwrite": true}}')


class BitcoinAndWotsSecurityTests(unittest.TestCase):
    def test_tweaked_secret_rejects_out_of_range_scalars(self):
        tree = bitcoin.p2tr_key(bitcoin.public(5))
        for bad in (0, -1, bitcoin.N, bitcoin.N + 5):
            with self.assertRaises(ValidationError, msg=bad):
                tree.tweaked_secret(bad)

    def test_transaction_parse_rejects_non_canonical_compactsize_empty_segwit_and_bad_values(self):
        # Non-canonical CompactSize: 0xfd 0x01 0x00 for input count 1
        non_canon = (
            struct.pack("<i", 2)
            + b"\xfd\x01\x00"
            + bytes(32) + struct.pack("<I", 0) + b"\x00" + struct.pack("<I", 0xFFFFFFFF)
            + b"\x01" + struct.pack("<q", 1000) + b"\x00"
            + struct.pack("<I", 0)
        )
        with self.assertRaises(ValidationError):
            bitcoin.Transaction.parse(non_canon)

        # Segwit marker/flag present but all witness stacks are empty
        empty_segwit = (
            struct.pack("<i", 2)
            + b"\x00\x01"
            + b"\x01" + bytes(32) + struct.pack("<I", 0) + b"\x00" + struct.pack("<I", 0xFFFFFFFF)
            + b"\x01" + struct.pack("<q", 1000) + b"\x00"
            + b"\x00"
            + struct.pack("<I", 0)
        )
        with self.assertRaises(ValidationError):
            bitcoin.Transaction.parse(empty_segwit)

        # Negative output amount
        neg_out = (
            struct.pack("<i", 2)
            + b"\x01" + bytes(32) + struct.pack("<I", 0) + b"\x00" + struct.pack("<I", 0xFFFFFFFF)
            + b"\x01" + struct.pack("<q", -1) + b"\x00"
            + struct.pack("<I", 0)
        )
        with self.assertRaises(ValidationError):
            bitcoin.Transaction.parse(neg_out)

    def test_wots_parse_items_enforces_minimal_scriptnum(self):
        for digit in range(16):
            parsed = wots.parse_items([b"\x11" * 20, bitcoin.scriptnum(digit)], 1)
            self.assertEqual(parsed, [(b"\x11" * 20, digit)])
        for non_minimal in (b"\x00", b"\x80", b"\x01\x00", b"\x01\x00\x00\x00\x00"):
            with self.assertRaises(ValidationError, msg=non_minimal.hex()):
                wots.parse_items([b"\x11" * 20, non_minimal], 1)
        # Negative CScriptNum decodes as negative (-1), not 129
        self.assertEqual(wots.parse_items([b"\x11" * 20, b"\x81"], 1), [(b"\x11" * 20, -1)])

    def test_audit_transactions_flags_empty_and_malformed_p2tr_witness(self):
        p2tr_spk = bitcoin.p2tr_key(bitcoin.public(5)).script_pubkey
        for bad_witness in ([], [b"\xaa" * 63]):
            tx = bitcoin.Transaction(
                [bitcoin.TxInput("11" * 32, 0, 10_000, p2tr_spk, 0xFFFFFFFD, bad_witness)],
                [(9_000, p2tr_spk)],
            )
            case = {
                "steps": [
                    {
                        "kind": "tx",
                        "label": "forged",
                        "raw_transaction": tx.serialize().hex(),
                        "txid": tx.txid,
                        "prevouts": [
                            {
                                "txid": "11" * 32,
                                "vout": 0,
                                "amount": 10_000,
                                "script_pubkey": p2tr_spk.hex(),
                            }
                        ],
                        "allowed": True,
                    }
                ]
            }
            problems = track.audit_transactions(case)
            self.assertTrue(
                any("local signature/commitment check failed" in p for p in problems),
                f"expected failure for witness len {len(bad_witness)}, got {problems}",
            )


class StegoAndToolsSecurityTests(unittest.TestCase):
    def test_stego_read_slots_rejects_unterminated_strings(self):
        for malformed in ('"unterminated', '"trailing_escape\\', '{"k":"abc'):
            with self.assertRaises(ValidationError, msg=malformed):
                stego.read_slots(malformed)

    def test_m14_collect_rejects_path_traversal_run_id(self):
        m14_collect = _load_m14_collect()
        with mock.patch.object(m14_collect, "get") as fake_get:
            for bad_id in ("../../other", "123?foo=1", "0", "-5", "abc"):
                with self.assertRaises(SystemExit, msg=bad_id):
                    m14_collect.read_ci(bad_id)
            fake_get.assert_not_called()


if __name__ == "__main__":
    unittest.main()
