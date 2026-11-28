import copy
import hashlib
import json
import os
import unittest
import uuid
from pathlib import Path

from bitvm_corpus import shz_statement as track
from bitvm_corpus.canonical import ValidationError, digest

ROOT = Path(__file__).resolve().parents[1]
EVIDENCE = ROOT / "examples" / "native" / "shz-statement.json"
LIVE = bool(os.environ.get("BVA_SHZ_PROBE")) and os.environ.get("BVA_SHZ_LIVE") == "1"

# The probes the track was asked to answer, by target.
BATCHER = {"unsigned_settlement", "tampered_payout", "epoch_id_changed", "event_id_changed", "carry_in_inflated",
           "carried_net_inflated", "z0_balances_inflated", "same_batches_other_epoch", "network_changed",
           "vk_swapped"}
CLEARING = {"clearing_window_start_free", "clearing_unsigned_rows", "clearing_digest_no_venue_domain"}


def rehashed(report):
    report["evidence_hash"] = digest({k: v for k, v in report.items() if k != "evidence_hash"})
    return report


class CatalogTests(unittest.TestCase):
    def test_catalog_shape(self):
        rows = track.catalog()
        ids = [r["id"] for r in rows]
        self.assertEqual(len(ids), len(set(ids)))
        self.assertEqual({r["probe"] for r in rows}, set(track.PROBES))
        self.assertLessEqual(BATCHER | CLEARING, set(track.PROBES))
        for row in rows:
            self.assertEqual(row["id"], f"{track.TRACK}.{row['probe']}")
            self.assertEqual(row["track"], "shz-statement")
            self.assertEqual(row["evidence_level"], "target_code_native")
            self.assertIn(row["target"], ("dlc_batcher_relation", "clearing_step"))
            self.assertIn("documented_by_target", row)
            self.assertTrue(row["documented_by_target"] is None or row["documented_by_target"].startswith("docs/SHZ_"))
            self.assertIs(row["upstream_exploit_claim"], False)
            if row["mode"] == "executed":
                self.assertEqual(set(row["expected"]), {"accepted", "statement_equals_honest", "fields_changed"})
                self.assertIn(row["variant"], ("control", "mutation"))
            else:
                self.assertEqual(row["expected"], {"accepted": None, "source_claims_verified": True})
        self.assertEqual({r["probe"] for r in rows if r["target"] == "dlc_batcher_relation"} & BATCHER, BATCHER)
        self.assertEqual({r["probe"] for r in rows if r["target"] == "clearing_step"} & CLEARING, CLEARING)

    def test_expectations_are_coherent(self):
        names = {name for name, _, _ in track.FIELDS}
        for row in track.catalog():
            expected = row["expected"]
            if row["mode"] != "executed":
                continue
            self.assertLessEqual(set(expected["fields_changed"]), names, row["id"])
            if not expected["accepted"]:
                self.assertEqual((expected["statement_equals_honest"], expected["fields_changed"]), (False, []), row["id"])
                self.assertEqual(row["variant"], "control", row["id"])
            else:
                self.assertEqual(expected["statement_equals_honest"], expected["fields_changed"] == [], row["id"])
            if expected["accepted"] and row["variant"] == "mutation":
                self.assertTrue(row["attacker_gain"] and row["off_chain_check"], row["id"])
        # the two baselines reproduce their statements; the negative controls are refused
        controls = {r["probe"]: r["expected"]["accepted"] for r in track.catalog() if r["variant"] == "control"}
        self.assertEqual({k for k, v in controls.items() if v}, {"honest_baseline", "clearing_fixture_refold_native"})

    def test_outcome_follows_the_record_kind(self):
        executed = {"kind": "executed", "accepted": True, "statement_equals_honest": False, "fields_changed": ["epoch_id"]}
        self.assertEqual(track.outcome_of(executed),
                         {"accepted": True, "statement_equals_honest": False, "fields_changed": ["epoch_id"]})
        reading = {"kind": "source_reading", "source_claims_verified": False}
        self.assertEqual(track.outcome_of(reading), {"accepted": None, "source_claims_verified": False})
        self.assertEqual(track.outcome_of({"kind": "not_executed"}), {"accepted": None, "not_executed": True})

    def test_fields_changed_names_the_statement_layout(self):
        honest = bytearray(304)
        honest[:33] = track.MAGIC
        other = bytearray(honest)
        other[35] = 1          # network_code
        other[299] = 7         # epoch_id (u64 LE at 292..300)
        other[164] ^= 1        # settlement_txid
        self.assertEqual(track.fields_changed(bytes(honest), bytes(other)), ["network_code", "settlement_txid", "epoch_id"])
        self.assertEqual(track.FIELDS[-1][2], 304)
        self.assertEqual([start for _, start, _ in track.FIELDS[1:]], [end for _, _, end in track.FIELDS[:-1]])

    def test_execute_needs_the_probe_binary(self):
        saved = os.environ.pop("BVA_SHZ_PROBE", None)
        try:
            with self.assertRaises(ValidationError):
                track.execute(None, ROOT / "work" / "shz-statement" / "unused")
        finally:
            if saved is not None:
                os.environ["BVA_SHZ_PROBE"] = saved


@unittest.skipUnless(EVIDENCE.exists(), "no committed shz-statement report")
class EvidenceTests(unittest.TestCase):
    def setUp(self):
        self.report = json.loads(EVIDENCE.read_text(encoding="utf-8"))

    def case(self, report, probe):
        return next(c for c in report["cases"] if c["probe"] == probe)

    def test_committed_report_audits_clean(self):
        self.assertEqual(track.audit(self.report), [])
        self.assertEqual(self.report["summary"]["expectation_failures"], [])
        self.assertEqual(self.report["summary"]["cases"], len(track.PROBES))
        self.assertEqual(self.report["evidence_level"], "target_code_native")

    def test_provenance_pins_target_fixture_and_build(self):
        provenance = self.report["provenance"]
        self.assertEqual(provenance["target_commit"], "a852b320f0a9940b6ba23607537f4e4192197979")
        self.assertEqual(set(provenance["fixtures"]), set(track.FIXTURES))
        self.assertTrue(provenance["rustc"].startswith("rustc "))
        self.assertIs(provenance["ran"]["proving"], False)
        self.assertIs(provenance["probe"]["features"]["clearing"], True)
        lock = hashlib.sha256((track.PROBE_CRATE / "Cargo.lock").read_bytes()).hexdigest()
        self.assertEqual(provenance["probe"]["cargo_lock_sha256"], lock)
        self.assertEqual(provenance["probe_crate_lock_sha256"], lock)
        # the lock pins every target crate to the same commit
        pinned = [line for line in (track.PROBE_CRATE / "Cargo.lock").read_text(encoding="utf-8").splitlines()
                  if "patrickdugan/SatsHedgeZero" in line]
        self.assertTrue(pinned)
        self.assertTrue(all(line.rstrip('"').endswith("#" + track.TARGET_COMMIT) for line in pinned))

    def test_baseline_is_the_targets_recorded_statement(self):
        record = self.case(self.report, "honest_baseline")["steps"][0]["record"]
        self.assertEqual(record["statement_sha256"], track.HONEST_STATEMENT_SHA256)
        self.assertEqual(hashlib.sha256(bytes.fromhex(record["statement_hex"])).hexdigest(), track.HONEST_STATEMENT_SHA256)
        unsigned = self.case(self.report, "unsigned_settlement")["steps"][0]["record"]
        self.assertEqual(unsigned["statement_hex"], record["statement_hex"])

    def test_circuit_checked_rows_record_every_step(self):
        expected_steps = {"clearing_fixture_refold_native": 8, "clearing_window_start_free": 7,
                          "clearing_z0_fabricated": 8, "clearing_unsigned_rows": 1,
                          "z0_and_batch_cash_shifted": 8, "fabricated_batch_against_carried_channel": 1}
        for probe, count in expected_steps.items():
            circuit = self.case(self.report, probe)["steps"][0]["record"]["detail"]["circuit"]
            self.assertEqual(len(circuit["steps"]), count, probe)
            self.assertTrue(all(s["satisfied"] for s in circuit["steps"]), probe)
        fabricated = self.case(self.report, "fabricated_batch_against_carried_channel")["steps"][0]["record"]
        self.assertIs(fabricated["detail"]["circuit"]["final_chain_equals_relation_chain_of_batches"], True)
        self.assertEqual(fabricated["detail"]["settled"]["fronted"], 14_920)
        self.assertEqual(fabricated["detail"]["account_outputs_changed"], [1])
        first = self.case(self.report, "z0_balances_inflated")["steps"][0]["record"]["detail"]["circuit_first_step"]
        self.assertIs(first["output_chain_equals_recorded_first_batch_chain"], False)

    def test_source_readings_quote_hashed_files(self):
        files = self.report["provenance"]["source_files"]
        for case in self.report["cases"]:
            if case["mode"] != "source_reading":
                continue
            record = case["steps"][0]["record"]
            self.assertTrue(record["claims"], case["id"])
            for claim in record["claims"] + record["absent"]:
                self.assertIs(claim["verified"], True, case["id"])
                self.assertIn(claim["file"], files)

    def test_audit_detects_tampering(self):
        def tampered(mutate):
            forged = copy.deepcopy(self.report)
            mutate(forged)
            return track.audit(rehashed(forged))   # an attacker can always rehash

        def flip_verdict(r):
            case = self.case(r, "tampered_payout")
            case["steps"][0]["record"]["accepted"] = True
            case["outcome"]["accepted"] = True

        def swap_statement(r):
            record = self.case(r, "carry_in_inflated")["steps"][0]["record"]
            record["statement_hex"] = self.case(r, "honest_baseline")["steps"][0]["record"]["statement_hex"]

        def outcome_only(r):
            case = self.case(r, "epoch_id_changed")
            case["outcome"]["accepted"] = True
            case["expectation_met"] = case["outcome"] == case["expected"]
            r["summary"]["expectation_failures"] = [c["id"] for c in r["cases"] if not c["expectation_met"]]

        def drop_fixture_hash(r):
            del r["provenance"]["fixtures"]["guest_input.json"]

        def other_lock(r):
            r["provenance"]["probe"]["cargo_lock_sha256"] = "00" * 32

        def other_commit(r):
            r["provenance"]["target_commit"] = "00" * 20

        def unsatisfied_step(r):
            record = self.case(r, "clearing_unsigned_rows")["steps"][0]["record"]
            record["detail"]["circuit"]["steps"][0]["satisfied"] = False

        def unverified_claim(r):
            self.case(r, "vk_swapped")["steps"][0]["record"]["claims"][0]["verified"] = False

        def other_baseline(r):
            honest = r["provenance"]["honest"]["batcher"]
            raw = bytearray.fromhex(honest["statement_hex"])
            raw[303] ^= 1
            honest["statement_hex"] = raw.hex()
            honest["statement_sha256"] = hashlib.sha256(raw).hexdigest()

        for mutate in (flip_verdict, swap_statement, outcome_only, drop_fixture_hash, other_lock, other_commit,
                       unsatisfied_step, unverified_claim, other_baseline):
            with self.subTest(mutation=mutate.__name__):
                self.assertTrue(tampered(mutate))
        untouched = copy.deepcopy(self.report)
        untouched["cases"][0]["steps"][0]["record"]["mutation"] += " "
        self.assertIn("evidence_hash does not match the report body", track.audit(untouched))


@unittest.skipUnless(LIVE, "set BVA_SHZ_PROBE and BVA_SHZ_LIVE=1 to run the probe binary (minutes)")
class LiveTests(unittest.TestCase):
    def test_execute_reproduces_the_committed_outcomes(self):
        report = track.execute(None, ROOT / "work" / "shz-statement" / uuid.uuid4().hex)
        self.assertEqual(track.audit(report), [])
        self.assertEqual(report["summary"]["expectation_failures"], [])
        if EVIDENCE.exists():
            committed = json.loads(EVIDENCE.read_text(encoding="utf-8"))
            self.assertEqual({c["id"]: c["outcome"] for c in report["cases"]},
                             {c["id"]: c["outcome"] for c in committed["cases"]})


if __name__ == "__main__":
    unittest.main()
