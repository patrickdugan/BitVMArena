# ZOO-GARBLING-01: per-family serialized cost and evaluation parity

Registered 2026-12-09, after validated Fixtures 01 and combined matrix. Arena parent 004fcaa2925975adc9900acb084c1aa1bd29115e. Upstream c206024010dd04d505f89e2802d5b4b87a0e8574. Use the existing public shard1_cpu reference, all twenty coverage selections from Fixtures 01, and the exact selected step/PC identities in its archived receipt. All five non-memory kinds and fifteen generic memory opcode coverage cells; additionally all fifteen ROM-pinned memory arms. This gives 35 arms. Generate two fresh ordinary garblings per arm: honest transition and an incorrect successor step with recomputed header hash, 70 total. Check native and plain-circuit verdicts first and match their measured nonfree count to the archived panel. Record actual ciphertext count, serialized bytes, full ciphertext digest check, output commitment agreement and elapsed time. Use a fresh scratch file per run, bounded at 64 MiB, remove after use, keep only digests/counts. No raw witness, labels, seeds or ciphertext archived. No changes to production circuit semantics or proof parameters; single-process public-fixture measurements, not role isolation or funded settlement.

Use a disposable checkout with a single test overlay, locked dependencies, source/binary/overlay provenance and GNU time peak process RSS. This is not a hard resource sandbox. Acceptance requires the exact arm and site inventory, correct honest and negative verdicts for all 70 runs, full ciphertext readback and output agreement, and invariant byte counts within each arm. Report estimated versus actual bytes separately. The fixture is a historical proof root; this is a new garbling experiment, not new proving. Retain failures. No security or production qualification.

## Runner and validation registration

The prior [matrix CI evidence](../evidence/matrix_panel_ci.json) records
25/25 offline tests on each Python version, eight passing existing Arena
jobs and 170 mapped sample cells. The cross-opcode public fixture evidence
is archived separately in [Fixtures 01](../evidence/fixtures01_hosted.json).
Neither artifact ZIP was independently downloaded or hashed.

```sh
python -m unittest discover -s verifier_zoo/tests -v
python -m verifier_zoo.garbling.panel --source /path/to/disposable/zk-rusto-no-bitcoino \
  --out /tmp/zoo-garbling01.json
```

Use `--allow-fetch` only when explicitly permitting Cargo dependency retrieval.
The adapter matches all twenty sites and thirty-five arm counts against the
archived panel, verifies seventy named verdicts and ciphertext measurements,
checks digest uniqueness and byte-count invariance, and records source,
overlay, archive, binary and lockfile provenance. Six added unit tests use
synthetic receipt data exclusively. The runner has a 1,800-second execution
timeout, per-file size checks and GNU time peak process RSS, rather than
a hard aggregate resource sandbox.

The benchmark implementation is pinned at
`de6d0a976bc751cd6efc88f74b82216a21fedb81`.
[Dedicated hosted run 48227378334](https://github.com/patrickdugan/BitVMArena/actions/runs/48227378334)
was queued at registration. Actual execution and the 31-test preflight
remain unverified at this handoff. Any summed ciphertext size is the sum
of separate fixture experiments; it is not a whole-verifier or funded
setup-size measurement. No additional coverage credit until a checked
passing execution receipt.
