# RAMZK-06 Companion Audit & Boolean Verifier Evaluation (`BitVMArena`)

Independent companion audit and executable Boolean verifier kernel evaluation for **RAMZK-06**, pinned strictly to `patrickdugan/zk-rusto-no-bitcoino@77749a2fc4935f3a83cb6ba973e2775d83b0452e` (branch `research/ramzk01-ramfri-zetaproofs`).

## Contents

- `UPSTREAM.json` — Cryptographic pin of the primary RAMZK-06 commit SHA and SHA-256 digests of primary reports, summaries, manifests, and archive.
- `upstream/` — Imported byte-exact primary `benchmark_summary.json` and `manifest.json`.
- `boolean_costs.py` & `results/boolean_costs.json` — Evaluates 10 self-contained RAMZK-06 verifier Boolean kernels on Arena's unmodified `corpus/bitvm_corpus/gc.py:Circuit` IR (`poseidon8_digest_eq`, `poseidon12_digest_eq`, `koalabear_quintic_add`, `koalabear_octic_add`, `koalabear_quintic_mul_x5_p_x2_m1`, `koalabear_octic_mul_x8_m3`, `batch_clearing_conservation_solvency_n{8,16}`, and `batch_payment_statement_b{16,32}`).
- `audit.py` & `results/audit.json` — Replays and enforces all RAMZK-06 evidence gates (Objectives A, B, C, D, unmodified upstream cold-CPU verification, classical vs quantum separation, and Boolean execution-layer boundaries).
- `test_ramzk06.py` — 15 mutation/evidence-gate unit tests proving every overclaim or tampered receipt is rejected.
- `bundle.py` & `bundle/ramzk06-arena.tar.gz` — Cross-platform deterministic POSIX-sorted reproducibility tarball + `.sha256`.
- `REPORT.md` — Companion verification report.

## Local Replay

```bash
python3 research/ramzk06/boolean_costs.py --check research/ramzk06/results/boolean_costs.json
python3 -m unittest discover -s research/ramzk06 -p 'test_*.py' -v
python3 research/ramzk06/audit.py --check research/ramzk06/results/audit.json
python3 research/ramzk06/bundle.py --check
```
