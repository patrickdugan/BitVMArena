# BitVMArena Comparative Compiler Laboratory (`WHIR-GPU-ZOO-02`)

Machine-readable comparative compiler laboratory, settlement economics model, Pareto frontier analyzer, and stock Bitcoin Core `v31.1.0` regtest dispute harness built atop the frozen `WHIR-GPU-ZOO-01` proof corpus (`AlephFunk/whir-gpu-zoo-01-corpus` @ `1f625b0a6cf1dc548b831c59beb82bfb605e6738`).

## Archived Evidence

- `verifier_zoo/evidence/whir_gpu_zoo_02_variant_registry.json`: 11 comparative WHIR verifier architectures (`V0..V9` incl. `V8b`), strictly tagged by `evidence_class` (`measured`, `extrapolated`, `conditional_unproven_or_consensus`) with `1..10,000` settlement storage curves, dispute weight, resource envelopes, security assumptions, and failure conditions.
- `verifier_zoo/evidence/whir_gpu_zoo_02_pareto_frontier.json`: Stock-Bitcoin vs. conditional Pareto frontiers, F1 four-layer compression separation, F3 WHIR internal cost decomposition (`experimental/sha256-conservation-micro/v1` kept strictly separate from SHZ `k=1`), F4 security parameter sensitivity + `117`-bit composed digest ceiling audit, and F5 `10× / 100× / 1,000×` reduction threshold analysis preserving negative results.
- `verifier_zoo/evidence/whir_gpu_zoo_02_regtest_dispute.json`: End-to-end Taproot + CSV + SHA-256 reject-label settlement dispute executed on stock Bitcoin Core `v31.1.0` regtest (`stock_consensus_only: true`, zero hypothetical opcodes), including consensus-rejected negative controls.

All archived artifacts keep `production_ready: false`, `funded_verdict_binding: false`, and `open_zoo_cells_closed: 0`.

## CLI Usage

```bash
# Fail-closed audit of registry, Pareto frontier, and regtest receipt
python3 -m verifier_zoo.compiler_lab.cli audit

# List all 11 registered verifier architectures
python3 -m verifier_zoo.compiler_lab.cli variants

# Inspect stock-Bitcoin vs. conditional Pareto frontiers and 10x/100x/1,000x thresholds
python3 -m verifier_zoo.compiler_lab.cli pareto

# Run unit & fail-closed tamper tests
python3 -m unittest discover -s verifier_zoo/tests -p "test_compiler_lab.py" -v
```

## Rebuilding Artifacts & Regtest Harness

```bash
# Re-run stock Bitcoin Core regtest dispute harness (requires stock bitcoind)
python3 -m verifier_zoo.compiler_lab.regtest_dispute \
  --bitcoind /path/to/bitcoind \
  --zoo01-manifest verifier_zoo/evidence/whir_gpu_zoo_01_corpus_manifest.json \
  --out /tmp/phase_d_regtest_dispute.json

# Rebuild registry and Pareto frontier from lab receipts
python3 -m verifier_zoo.compiler_lab.economics \
  --lab-dir /path/to/lab_out \
  --zoo01-manifest verifier_zoo/evidence/whir_gpu_zoo_01_corpus_manifest.json \
  --out-registry verifier_zoo/evidence/whir_gpu_zoo_02_variant_registry.json \
  --out-pareto verifier_zoo/evidence/whir_gpu_zoo_02_pareto_frontier.json
```
