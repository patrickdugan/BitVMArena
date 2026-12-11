# Neon goal: RAMZK-03 honest payment proof

Read AGENTS.md in BitVMArena and zk-rusto-no-bitcoino. Start at the exact
revision of BitVMArena containing this file, and pin the primary RAMZK-02
revision 988e8f964984f9709a384ff2831b4d0cff499519. Replay this directory's
source-bundle and unit checks. Run the isolated Core regtest demonstration
with the pinned binaries, saving the JSON receipt.

Use the receipt's fixed invoice script, exact amount, transaction and header
as an honest workload in the existing WHIR backend. Pin all dependencies.
Define the public statement explicitly: authenticated block anchor, transaction
inclusion, output index, recipient script and amount. Keep chain selection
and confirmation policy as a separate observation from Core. Produce and
verify a genuine proof of the stated relation. If the existing backend lacks
a required circuit, report that gate and retain a working smaller relation
with its narrower statement. Measure proof size, proving and verification
time, peak memory and CPU/GPU configuration.

Compare the existing ZetaProofs bounded arithmetic kernel only on a common
subrelation with explicit linkage costs. Keep RamFRI as a separate code
experiment until it has a suitable evaluation-binding protocol. Use honest
fixtures and synthetic regtest funds exclusively; omit red-team campaigns,
settlement authorization, public broadcasts and escrow spending.

Save source, reproducibility bundle, receipts and a report with execution
layers and limitations. Commit and push to the research branch, verify remote
commit and bundle, and update draft PR #12. Record actual CI status and any
unexecuted proof backend.
