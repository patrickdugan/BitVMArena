# PQ-RACE-01 — terminal authorization assurance (pilot)

Source motivation: Khattar et al., arXiv:2612.13694v1 (2026-12-08), https://arxiv.org/abs/2612.13694 . The 21 s figure is a prospective hardware estimate, not an observed cryptographic compromise.

## Scope

This is a synthetic-model study, separate from the existing campaigns. Each fixture is an invented complete or incomplete inventory of alternative terminal authorization routes. A route is a conjunction; alternatives are a disjunction. A binding guard must enforce the original funded target, recipient, amount and successor policy at settlement. The model assumes the declared guards have those semantics and remain sound. A computation proof alone does not establish that binding. Unknown routes or incomplete inventories cannot pass the assurance gate. No real transaction, signature, key, target, chain data, or network operation is used.

The exposure and assumed loss-latency grid is 0, 21, 292, 600, 3600 seconds. At equality ECC trust is removed. These are stress inputs, not measured probabilities, transaction deadlines, or chain-specific estimates. The all-ECC-loss control is the architectural acceptance gate. Availability is deliberately unmeasured. The evaluation cannot establish reachability, native validity, or any actual implementation's security.

## Replay

From this directory with Python >= 3.11:

    python audit.py --test
    python audit.py > replay.json
    cmp replay.json receipt.json

Local execution: Python 3.13.5, 10/10 tests passed; 225 fixture evaluations (9 fixtures x 25 timing cells). With ECC trusted: 5 protected, 1 binding gap, 3 unverified. With ECC lost: 3 protected, 3 binding gaps, 3 unverified. These counts describe planted controls, not measured rates for deployed systems.

SHA-256, local tested source: 4bb5bbc6dec1466a8b891f5b09b9f880765492d8bf175d743f2e9c4aae18af96
SHA-256, local generated receipt: 0e5fb8eced0fb63c12f8166b4f598ee8425c38a3fb16234a7746746dd5178fd0

## Admission to native and formal research

First obtain a complete, pinned authorization inventory for each owned isolated-regtest fixture, including fallback and recovery semantics, and establish each claimed binding against its original funded policy. Treat unknown guards or inventories as unverified. Independently measure legitimate availability and record policy conformity separately. Prove the terminal-route implication for the abstract model in Lean, with the guard semantics stated as assumptions. Native regtest execution and Lean compilation remain pending; no binaries were present in the local execution environment. No existing campaign or upstream source is changed. The full repository suite was not run.

