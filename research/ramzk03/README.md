# RAMZK-03 payment proof pilot

Offline synthetic reference oracle, with a fixed 10,000-satoshi invoice and exact recipient script. All transactions and headers are invented fixtures; no live funds, signatures, proof of work, Bitcoin Core validation, ZK proof, or BitVM settlement occurred.

The archive contains the complete executable Python source, deterministic JSON receipt, source SHA-256 manifest, detailed limitations, and local continuation prompt. Replay from the repository root:

```sh
cd research/ramzk03
sha256sum -c bundle.sha256
mkdir -p /tmp/ramzk03-pilot
tar -xzf ramzk03-pilot.tar.gz -C /tmp/ramzk03-pilot
cd /tmp/ramzk03-pilot
sha256sum -c SHA256SUMS
python payment_gym.py | cmp - receipt.json
```

## Executed results

* 2/2 honest payments accepted; 21/21 negative fixtures rejected.
* 2,080 additional position/amount cases passed over tree sizes 1 to 64.
* A same-count alternate anchor is rejected.
* Outpoint replay model: [true,false,true]; separate one-release-per-escrow model: [true,false,false].
* Honest fixture: 137-byte stripped transaction, 80-byte header, three siblings; 16 SHA-256 compression blocks.
* Local archive extraction, checksum verification and exact receipt replay passed on Python 3.13.5.

The header digest and transaction count are externally trusted; the synthetic header has no chain validity. The branch cannot establish canonical chain membership, block-wide mutation absence, confirmation depth, UTXO state or release authorization. The parser accepts a bounded stripped subset only. The replay state is an in-memory model. No application campaign has been modified. Native proof execution and settlement testing remain open.

Prior primary commit: 988e8f964984f9709a384ff2831b4d0cff499519. Prior Arena commit: 9a3b0429246f238b3b33e3468d1b00752de55f0b. Both predecessors' RAMZK-02 dedicated hosted workflows passed, as recorded in the preceding PR updates. The new pilot does not claim a PQ proof or a full verifier benchmark.

See LOCAL_GOAL.md for the next native regtest experiment.
