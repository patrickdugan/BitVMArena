# RAMZK-03 honest native payment harness

This extension keeps the archived synthetic pilot unchanged. It creates an
ordinary 10,000-satoshi payment inside a fresh, disconnected Bitcoin Core
regtest node and checks six confirmations. It uses temporary wallet data,
which is removed after execution. It has no public-network or settlement mode.

The read-only observation checks the exact invoice script and amount, Core's
gettxoutproof/verifytxoutproof result, independently recomputed block Merkle
root and header hash, and a stable active-chain snapshot. It also records the
raw transaction, block header and proof bytes for reproducibility. Core is the
trusted consensus oracle. The resulting JSON is a payment-inclusion receipt;
a succinct ZK argument and BitVM settlement are outside this execution.

Run from this directory with Python 3.11 or newer:

    python -m unittest discover -s . -p 'test_honest.py' -v
    python native_payment.py --bitcoind /path/to/bitcoind --bitcoin-cli /path/to/bitcoin-cli --output /tmp/ramzk03-honest.json

The workflow pins the Core 31.1 Linux distribution by its existing Arena
checksum. Its upload contains the run receipt, with hashes of both executables.
Native data varies with the temporary wallet and block headers; invariant
checks are reproducible. The committed source_bundle.json contains the exact
source, tests, README and local goal. Unit tests compare its contents to the
checkout.

The next proof-backend step is to use this common payment statement as an
honest workload in the existing WHIR implementation and measure its full
proof size, time and memory. A chain anchor must remain a separate public
input. RAMZK-02's arithmetic and code experiments remain separately scoped.
