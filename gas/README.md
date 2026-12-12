# Reproduce the settlement gas table

[Overall reviewer guide](../README.md) · [Off-chain experiment](../experiment/README.md)

This experiment reproduces the **PickNext column** of the paper's on-chain gas table. It compiles the three Solidity sources in [contracts/](contracts/), deploys the resulting bytecode, and measures `gasUsed` from new transaction receipts. The [archived receipts](reference/gas.json) are the reference for comparison, not the input used to compute the new measurements. The experiment does not contact a public chain or remeasure Atomic FDE.

## Run

From this directory, use Node.js 20 or newer and npm 9 or newer. The reference run used Node.js 26.3.0. The pinned Anvil package provides binaries for Linux and macOS (x64/arm64) and Windows (x64). Allow npm to fetch its pinned packages on the first installation, and allow the process to open a temporary port on **127.0.0.1**. No separate installation of Solidity or Foundry, RPC credentials, Rust toolchain or funds are needed for this run.

```sh
npm ci --include=dev --include=optional --ignore-scripts --no-audit --no-fund
node measure.mjs out/gas.json
```

The second command starts and stops its own Prague Anvil node. A successful run exits with code 0 after checking the deployed bytecode, the gas receipts for seven settlement paths, and eight normal closes. It prints the results and saves a fresh JSON report. For a repeat run, use a new output name, or run `node measure.mjs` to verify without writing a file. Do not compare transaction hashes, block numbers or ETH fees between runs; the quantity being reproduced is **gas units**. No real wallet, public RPC or deployment is supported.

## What to check

| Transaction or total | Expected gas |
|---|---:|
| Deploy the reusable contract (not charged to a session) | 1,649,459 |
| Buyer opens and funds a channel | 222,507 |
| Seller submits the final claim (mean of eight valid signatures) | 175,001.25 |
| Each party withdraws a positive balance | 33,214 |
| **Complete normal session, including both withdrawals (mean)** | **463,936.25** |
| Buyer opens the dispute window | 52,840 |
| Valid seller response / timeout refund (alternative transactions; seed 0) | 177,068 / 56,262 |

The session mean is `222507 + 175001.25 + 2 × 33214`. The paper reports rounded integers. Seed 0 alone costs **174,960** to close and **463,895** for the session; that is why the single normal-path receipt differs from the eight-sample mean. In the reference JSON, `paths` contains the operations and payouts for each branch; `sellerCloseSensitivity.samples` lists individual closes (174,960–175,078 gas). Each branch starts with fresh storage. Refund and valid-response costs are not added together. Purchases inside an open channel are off-chain, so a session with more items does not create extra contract transactions.

**Settings.** Anvil 1.5.1, Prague, chain ID 31337; solc 0.8.30, via IR, optimizer enabled with 200 runs. The test deposit is 1,000 wei, split 999/1 between buyer and seller; the inclusion-delay parameter is one block and the dispute window is five blocks. This is the paper's EVM-native hash profile: domain-separated `KECCAK256` for the settlement message and Schnorr challenge, BLS12-381 G1 operations via EIP-2537. It is not the earlier SHAKE256/Merlin settlement profile.

## Inspect the implementation

- [FDEChannel.sol](contracts/FDEChannel.sol): funding, direct and buyer-initiated closing, settlement credits and withdrawals. The buyer designates the seller at opening; there is no separate seller-registration transaction.
- [ClaimCrypto.sol](contracts/ClaimCrypto.sol) and [ClaimHash.sol](contracts/ClaimHash.sol): reconstruct the mask commitment, hash the claim and verify the buyer's signature. The driver preserves the compiler's original virtual source names so the Solidity metadata and runtime bytecode also match.
- [measure.mjs](measure.mjs) and [anvil.mjs](anvil.mjs): compile, run the local node, submit transactions, check the outcome and compare receipts.
- [fixtures/claims.json](fixtures/claims.json): public signed test claims, not prerecorded gas. To independently regenerate them, keep the sibling `../experiment/` directory and run `python3 fixtures/regenerate.py` from this directory. This optional step uses Cargo, the included Rust fixture, synthetic catalog and public parameters. It is not required to measure gas.

If npm cannot find an Anvil binary, check that optional packages were installed for the machine that will actually run the test; do not copy `node_modules` between architectures. If Anvil cannot listen on loopback, use a local environment that permits it. Test accounts, nonces and masks are public reproducibility fixtures. This research artifact is **not for real funds**.
