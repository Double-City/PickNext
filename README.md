# PickNext: artifact evaluation guide

Start here after extracting the archive. The two experiments can be run independently; install only the tools for the result you want to check.

| Directory | What a reviewer can reproduce | Environment |
|---|---|---|
| [experiment/](experiment/README.md) | Protocol correctness; seller and buyer CPU times for whole and subset purchases; adaptive and RTT estimates derived from those measurements | macOS or Linux; Rust/Cargo 1.88+, a native linker, and Python 3.10+ (standard library only) |
| [gas/](gas/README.md) | PickNext's on-chain gas table, using the Solidity source and **newly mined** local transaction receipts | Node.js 20+ and npm 9+; Linux/macOS x64 or arm64, or Windows x64; permission to listen on `127.0.0.1` |

The CPU measurements in the paper used an Apple M4 MacBook Air with 24 GiB of memory and eight worker threads. That hardware is not required for correctness or gas reproduction. The first build needs access to crates.io or the npm registry unless dependencies are cached. No external source checkout, new cryptographic setup, wallet, or testnet funds are required.

## Run from the artifact root

**1. Off-chain correctness and timing.** Run the standard experiment on an idle machine. It runs the checked protocol tests first, then measures ten workloads. Use a **new** output directory outside the artifact (or omit `--output` for a temporary directory).

```sh
python3 experiment/run.py --output ../fde-standard-results
```

For a correctness-only review, run `python3 experiment/run.py --mode test` instead. Add `--offline` if Cargo dependencies are cached. The [off-chain guide](experiment/README.md) also gives a short smoke test and describes the output files.

**2. On-chain settlement gas.** In a new shell at the artifact root:

```sh
cd gas
npm ci --include=dev --include=optional --ignore-scripts --no-audit --no-fund
node measure.mjs out/gas.json
```

The driver compiles Solidity 0.8.30 (via IR, 200 optimizer runs) and starts its own Anvil 1.5.1 Prague node. The gas run does not require Rust. Use a new output filename on subsequent runs, or omit it for a check without writing a report. See the [gas guide](gas/README.md) for per-operation results and optional signature-vector regeneration.

## Review checklist

| Check | Evidence and acceptance criterion |
|---|---|
| Protocol correctness | The checked [core](experiment/work-fde-core/src/) and [integration tests](experiment/work-fde-core/tests/sigconf.rs) pass. The runner checks the supplied public parameters and synthetic catalog by SHA-256. |
| Measured vs. modeled time | Inspect `ours-raw/measurements.jsonl` in the CPU output directory. The standard run ends with `PASS: 30 measured transactions, 3 adaptive CPU estimates and 9 RTT estimates.` Wall-clock times depend on the host. The adaptive and RTT rows are **not** measured network sessions. |
| Settlement gas | Inspect the [contract sources](gas/contracts/) and compare the fresh report with the [reference receipts](gas/reference/gas.json). The driver must match deployed bytecode, seven settlement paths, and eight valid closing signatures. Expected means: **175,001.25 gas** per seller close and **463,936.25 gas** per complete session, including both withdrawals but excluding deployment. These gas counts should match; transaction hashes and ETH prices need not. |

**Scope.** This release reproduces PickNext, not competing protocols. The CPU benchmark times the honest-input fast path; its correctness tests use the checked API. The gas benchmark uses the paper's EVM-native Keccak settlement profile and bundled public signatures. The optional [Rust fixture generator](gas/fixtures/regenerate.py) can regenerate them from `experiment/`; do not substitute signatures from the off-chain timing run. All inputs and accounts are for review only, not real funds.
