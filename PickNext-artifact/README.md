# Adaptive fair data exchange: standalone experiment

This artifact runs the proposed protocol on synthetic data and measures seller and buyer computation. It includes the protocol, correctness tests, timing driver, shared input and public parameters. No other repository, blockchain node, setup ceremony, or Python package is needed. It does **not** remeasure competing protocols or reproduce their comparison plots.

## Run the standard experiment

Use macOS or Linux with **Rust/Cargo 1.88 or later**, a native linker, and **Python 3.10 or later**. The first build needs access to crates.io unless the locked Rust dependencies are already cached. From the directory containing this README:

```sh
python3 experiment/run.py --output ../fde-standard-results
```

Use a **new** output directory, outside this artifact, on each run. Omitting `--output` creates one in the system temporary directory and prints its path. Run one benchmark at a time on an otherwise idle machine. The driver uses eight worker threads; elapsed times depend on the host. To require an offline build with a populated Cargo cache, add `--offline`.

**Expected:** 10 unit tests and 22 integration tests pass. The driver then runs 10 workloads with one warm-up and three measured transactions each. The final line beginning with `PASS:` reports **30 measured transactions, 3 adaptive CPU estimates and 9 RTT estimates**. A successful run checks the recovered items and final channel balances; matching a particular wall-clock time is not required.

For a shorter first check, use **one** of the following instead. Neither is a standard timing run:

```sh
python3 experiment/run.py --mode test     # checked protocol tests only
python3 experiment/run.py --mode quick    # buy 16 of 16, then 4 of 16, in separate sessions
```

## What is measured

| Scenario | Workload | Result |
|---|---|---|
| Whole purchase | Buy all items from catalogs of 16, 64, 256, 1,024 and 4,096 blocks. | Measured seller and buyer time, by stage and in total. |
| Single subset | From a catalog of 4,096, buy 4, 16, 64, 256 or 1,024 items in a single session. For a purchase of M items, the selected indices are j·4096/M, starting at j=0. | Measured. Even for four items, the seller prepares all 4,096 puzzles and generates one global proof; the buyer verifies it once. |
| Adaptive purchases | From the same catalog, buy a total of 1,024, 2,048 or 3,072 items. For each role, count the measured fixed stages once and scale the item-dependent stages by M/4096. | Three **estimates**, not three additional long-session measurements. The separately measured 1,024-item subset is a holdout check. |
| RTT sensitivity | For each adaptive total, charge one conservative initial catalog RTT plus one per purchased item. Independent Gaussian RTTs have means of 20, 40 or 60 ms and relative standard deviation 10%. | Nine **analytic estimates**, not LAN measurements. Mean session time = seller time + buyer time + (M+1) × mean RTT, in consistent units. There is no separate payload-transfer charge. |

Each block is one BLS12-381 scalar (32-byte encoding, 31 bytes of synthetic payload). The largest catalog therefore has 128 KiB of encoded data. The consistency proof is 336 bytes (five compressed G1 elements and three scalars); this excludes the public puzzles. The seller's online total includes puzzle generation, proving and the seller's channel operations, including pre-signature verification and adaptation. The buyer's includes key generation, proof verification/session initialization, pre-signing and recovery. Contract-state computation is a separate field; published commitments, parameter loading, network waits and chain confirmation are not part of either role's CPU total. The benchmark uses the same honest-input fast path as the reference experiment; the correctness tests use the default checked API.

## Read the results

| File in the output directory | Contents |
|---|---|
| `ours-raw/measurements.jsonl` | Run settings, input/source hashes, offline stages, warm-ups, individual samples and final completion record. Inspect `prove_ms`, `verify_ms`, `puzzle_ms`, `buyer_presign_ms`, `seller_release_ms`, and `buyer_recover_ms`. The latter two include verification and associated local work, not just a scalar operation. |
| `ours-raw/summary.json` | Per-workload means and sample standard deviations of the measured stages, in milliseconds. |
| `ours.json` | Validated results: 10 measured rows and 3 separately labeled adaptive model rows, plus the holdout check. |
| `adaptive-rtt.json` | Estimated mean, 5th and 95th percentile session times in seconds, conditional on the CPU estimates. These are model quantiles, not measured confidence intervals. |

For example, after running the standard command above, print the measured and modeled totals in seconds:

```sh
python3 -c 'import json; r=json.load(open("../fde-standard-results/ours.json")); print("kind scope catalog purchased seller_s buyer_s"); [print(x["kind"], x["scope"], x["n"], x["m"], round(x["seller_ms"]/1000,3), round(x["buyer_ms"]/1000,3)) for x in r["rows"]]'
```

## Source and parameters

All paths below are inside `experiment/`. `work-fde-core/src/` implements the batch proof (`batch_proof.rs`), polynomial operations, adaptor signatures and the channel state machine. `performance/bench-ours/src/main.rs` is the Rust measurement driver; `export_summary.py` alongside its Cargo manifest checks roles, proof counts, recovered indices and balances, then derives the adaptive estimates. `run.py` invokes these components, checks the fixtures and writes the RTT model. Both Cargo lockfiles are included; build products stay outside the source directory.

The runner checks the exact synthetic catalog (`performance/inputs/data/blocks.bin`) and the degree-4,096 public powers (`atomic-fde/artifacts/powers-4096.bin`) against their SHA-256 digests before every run. The latter directory is a historical input path, **not a dependency on Atomic FDE code**. The Rust tests use a separate degree-64 public-powers prefix. The fixed benchmark seed (20261201) and supplied parameters are for reproducibility only, not real payments or a trusted production setup. Run outputs are local; there is no upload step.
