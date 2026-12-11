"""Run the standalone protocol experiment, keeping generated files out of the artifact."""

import argparse
import hashlib
import json
import math
import os
from pathlib import Path
import shutil
from statistics import NormalDist
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
DRIVER = HERE / "performance/bench-ours"
CORE = HERE / "work-fde-core"
DATA = HERE / "performance/inputs/data/blocks.bin"
SRS = HERE / "atomic-fde/artifacts/powers-4096.bin"
FIXTURES = {
    DATA: "e9594392a2ae9f2dc59850dc5f800bce20a1a988a6e66570b8beee182e08072a",
    SRS: "1dc3553924c02881471f44f0a71909a90d46d04baae33f6e1cf67b6e8da58d6e",
    CORE / "fixtures/srs-prefix.hex": "4b6d7d7e10943cb7660a91875aaa8ffbe3d71ed1bc255a67d5d48dd214960895",
}


def check_inputs():
    """Fail before building if any published input is missing or has changed."""
    for path, expected in FIXTURES.items():
        if not path.is_file() or hashlib.sha256(path.read_bytes()).hexdigest() != expected:
            raise SystemExit(f"Missing or modified input: {path.relative_to(HERE)}")


def write_session_model(summary, dest):
    """Derive analytic RTT figures for this protocol only, conditional on measured CPU."""
    rows = []
    for item in summary["rows"]:
        if item["scope"] != "adaptive":
            continue
        m = item["m"]
        trips = m + 1
        cpu = (item["seller_ms"] + item["buyer_ms"]) / 1000
        for mu in (20, 40, 60):
            session = NormalDist(cpu + trips * mu / 1000, math.sqrt(trips) * mu * 0.10 / 1000)
            rows.append(dict(m=m, trips=trips, rtt_mean_ms=mu, rtt_sd_ms=mu * .10,
                             cpu_s=cpu, mean_s=session.mean, p05_s=session.inv_cdf(.05),
                             p95_s=session.inv_cdf(.95)))
    if {(r["m"], r["rtt_mean_ms"]) for r in rows} != {
        (m, mu) for m in (1024, 2048, 3072) for mu in (20, 40, 60)
    } or len(rows) != 9:
        raise ValueError("Incomplete adaptive grid")
    with dest.open("x", encoding="utf-8") as f:
        json.dump({"kind": "analytic_model_not_network_measurement", "payload_transfer_time_included": False,
                   "catalog_blocks": 4096, "rows": rows}, f, indent=2)
        f.write("\n")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--mode", choices=("standard", "quick", "test"), default="standard")
    parser.add_argument("--offline", action="store_true", help="require cached Cargo dependencies")
    parser.add_argument("--output", type=Path, help="new directory outside the artifact; default: system temp")
    args = parser.parse_args()
    if not shutil.which("cargo"):
        parser.error("Cargo not found: install Rust 1.88+ (including cargo) and a native linker")
    check_inputs()
    if args.mode == "test" and args.output:
        parser.error("--mode test does not create results; omit --output")
    out = None
    if args.mode != "test":
        if args.output:
            out = args.output.resolve()
            if out.is_relative_to(HERE.parent) or out.exists():
                parser.error("--output must be a NEW directory outside the artifact")
            out.mkdir(parents=True, exist_ok=False)
        else:
            out = Path(tempfile.mkdtemp(prefix="fde-results-")).resolve()
        print(f"Results directory: {out}", flush=True)
    with tempfile.TemporaryDirectory(prefix="fde-cargo-") as target:
        env = dict(os.environ, CARGO_TARGET_DIR=target)
        flags = ["--release", "--locked"] + (["--offline"] if args.offline else [])
        # The default first tests the checked core, then times the historical honest-input profile.
        if args.mode in ("test", "standard"):
            subprocess.run(["cargo", "test", *flags, "--manifest-path", CORE / "Cargo.toml"],
                           check=True, cwd=HERE, env=env)
        if args.mode == "test":
            return
        quick = args.mode == "quick"
        raw = out / "ours-raw"
        settings = (["--quick", "--samples", "1", "--warmups", "0", "--threads", "1"]
                    if quick else ["--samples", "3", "--warmups", "1", "--threads", "8"])
        subprocess.run(["cargo", "run", *flags, "--manifest-path", DRIVER / "Cargo.toml", "--",
                        "--data", DATA, "--srs", SRS, "--output", raw, "--seed", "20261201", *settings],
                       check=True, cwd=HERE, env=env)
    if quick:
        records = [json.loads(line) for line in (raw / "measurements.jsonl").read_text().splitlines()]
        samples = [r for r in records if r["kind"] == "sample"]
        if (len(samples) != 2 or {(r["scope"], r["n"], r["m"]) for r in samples}
                != {("whole", 16, 16), ("single", 16, 4)}
                or not all(r["correct"] and r["settlement_correct"] for r in samples)
                or records[-1] != {"kind": "complete", "correct": True, "samples": 2}):
            raise ValueError("Incomplete quick run")
        print("PASS: both quick purchases recovered the data and settled correctly.")
    else:
        packed = out / "ours.json"
        # Isolated Python keeps the original exporter's assertion-based checks enabled.
        subprocess.run([sys.executable, "-I", DRIVER / "export_summary.py",
                        "--raw", raw / "measurements.jsonl", "--data", DATA, "--output", packed], check=True)
        write_session_model(json.loads(packed.read_text()), out / "adaptive-rtt.json")
        print("PASS: 30 measured transactions, 3 adaptive CPU estimates and 9 RTT estimates.")
    print(f"Results: {out}")


if __name__ == "__main__":
    main()
