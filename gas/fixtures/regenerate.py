"""Optionally regenerate the published, non-secret, EVM-native signing fixtures.

With no arguments, check the bundled vectors. --output FILE creates a new copy
without overwriting existing data. Set CARGO_TARGET_DIR to reuse a build cache.
"""

import argparse
import json
import os
from pathlib import Path
import subprocess
import tempfile


HERE = Path(__file__).resolve().parent
# These public inputs are derived from the local deployment, chain and parties
# in measure.mjs; the latter uses the alternate salt Keccak256("other channel").
CHANNEL = "0x13aac442da3d14a5284a6e0f3792435123c68d7462a41ae96149517850392669"
ALTERNATE = "0x62d13a26855005ecabe0386cf96252f1d9ecd758c1ab271e7039f560e33ba01d"


def generate(target, offline):
    """Build the locked crate, then obtain the actual nine Rust outputs."""
    command = ["cargo", "build", "--release", "--locked", "--manifest-path",
               str(HERE / "Cargo.toml"), "--target-dir", str(target)]
    if offline:
        command.append("--offline")
    subprocess.run(command, check=True)
    name = "fde-evm-native-gas-fixture" + (".exe" if os.name == "nt" else "")
    binary = target / "release" / name

    def vector(channel, seed):
        """The binary verifies the puzzle proof, signatures and recovery before emitting a vector."""
        return json.loads(subprocess.check_output([str(binary), channel, str(seed)]))

    return {"channelId": CHANNEL,
            "samples": [{"seed": i, **vector(CHANNEL, i)} for i in range(8)],
            "wrongChannel": vector(ALTERNATE, 0)}


def main():
    """Compare the generated vectors or export them to a fresh JSON file."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, help="write vectors to a new file instead of checking")
    parser.add_argument("--offline", action="store_true", help="use already cached Cargo dependencies")
    args = parser.parse_args()
    if args.output and args.output.exists():
        parser.error("--output must be a new file")
    with tempfile.TemporaryDirectory(prefix="picknext-fixtures-") as temporary:
        target = Path(os.environ.get("CARGO_TARGET_DIR") or temporary).resolve()
        actual = generate(target, args.offline)
    if args.output:
        with args.output.open("x", encoding="utf-8") as f:
            json.dump(actual, f, indent=2)
            f.write("\n")
        print("Wrote 8 valid vectors and 1 alternate-channel vector.")
    else:
        if actual != json.loads((HERE / "claims.json").read_text(encoding="utf-8")):
            raise SystemExit("Mismatch between published and regenerated claim vectors.")
        print("PASS: 8 valid vectors and 1 alternate-channel vector match claims.json.")


if __name__ == "__main__":
    main()
