"""Validate measured whole/single runs and derive clearly labeled adaptive models."""
import argparse
import hashlib
import json
import math
import statistics
from collections import defaultdict
from pathlib import Path

SELLER_FIELDS = ["puzzle_ms", "prove_ms", "seller_session_ms", "seller_open_ms",
                 "seller_release_ms", "seller_close_ms", "seller_observe_ms"]
BUYER_FIELDS = ["buyer_keygen_ms", "verify_ms", "buyer_open_ms", "buyer_presign_ms",
                "buyer_recover_ms", "buyer_observe_ms"]
PER_BLOCK_FIELDS = ["seller_release_ms", "buyer_presign_ms", "buyer_recover_ms"]


def close(actual: float, expected: float) -> None:
    """Allow floating-point summation rounding, never omitted timing stages."""
    assert math.isclose(actual, expected, rel_tol=1e-12, abs_tol=1e-9), (actual, expected)


def component_model(source: dict, m: int) -> dict:
    """Keep N4096 fixed stages once and scale only actually per-item operations."""
    result = {key: value for key, value in source.items() if key.endswith("_ms")}
    for field in PER_BLOCK_FIELDS:
        result[field] *= m / source["m"]
    result["seller_ms"] = sum(result[key] for key in SELLER_FIELDS)
    result["buyer_ms"] = sum(result[key] for key in BUYER_FIELDS)
    return result


def adaptive_rows(source: list[dict]) -> list[dict]:
    """Transform each complete source repeat before mean/SD. These are model
    source-repeat variations, not new adaptive measurements or error bounds."""
    result = []
    for m in [1024, 2048, 3072]:
        transformed = [component_model(row, m) for row in source]
        row = {"protocol": "ours", "scope": "adaptive", "n": 4096, "k": None, "m": m,
               "case_id": f"adaptive-model-n4096-m{m}", "kind": "model", "measured": False,
               "measurement": "fixed_plus_per_block_component_model_not_measured",
               "samples": 0, "source_samples": len(source), "source_correct": True,
               "proof_bytes": 336, "statement_bytes": 72 + 96 * 4096,
               "global_proofs": 1, "global_verifications": 1,
               "model_source_case": source[0]["case_id"],
               "model_formula": "fixed N4096 stages once + M/4096 times measured 4096-item exchange stages",
               "model_sd": "SD of transformed source transaction repeats; not predictive uncertainty",
               "excluded": "adaptive/business decision computation; network/ledger waits"}
        for key in transformed[0]:
            values = [sample[key] for sample in transformed]
            row[key] = statistics.mean(values)
            row[key + "_sd"] = statistics.stdev(values) if len(values) > 1 else 0.0
        result.append(row)
    return result


def model_validation(train: list[dict], heldout: list[dict]) -> dict:
    """Hold out real N4096,m1024 data; report, never fit away, model errors."""
    source = {key: statistics.mean(r[key] for r in train)
              for key in train[0] if key.endswith("_ms")}
    predicted = component_model(source | {"m": 4096}, 1024)
    observed = {key: statistics.mean(r[key] for r in heldout)
                for key in heldout[0] if key.endswith("_ms")}
    components = {}
    for key in PER_BLOCK_FIELDS:
        source_rate, heldout_rate = source[key] / 4096, observed[key] / 1024
        components[key] = {"source_per_block_ms": source_rate,
                           "heldout_per_block_ms": heldout_rate,
                           "relative_rate_difference_pct": 100 * (source_rate / heldout_rate - 1)}
    return {"training_case": train[0]["case_id"], "heldout_case": heldout[0]["case_id"],
            "same_dataset_n": 4096, "components": components,
            "totals": {role: {"predicted_ms": predicted[role], "observed_ms": observed[role],
                              "relative_prediction_error_pct": 100 * (predicted[role] / observed[role] - 1)}
                       for role in ["seller_ms", "buyer_ms", "contract_ms"]},
            "interpretation": "Diagnostic holdout error, not fitted or claimed as a universal model bound"}


def main() -> None:
    """Validate exact raw roles/call counts and derive only requested models."""
    here = Path(__file__).resolve().parent
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--raw", type=Path, default=here / "../inputs/ours-raw/measurements.jsonl")
    parser.add_argument("--data", type=Path, default=here / "../inputs/data/blocks.bin")
    parser.add_argument("--output", type=Path, default=here / "../inputs/ours.json")
    args = parser.parse_args()
    raw_bytes, data = args.raw.read_bytes(), args.data.read_bytes()
    records = [json.loads(line) for line in raw_bytes.splitlines()]
    metadata = records[0]
    assert metadata["kind"] == "metadata" and not metadata["quick"]
    assert metadata["data_sha256"] == hashlib.sha256(data).hexdigest()
    assert records[-1]["kind"] == "complete" and records[-1]["correct"] is True
    groups, warmups = defaultdict(list), defaultdict(list)
    for row in records:
        if row["kind"] not in {"sample", "warmup"}:
            continue
        assert row["correct"] is True and row["settlement_correct"] is True
        n, m, k = row["n"], row["m"], row["k"]
        assert len(row["indices"]) == len(set(row["indices"])) == m
        assert row["global_proofs"] == row["global_verifications"] == 1
        assert all(row[field] == m for field in
                   ["presign_calls", "preverify_calls", "adapt_calls", "extract_calls"])
        assert row["seller_final_balance"] == m and row["buyer_final_balance"] == n - m
        assert row["proof_bytes"] == 336 and row["statement_bytes"] == 72 + 96 * n
        if row["scope"] == "whole":
            assert m == k == n and row["indices"] == list(range(n))
        else:
            assert row["scope"] == "single" and n == 4096 and k == m
            assert row["indices"] == [i * n // m for i in range(m)]
        close(row["seller_ms"], sum(row[x] for x in SELLER_FIELDS))
        close(row["buyer_ms"], sum(row[x] for x in BUYER_FIELDS))
        close(row["contract_ms"], row["contract_open_ms"] + row["contract_close_ms"])
        assert row["verify_ms"] == row["buyer_init_ms"]
        (groups if row["kind"] == "sample" else warmups)[row["case_id"]].append(row)
    assert len(groups) == 10 and records[-1]["samples"] == 10 * metadata["samples"]
    expected = {("whole", n, n, n) for n in [16, 64, 256, 1024, 4096]}
    expected |= {("single", 4096, k, k) for k in [4, 16, 64, 256, 1024]}
    assert {(group[0]["scope"], group[0]["n"], group[0]["k"], group[0]["m"])
            for group in groups.values()} == expected
    summary = json.loads(args.raw.with_name("summary.json").read_text())
    assert summary["raw_sha256"] == hashlib.sha256(raw_bytes).hexdigest()
    indexed = {row["case_id"]: row for row in summary["rows"]}
    for key, group in groups.items():
        assert len(group) == metadata["samples"] and len(warmups[key]) == metadata["warmups"]
        assert sorted(row["sample"] for row in group) == list(range(metadata["samples"]))
        for field in (name for name in group[0] if name.endswith("_ms")):
            values = [row[field] for row in group]
            close(indexed[key][field], statistics.mean(values))
            close(indexed[key][field + "_sd"], statistics.stdev(values) if len(values) > 1 else 0.0)
        indexed[key]["measured"], indexed[key]["kind"] = True, "measurement"
    train, heldout = groups["whole-n4096-k4096-m4096"], groups["single-n4096-k1024-m1024"]
    summary["rows"].extend(adaptive_rows(train))
    summary["adaptive_model_validation"] = model_validation(train, heldout)
    summary["raw"] = "ours-raw/measurements.jsonl"
    summary["validation"] = {"role_sums": True, "actual_call_counts": True,
                             "distinct_recovered_items": True, "final_balances": True,
                             "measured_cases": 10, "modeled_cases": 3,
                             "adaptive_experiments_executed": 0}
    with args.output.open("x") as destination:
        json.dump(summary, destination, ensure_ascii=False, indent=2)
        destination.write("\n")
    print(json.dumps({"output": str(args.output), "samples": sum(map(len, groups.values())),
                      "measured_cases": len(groups), "models": 3, "all_checks_passed": True}))


if __name__ == "__main__":
    main()
