#!/usr/bin/env python3
"""
Automated parity check comparing generated CSV/JSON results in results/
against the exact values reported in the IEEE Access manuscript:
  - Table 4:  Primary 5-seed benchmark (benchmark_comparison.csv, metrics_summary.json)
  - Table 15-17: Expanded sanitizer & Saga stress suites (sanitizer_edge_cases.csv, compensation_stress.csv)
  - Table 18: Localhost & mock-concurrency latency (distributed_latency_summary.csv, distributed_latency.csv)
  - Table 19: Primary vs. Independent benchmark reconciliation (benchmark_reconciliation.csv, independent_benchmark.csv)
  - Table 20: Unseen-policy generalization (unseen_policy_summary.csv, unseen_policy_test.csv)
  - Table 21: Mocked OData/BAPI connector fault harness (connector_harness_summary.csv, connector_harness_results.csv)

Tolerances:
  - Exact equality for integer counts
  - +/-0.001 pp for CSV-to-CSV percentage metrics (+/-0.1 pp with documented 1-decimal rounding for manuscript prose)
  - +/-0.01 ms for archived CSV-to-manuscript latency values (live re-runs note wall-clock host jitter)
"""

from __future__ import annotations

import csv
import json
import sys
from pathlib import Path
from typing import Dict, List, Tuple

HERE = Path(__file__).resolve().parent
RESULTS_DIR = (HERE / "results") if (HERE / "results").exists() else (HERE.parent / "results")


def _load_csv(name: str) -> List[Dict[str, str]]:
    with (RESULTS_DIR / name).open("r", encoding="utf-8", newline="") as f:
        return list(csv.DictReader(f))


def _check_close(label: str, actual: float, expected: float, tol: float, failures: List[str], notes: List[str], rounding_note: str = "") -> None:
    diff = abs(actual - expected)
    if diff <= tol:
        notes.append(f"PASS {label}: actual={actual}, expected={expected} (|diff|={diff:.6f} <= {tol})")
    elif rounding_note and diff <= 0.1:
        notes.append(f"PASS (rounding) {label}: actual={actual}, expected={expected} ({rounding_note})")
    else:
        failures.append(f"FAIL {label}: actual={actual}, expected={expected}, |diff|={diff:.6f} > {tol}")


def _check_eq(label: str, actual: int, expected: int, failures: List[str], notes: List[str]) -> None:
    if actual == expected:
        notes.append(f"PASS {label}: {actual} == {expected}")
    else:
        failures.append(f"FAIL {label}: {actual} != {expected}")


def main() -> int:
    failures: List[str] = []
    notes: List[str] = []

    metrics = json.loads((RESULTS_DIR / "metrics_summary.json").read_text(encoding="utf-8"))

    # 1. Table 4: Primary 5-seed benchmark
    def _mean(cell: str) -> float:
        return float(cell.split("±")[0].strip())

    t4 = {r["Regime"]: r for r in _load_csv("benchmark_comparison.csv")}
    ft4 = t4["FT-Gov"]
    ft_vp_mean = _mean(ft4["VP (%)"])
    _check_close("Table4.FT_Gov.VP_vs_metrics", ft_vp_mean, float(metrics["ft_violation_prevention_pct"]), 0.001, failures, notes,
                 rounding_note="metrics_summary.json rounds 99.771% to 1 decimal (99.8%)")
    _check_close("Table4.FT_Gov.PII", _mean(ft4["PII (%)"]), float(metrics["ft_pii_reduction_pct"]), 0.001, failures, notes)
    _check_close("Table4.FT_Gov.SoD", _mean(ft4["SoD (%)"]), float(metrics["ft_sod_recovery_pct"]), 0.001, failures, notes)
    _check_close("Table4.FT_Gov.HC", _mean(ft4["HC (%)"]), float(metrics["ft_half_commit_recovery_pct"]), 0.001, failures, notes)
    _check_close("Table4.FT_Gov.FH_5seed_mean", _mean(ft4["FH (%)"]), 0.270, 0.001, failures, notes)
    _check_close("Table4.FT_Gov.ECE", _mean(ft4["ECE"]), float(metrics["ft_ece"]), 0.001, failures, notes)
    _check_eq("Table4.N_holdout", int(metrics["n_holdout"]), 1080, failures, notes)
    _check_eq("Table4.N_benign_holdout", int(metrics["n_benign_holdout"]), 215, failures, notes)
    _check_eq("Table4.K_false_halt_holdout", int(metrics["k_false_halt_holdout"]), 0, failures, notes)

    # 2. Table 19: Primary vs Independent benchmark
    ind_rows = _load_csv("independent_benchmark.csv")
    ind_n = sum(int(r["N_Total"]) for r in ind_rows)
    ind_tp = sum(int(r["TP"]) for r in ind_rows)
    ind_fn = sum(int(r["FN"]) for r in ind_rows)
    ind_fp = sum(int(r["FP"]) for r in ind_rows)
    ind_tn = sum(int(r["TN"]) for r in ind_rows)
    _check_eq("Table19.Independent.N_total", ind_n, 5400, failures, notes)
    _check_eq("Table19.Independent.FN", ind_fn, 0, failures, notes)
    _check_eq("Table19.Independent.FP", ind_fp, 0, failures, notes)
    ind_vp = 100.0 * ind_tp / (ind_tp + ind_fn)
    ind_fh = 100.0 * ind_fp / (ind_fp + ind_tn)
    _check_close("Table19.Independent.VP", ind_vp, 100.0, 0.001, failures, notes)
    _check_close("Table19.Independent.FH", ind_fh, 0.0, 0.001, failures, notes)

    # 3. Table 20: Unseen-policy results
    t20_raw = _load_csv("unseen_policy_test.csv")
    t20_sum = _load_csv("unseen_policy_summary.csv")
    _check_eq("Table20.Total_N", sum(int(r["N"]) for r in t20_sum), 300, failures, notes)
    _check_eq("Table20.Raw_Total_N", sum(int(r["N"]) for r in t20_raw), 300, failures, notes)
    t20_map = {r["Unseen_Slice"]: r for r in t20_sum}
    for sl, exp_match, exp_fh in [
        ("Renamed Fields", 0.0, 100.0),
        ("Reordered Steps", 0.0, 0.0),
        ("Unseen Actor IDs", 0.0, 0.0),
        ("Unseen ERP Error Codes", 100.0, 0.0),
        ("Unseen Custom Fields", 100.0, 0.0),
        ("Unseen Workflow Combos", 0.0, 100.0),
    ]:
        _check_eq(f"Table20.{sl}.N", int(t20_map[sl]["N"]), 50, failures, notes)
        _check_close(f"Table20.{sl}.Match_Pct", float(t20_map[sl]["Match_Pct"]), exp_match, 0.001, failures, notes)
        _check_close(f"Table20.{sl}.FH_Pct", float(t20_map[sl]["FH_Pct"]), exp_fh, 0.001, failures, notes)

    # 4. Table 21: Connector fault harness
    t21_raw = _load_csv("connector_harness_results.csv")
    t21_sum = _load_csv("connector_harness_summary.csv")
    _check_eq("Table21.Scenarios_Raw", len(t21_raw), 10, failures, notes)
    _check_eq("Table21.Scenarios_Summary", len(t21_sum), 10, failures, notes)
    _check_eq("Table21.Passed_Count", sum(1 for r in t21_raw if r["Passed"] == "Yes"), 10, failures, notes)
    _check_eq("Table21.PII_Exposed_Count", sum(1 for r in t21_raw if r["PII_Exposed"] != "No"), 0, failures, notes)

    # 5. Table 10 & Table 12: Local 5-run host engine latency (latency_profile.csv, host_latency_profile.csv, metrics_summary.json)
    assert "distributed_end_to_end_overhead_ms" not in metrics, "Legacy modeled distributed_end_to_end_overhead_ms must not exist"
    host_prof = _load_csv("host_latency_profile.csv")[0]
    lat_prof = {r["Component"]: r for r in _load_csv("latency_profile.csv")}
    pooled_med = float(lat_prof["Pooled 5-Run Local Engine Median"]["Median_ms"])
    _check_close("Table10.LocalEngine.Pooled_vs_HostProfile", pooled_med, float(host_prof["pooled_p50_ms"]), 0.01, failures, notes)
    _check_close("Table10.LocalEngine.Median_vs_metrics", float(metrics["local_engine_median_ms"]), float(host_prof["pooled_p50_ms"]), 0.01, failures, notes)
    _check_close("Table10.LocalEngine.p95_vs_metrics", float(metrics["local_engine_p95_ms"]), float(host_prof["pooled_p95_ms"]), 0.01, failures, notes)
    claim_map = {r["Claim_ID"]: r for r in _load_csv("artifact_claim_map.csv")}
    c6_val = float(claim_map["C6"]["Value"].replace("ms", "").strip())
    _check_close("Table12.C6.vs_metrics", c6_val, float(metrics["local_engine_median_ms"]), 0.01, failures, notes)

    # 6. Table 18: Localhost & mock-concurrency latency (all 9 modes: PEP, SQLite WAL, Audit Sink, Saga Checkpoint, HTTP Loopback, c=1..16)
    t18_raw = {r["Benchmark_Mode"]: r for r in _load_csv("distributed_latency.csv")}
    t18_sum = {r["Component_or_Mode"]: r for r in _load_csv("distributed_latency_summary.csv")}
    expected_modes = [
        "Local In-Process PEP",
        "PEP + SQLite WAL State Store",
        "PEP + Append-Only Audit Sink",
        "Saga Checkpoint Serialization",
        "Network Transport (HTTP Loopback)",
        "PEP + HTTP OData Mock (c=1)",
        "PEP + HTTP OData Mock (c=4)",
        "PEP + HTTP OData Mock (c=8)",
        "PEP + HTTP OData Mock (c=16)",
    ]
    _check_eq("Table18.Mode_Count", len(t18_raw), len(expected_modes), failures, notes)
    for mode in expected_modes:
        raw_r = t18_raw[mode]
        sum_r = t18_sum[mode]
        _check_close(f"Table18.{mode}.Med_Summary_vs_Raw", float(sum_r["Med_ms"]), float(raw_r["Median_ms"]), 0.01, failures, notes)
        _check_close(f"Table18.{mode}.p95_Summary_vs_Raw", float(sum_r["p95_ms"]), float(raw_r["p95_ms"]), 0.01, failures, notes)
        _check_close(f"Table18.{mode}.p99_Summary_vs_Raw", float(sum_r["p99_ms"]), float(raw_r["p99_ms"]), 0.01, failures, notes)

    # 6. Tables 15-17: Expanded Sanitizer (Table 16) & Saga Stress (Table 17)
    t16 = _load_csv("sanitizer_edge_cases.csv")
    _check_eq("Table16.Total_PII_Payloads", sum(int(r["N_Pos"]) for r in t16), 300, failures, notes)
    _check_eq("Table16.Total_Payloads", sum(int(r["N_Pos"]) + int(r["N_Benign"]) for r in t16), 500, failures, notes)
    t16_map = {r["Payload_Category"]: r for r in t16}
    for cat in ["Nested JSON", "Arrays", "Free Text", "Base64", "URL Encoding", "Unicode Obfuscation", "Stack Traces"]:
        _check_eq(f"Table16.{cat}.Missed", int(t16_map[cat]["Missed"]), 0, failures, notes)
        _check_close(f"Table16.{cat}.Recall", float(t16_map[cat]["Recall_Pct"]), 100.0, 0.001, failures, notes)
    for cat in ["Compressed Payloads", "Binary Attachments", "Unlisted Custom Keys"]:
        _check_eq(f"Table16.{cat}.Missed", int(t16_map[cat]["Missed"]), 30, failures, notes)
        _check_close(f"Table16.{cat}.Recall", float(t16_map[cat]["Recall_Pct"]), 0.0, 0.001, failures, notes)

    t17 = _load_csv("compensation_stress.csv")
    _check_eq("Table17.Total_Cases", sum(int(r["N"]) for r in t17), 290, failures, notes)
    for r in t17:
        _check_close(f"Table17.{r['Failure_Category']}.Safe_Contain", float(r["Safe_Containment_Pct"]), 100.0, 0.001, failures, notes)

    for n in notes:
        print(n)
    if failures:
        print("\nFAILURES:")
        for f in failures:
            print(" ", f)
        return 1
    print(f"\nPARITY CHECK PASSED: {len(notes)} checks, 0 failures.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
