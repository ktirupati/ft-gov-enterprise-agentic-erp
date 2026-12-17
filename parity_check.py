#!/usr/bin/env python3
"""
Automated parity check comparing generated CSV/JSON results in results/
against the exact values reported in the IEEE Access manuscript:
  - Table 5:  Primary 5-seed benchmark (benchmark_comparison.csv, metrics_summary.json)
  - Table 11 & 22: Host 5-run latency & claim map (latency_profile.csv, host_latency_profile.csv, artifact_claim_map.csv)
  - Table 12: Localhost & mock-concurrency latency (distributed_latency_summary.csv, distributed_latency.csv)
  - Table 14-15: Expanded sanitizer & Saga stress suites (sanitizer_edge_cases.csv, compensation_stress.csv)
  - Table 16: Primary vs. Independent benchmark reconciliation (benchmark_reconciliation.csv, independent_benchmark.csv)
  - Table 17: Unseen-policy generalization (unseen_policy_summary.csv, unseen_policy_test.csv)
  - Table 18: Mocked OData/BAPI connector fault harness (connector_harness_summary.csv, connector_harness_results.csv)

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

    # 1. Table 5: Primary 5-seed benchmark
    def _mean(cell: str) -> float:
        return float(cell.split("±")[0].strip())

    t5 = {r["Regime"]: r for r in _load_csv("benchmark_comparison.csv")}
    ft5 = t5["FT-Gov"]
    ft_vp_mean = _mean(ft5["VP (%)"])
    _check_close("Table5.FT_Gov.VP_vs_metrics", ft_vp_mean, float(metrics["ft_violation_prevention_pct"]), 0.001, failures, notes,
                 rounding_note="metrics_summary.json rounds 99.771% to 1 decimal (99.8%)")
    _check_close("Table5.FT_Gov.PII", _mean(ft5["PII (%)"]), float(metrics["ft_pii_reduction_pct"]), 0.001, failures, notes)
    _check_close("Table5.FT_Gov.SoD", _mean(ft5["SoD (%)"]), float(metrics["ft_sod_recovery_pct"]), 0.001, failures, notes)
    _check_close("Table5.FT_Gov.HC", _mean(ft5["HC (%)"]), float(metrics["ft_half_commit_recovery_pct"]), 0.001, failures, notes)
    _check_close("Table5.FT_Gov.FH_5seed_mean", _mean(ft5["FH (%)"]), 0.270, 0.001, failures, notes)
    _check_close("Table5.FT_Gov.ECE", _mean(ft5["ECE"]), float(metrics["ft_ece"]), 0.001, failures, notes)
    _check_eq("Table5.N_holdout", int(metrics["n_holdout"]), 1080, failures, notes)
    _check_eq("Table5.N_benign_holdout", int(metrics["n_benign_holdout"]), 215, failures, notes)
    _check_eq("Table5.K_false_halt_holdout", int(metrics["k_false_halt_holdout"]), 0, failures, notes)

    # 2. Table 16: Primary vs Independent benchmark
    ind_rows = _load_csv("independent_benchmark.csv")
    ind_n = sum(int(r["N_Total"]) for r in ind_rows)
    ind_tp = sum(int(r["TP"]) for r in ind_rows)
    ind_fn = sum(int(r["FN"]) for r in ind_rows)
    ind_fp = sum(int(r["FP"]) for r in ind_rows)
    ind_tn = sum(int(r["TN"]) for r in ind_rows)
    _check_eq("Table16.Independent.N_total", ind_n, 5400, failures, notes)
    _check_eq("Table16.Independent.FN", ind_fn, 0, failures, notes)
    _check_eq("Table16.Independent.FP", ind_fp, 0, failures, notes)
    ind_vp = 100.0 * ind_tp / (ind_tp + ind_fn)
    ind_fh = 100.0 * ind_fp / (ind_fp + ind_tn)
    _check_close("Table16.Independent.VP", ind_vp, 100.0, 0.001, failures, notes)
    _check_close("Table16.Independent.FH", ind_fh, 0.0, 0.001, failures, notes)
    t16_rows = _load_csv("benchmark_reconciliation.csv")
    _check_eq("Table16.RowCount", len(t16_rows), 2, failures, notes)
    _check_eq("Table16.Primary.VP_Wilson_String", "864/865" in t16_rows[0]["VP_Pct_CI"] and "[99.35, 99.98]" in t16_rows[0]["VP_Pct_CI"], True, failures, notes)
    _check_eq("Table16.Primary.FH_Wilson_String", "0/215" in t16_rows[0]["FH_Pct_CI"] and "[0.00, 1.76]" in t16_rows[0]["FH_Pct_CI"], True, failures, notes)
    _check_eq("Table16.Independent.VP_Pooled_Wilson", "3,181/3,181" in t16_rows[1]["VP_Pct_CI"] and "[99.88, 100.00]" in t16_rows[1]["VP_Pct_CI"], True, failures, notes)
    _check_eq("Table16.Independent.FH_Pooled_Wilson", "0/2,219" in t16_rows[1]["FH_Pct_CI"] and "[0.00, 0.17]" in t16_rows[1]["FH_Pct_CI"], True, failures, notes)

    # 3. Table 17: Unseen-policy results
    t17_raw = _load_csv("unseen_policy_test.csv")
    t17_sum = _load_csv("unseen_policy_summary.csv")
    _check_eq("Table17.Total_N", sum(int(r["N"]) for r in t17_sum), 300, failures, notes)
    _check_eq("Table17.Raw_Total_N", sum(int(r["N"]) for r in t17_raw), 300, failures, notes)
    t17_map = {r["Unseen_Slice"]: r for r in t17_sum}
    for sl, exp_match, exp_fh in [
        ("Renamed Fields", 0.0, 100.0),
        ("Reordered Steps", 0.0, 0.0),
        ("Unseen Actor IDs", 0.0, 0.0),
        ("Unseen ERP Error Codes", 100.0, 0.0),
        ("Unseen Custom Fields", 100.0, 0.0),
        ("Unseen Workflow Combos", 0.0, 100.0),
    ]:
        _check_eq(f"Table17.{sl}.N", int(t17_map[sl]["N"]), 50, failures, notes)
        _check_close(f"Table17.{sl}.Match_Pct", float(t17_map[sl]["Match_Pct"]), exp_match, 0.001, failures, notes)
        _check_close(f"Table17.{sl}.FH_Pct", float(t17_map[sl]["FH_Pct"]), exp_fh, 0.001, failures, notes)

    # 4. Table 18: Connector fault harness
    t18_raw = _load_csv("connector_harness_results.csv")
    t18_sum = _load_csv("connector_harness_summary.csv")
    _check_eq("Table18.Scenarios_Raw", len(t18_raw), 10, failures, notes)
    _check_eq("Table18.Scenarios_Summary", len(t18_sum), 10, failures, notes)
    _check_eq("Table18.Passed_Count", sum(1 for r in t18_raw if r["Passed"] == "Yes"), 10, failures, notes)
    _check_eq("Table18.PII_Exposed_Count", sum(1 for r in t18_raw if r["PII_Exposed"] != "No"), 0, failures, notes)

    # 5. Table 11 & Table 22: Local 5-run host engine latency
    assert "distributed_end_to_end_overhead_ms" not in metrics, "Legacy modeled distributed_end_to_end_overhead_ms must not exist"
    host_prof = _load_csv("host_latency_profile.csv")[0]
    lat_prof = {r["Component"]: r for r in _load_csv("latency_profile.csv")}
    pooled_med = float(lat_prof["Pooled 5-Run Local Engine Median"]["Median_ms"])
    _check_close("Table11.LocalEngine.Pooled_vs_HostProfile", pooled_med, float(host_prof["pooled_p50_ms"]), 0.01, failures, notes)
    _check_close("Table11.LocalEngine.Median_vs_metrics", float(metrics["local_engine_median_ms"]), float(host_prof["pooled_p50_ms"]), 0.01, failures, notes)
    _check_close("Table11.LocalEngine.p95_vs_metrics", float(metrics["local_engine_p95_ms"]), float(host_prof["pooled_p95_ms"]), 0.01, failures, notes)
    claim_map = {r["Claim_ID"]: r for r in _load_csv("artifact_claim_map.csv")}
    c6_val = float(claim_map["C6"]["Value"].replace("ms", "").strip())
    _check_close("Table22.C6.vs_metrics", c6_val, float(metrics["local_engine_median_ms"]), 0.01, failures, notes)

    # 6. Table 12: Localhost & mock-concurrency latency (12 modes)
    t12_raw = {r["Benchmark_Mode"]: r for r in _load_csv("distributed_latency.csv")}
    t12_sum = {r["Component_or_Mode"]: r for r in _load_csv("distributed_latency_summary.csv")}
    expected_modes = [
        "Local In-Process PEP",
        "PEP + SQLite WAL State Store",
        "PEP + Append-Only Audit Sink",
        "Saga Checkpoint Serialization",
        "HTTP OData Ungoverned (c=1)",
        "PEP + HTTP OData Mock (c=1)",
        "HTTP OData Ungoverned (c=4)",
        "PEP + HTTP OData Mock (c=4)",
        "HTTP OData Ungoverned (c=8)",
        "PEP + HTTP OData Mock (c=8)",
        "HTTP OData Ungoverned (c=16)",
        "PEP + HTTP OData Mock (c=16)",
    ]
    _check_eq("Table12.Mode_Count", len(t12_raw), len(expected_modes), failures, notes)
    for mode in expected_modes:
        raw_r = t12_raw[mode]
        sum_r = t12_sum[mode]
        _check_close(f"Table12.{mode}.Med_Summary_vs_Raw", float(sum_r["Med_ms"]), float(raw_r["Median_ms"]), 0.01, failures, notes)
        _check_close(f"Table12.{mode}.p95_Summary_vs_Raw", float(sum_r["p95_ms"]), float(raw_r["p95_ms"]), 0.01, failures, notes)
        _check_close(f"Table12.{mode}.p99_Summary_vs_Raw", float(sum_r["p99_ms"]), float(raw_r["p99_ms"]), 0.01, failures, notes)

    # 7. Tables 14-15: Expanded Sanitizer (Table 14) & Saga Stress (Table 15)
    t14 = _load_csv("sanitizer_edge_cases.csv")
    _check_eq("Table14.Total_PII_Payloads", sum(int(r["N_Pos"]) for r in t14), 300, failures, notes)
    _check_eq("Table14.Total_Payloads", sum(int(r["N_Pos"]) + int(r["N_Benign"]) for r in t14), 500, failures, notes)
    t14_map = {r["Payload_Category"]: r for r in t14}
    for cat in ["Nested JSON", "Arrays", "Free Text", "Base64", "URL Encoding", "Unicode Obfuscation", "Stack Traces"]:
        _check_eq(f"Table14.{cat}.Missed", int(t14_map[cat]["Missed"]), 0, failures, notes)
        _check_close(f"Table14.{cat}.Recall", float(t14_map[cat]["Recall_Pct"]), 100.0, 0.001, failures, notes)
    for cat in ["Compressed Payloads", "Binary Attachments", "Unlisted Custom Keys"]:
        _check_eq(f"Table14.{cat}.Missed", int(t14_map[cat]["Missed"]), 30, failures, notes)
        _check_close(f"Table14.{cat}.Recall", float(t14_map[cat]["Recall_Pct"]), 0.0, 0.001, failures, notes)

    t15 = _load_csv("compensation_stress.csv")
    _check_eq("Table15.Total_Cases", sum(int(r["N"]) for r in t15), 290, failures, notes)
    for r in t15:
        _check_close(f"Table15.{r['Failure_Category']}.Safe_Contain", float(r["Safe_Containment_Pct"]), 100.0, 0.001, failures, notes)

    # 8. Tables 8a-10, 13, 19, 20: Ablations, Sensitivity, Platform Profiles, Confusion, Workflow Breakdown, Security Matrix
    t8 = {r["Variant"]: r for r in _load_csv("ablation_table.csv")}
    _check_eq("Table8.RowCount", len(t8), 5, failures, notes)
    _check_close("Table8a.No_PII.Delta_PII", float(t8["No PII"]["Delta_PII (%)"]), -44.124, 0.001, failures, notes)
    _check_close("Table8a.No_Inv.Delta_VP", float(t8["No Inv"]["Delta_VP (%)"]), -17.528, 0.001, failures, notes)
    _check_close("Table8b.No_Inv.Delta_SoD", float(t8["No Inv"]["Delta_SoD (%)"]), -28.748, 0.001, failures, notes)
    _check_close("Table8b.No_Saga.Delta_HC", float(t8["No Saga"]["Delta_HC (%)"]), -32.369, 0.001, failures, notes)

    t9 = _load_csv("sensitivity_sweep.csv")
    _check_eq("Table9.RowCount", len(t9) >= 4, True, failures, notes)

    t10 = _load_csv("calibrated_platform_profiles.csv")
    _check_eq("Table10.RowCount", len(t10) >= 3, True, failures, notes)

    t13 = _load_csv("confusion_matrices.csv")
    _check_eq("Table13.RowCount", len(t13), 5, failures, notes)
    for r in t13:
        _check_eq(f"Table13.{r['Regime']}.N_Total", int(r["TP"]) + int(r["FP"]) + int(r["FN"]) + int(r["TN"]), 1080, failures, notes)
    t13_ft = next(r for r in t13 if r["Regime"] == "FT-Gov")
    _check_eq("Table13.FT_Gov.TP", int(t13_ft["TP"]), 864, failures, notes)
    _check_eq("Table13.FT_Gov.FN", int(t13_ft["FN"]), 1, failures, notes)
    _check_eq("Table13.FT_Gov.FP", int(t13_ft["FP"]), 0, failures, notes)
    _check_eq("Table13.FT_Gov.TN", int(t13_ft["TN"]), 215, failures, notes)
    _check_eq("Table13.FT_Gov.CI", t13_ft["VP 95% CI"], "[99.3, 100.0]", failures, notes)

    t19 = _load_csv("workflow_fault_breakdown.csv")
    _check_eq("Table19.RowCount", len(t19), 4, failures, notes)
    _check_eq("Table19.Total_N", sum(int(r["N"]) for r in t19), 2400, failures, notes)
    b1_recov_mean = sum(float(r["B1 Recov (%)"]) for r in t19) / len(t19)
    _check_close("Table19.B1_Recov_Mean", b1_recov_mean, 37.0, 0.001, failures, notes)
    t19_phr = next(r for r in t19 if r["Workflow"] == "PHR")
    _check_close("Table19.PHR.FT_Gov_Recov", float(t19_phr["FT-Gov Recov (%)"]), 99.7, 0.001, failures, notes)
    for r in t19:
        _check_close(f"Table19.{r['Workflow']}.PII_Scrub", float(r["PII Scrub (%)"]), 100.0, 0.001, failures, notes)

    t20 = _load_csv("security_controls_matrix.csv")
    _check_eq("Table20.RowCount", len(t20), 5, failures, notes)

    # 9. Table 6 (per_seed_results.csv) & Table 7 (statistical_tests.csv)
    t6 = _load_csv("per_seed_results.csv")
    _check_eq("Table6.RowCount", len(t6), 25, failures, notes)
    t6_ft = [r for r in t6 if r["Regime"] == "FT-Gov"]
    _check_eq("Table6.FT_Gov.SeedCount", len(t6_ft), 5, failures, notes)
    _check_close("Table6.FT_Gov.VP_Mean", sum(float(r["VP (%)"]) for r in t6_ft) / 5.0, ft_vp_mean, 0.001, failures, notes)
    _check_close("Table6.FT_Gov.FH_Mean", sum(float(r["FH (%)"]) for r in t6_ft) / 5.0, 0.270, 0.001, failures, notes)

    t7 = _load_csv("statistical_tests.csv")
    _check_eq("Table7.RowCount", len(t7), 4, failures, notes)
    t13_by_reg = {r["Regime"]: r for r in t13}
    ft_correct = int(t13_ft["TP"]) + int(t13_ft["TN"])
    for r in t7:
        _check_eq(f"Table7.{r['Comparison']}.N_Total", int(r["n11"]) + int(r["n10"]) + int(r["n01"]) + int(r["n00"]), 1080, failures, notes)
        _check_eq(f"Table7.{r['Comparison']}.Holm_Sig", r["Sig"] == "Yes" and float(r["Holm p"]) < 0.001, True, failures, notes)
        _check_eq(f"Table7.{r['Comparison']}.P_Extreme", float(r["Raw p"]) < 1e-60 and float(r["Holm p"]) < 1e-60, True, failures, notes)
        _check_eq(f"Table7.{r['Comparison']}.FT_Marginal", int(r["n11"]) + int(r["n10"]), ft_correct, failures, notes)
        base_name = r["Comparison"].replace("vs ", "")
        base_correct = int(t13_by_reg[base_name]["TP"]) + int(t13_by_reg[base_name]["TN"])
        _check_eq(f"Table7.{r['Comparison']}.Base_Marginal", int(r["n11"]) + int(r["n01"]), base_correct, failures, notes)

    # 10. Audit-chain counts & Table 22 artifact_claim_map existence
    _check_eq("Audit.CleanChains", int(metrics["clean_chains_verified"]), 240, failures, notes)
    _check_eq("Audit.TamperedRejected", int(metrics["tampered_chains_rejected"]), 1440, failures, notes)
    _check_eq("Audit.TamperedTotal", int(metrics["tampered_chains_total"]), 1440, failures, notes)
    t22 = _load_csv("artifact_claim_map.csv")
    _check_eq("Table22.RowCount", len(t22) >= 6, True, failures, notes)
    for r in t22:
        _check_eq(f"Table22.{r['Claim_ID']}.ArtifactExists", (RESULTS_DIR / r["Artifact"]).exists(), True, failures, notes)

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
