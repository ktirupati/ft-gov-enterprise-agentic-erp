# FT-Gov Replication Package (`ft-gov-enterprise-agentic-erp`)
**Release Tag:** `v2.0-ieee-access` | **License:** Apache-2.0

Clean-room artifact for **"Fault-Tolerant Runtime Governance for Enterprise Agentic AI Workflows: Policy Compliance, Data Privacy, and Auditability in Simulated Cloud-ERP Systems"**.

> **Synthetic Data & Mocked Connector Notice:** All datasets, workflow trajectories, fault injections, and PII identifiers in this package are **synthetically generated** using fixed random seeds. The SAP OData/BAPI interface in `connector_harness.py` is a **mocked localhost emulator** (`127.0.0.1`); it does not connect to or validate a live production SAP S/4HANA system.

> **Availability:** Provided as Supplementary Material (`replication_package.zip`) for IEEE Access peer review. A public repository URL and persistent artifact DOI will be linked upon acceptance/publication.

---

## 1. Reference Environment (Tested Configuration)
- **Python:** `3.11.5` (`MSC v.1916 64 bit (AMD64)`)
- **OS & Hardware:** Windows 10/11 (`10.0.26300`, `AMD64`), 13th Gen Intel Core i7-1365U (12 logical CPUs)
- **Key Packages (`requirements.txt`):** `numpy>=1.24.0` (tested `1.24.3`), `scipy>=1.10.0` (tested `1.11.1`); core engine (`ft_gov_engine.py`) and `--verify` require Python stdlib only.

---

## 2. Contents
- `ft_gov_engine.py` — Standalone FT-Gov runtime control plane (fail-closed PEP, stateful SoD/budget verifier, salted SHA-256 PII sanitizer, Saga compensator, HMAC-SHA256 hash-chained audit ledger).
- `independent_generator.py` — Decoupled synthetic workload & ground-truth label generator, unseen-policy suite (`N=300`), and 10-category sanitizer suite (`N=500`).
- `connector_harness.py` — 10-scenario mocked OData/BAPI fault harness, localhost/mock-concurrency component latency benchmark, and 7-category Saga failure suite (`N=290`).
- `run_extended_suites.py` — Runs the independent, unseen-policy, connector, latency, sanitizer, and Saga suites, writing CSVs to `./results/`.
- `reproduce.py` — Primary 5-seed Cloud-ERP (`N=2,400`) & Hardened Adversarial (`N=1,200`) benchmark, ablations, McNemar tests, tamper-chain suite (`1,440` chains), and `--verify` manifest check.
- `parity_check.py` — Automated 168-check parity verifier comparing `results/` CSV/JSON outputs against manuscript Tables 5, 6, 7, 8a–20, and 22.
- `policy_bundle_v1.json`, `policy_bundle_unseen.json` — Signed JSON policy bundles.
- `requirements.txt`, `LICENSE`, `SHA256SUMS.txt` — Dependencies, Apache-2.0 license, and per-file SHA-256 manifest.
- `results/` — All 31 generated CSV, JSON, and NPZ result artifacts.

---

## 3. Installation & Reproduction Commands
Run all commands from the extracted archive root directory:

```bash
pip install -r requirements.txt
python reproduce.py --verify
python reproduce.py --all
python run_extended_suites.py
python parity_check.py
```

### Mode Distinction (`--verify` vs. Full Execution)
- `python reproduce.py --verify` (`~0.18 s`, stdlib-only): Verifies schema and manifest integrity across the 11 core CSVs in `results/` **without** re-running simulations.
- `python reproduce.py --all` (`~3.4 s`) + `python run_extended_suites.py` (`~6.2 s`): Re-executes all synthetic simulations, tamper tests, and live localhost/SQLite latency benchmarks from fixed seeds, regenerating `results/` CSVs/JSONs. Note that `distributed_latency.csv` / `distributed_latency_summary.csv` record live wall-clock localhost timings on the host machine and may vary slightly across CPU loads.
- `python parity_check.py`: Runs 168 automated checks (`±0.001` pp tolerance for rounded percentages, exact equality for integer counts, `±0.01 ms` for latency parity across Tables 11, 12, and 22) against manuscript values.

---

## 4. Expected Outputs & Checksums
Running the full suite produces/updates 31 files under `results/`:
- **Primary & Ablation:** `benchmark_comparison.csv`, `per_seed_results.csv`, `ablation_table.csv`, `ablation_per_seed.csv`, `statistical_tests.csv`, `confusion_matrices.csv`, `sensitivity_sweep.csv`, `workflow_fault_breakdown.csv`, `metrics_summary.json`, `predictions.npz`, `manifest.json`
- **Extended Suites:** `independent_benchmark.csv`, `benchmark_reconciliation.csv`, `unseen_policy_test.csv`, `unseen_policy_summary.csv`, `connector_harness_results.csv`, `connector_harness_summary.csv`, `distributed_latency.csv`, `distributed_latency_summary.csv`, `sanitizer_edge_cases.csv`, `compensation_stress.csv`
- **Governance & Reference Matrices:** `assumptions_table.csv`, `security_controls_matrix.csv`, `containment_levels.csv`, `regulatory_mapping.csv`, `related_work_comparison.csv`, `calibrated_platform_profiles.csv`, `host_latency_profile.csv`, `host_multirun_latency.csv`, `latency_profile.csv`, `artifact_claim_map.csv`

Exact SHA-256 digests for every source, bundle, and result file are recorded in `SHA256SUMS.txt` (verified via `sha256sum -c SHA256SUMS.txt` on Linux/macOS or PowerShell `Get-FileHash` on Windows), and the top-level archive digest is recorded in `replication_package.zip.sha256`.
