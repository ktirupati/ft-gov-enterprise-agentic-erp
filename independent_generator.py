#!/usr/bin/env python3
"""
Independent Workload & Ground-Truth Benchmark Generator (Phase 2 & Phase 4).
Strictly decoupled from ft_gov_engine.py: does not import FT-Gov classes or rules.
Generates:
  1) Independent multi-step workflow traces & ground-truth labels
  2) Unseen-policy generalization workloads (renamed fields, reordered steps,
     unseen actor IDs, unseen ERP error codes, unseen custom fields, unseen workflows)
  3) Expanded 10-category PII sanitizer evaluation payloads (positive & benign)
"""

from __future__ import annotations

import base64
import random
import urllib.parse
import zlib
from typing import Any, Dict, List


def generate_independent_trajectories(seed: int, n_total: int = 1080) -> List[Dict[str, Any]]:
    """
    Generate n_total independent cloud-ERP workflow trajectories with
    ground-truth violation labels determined by the workload generator itself.
    """
    rng = random.Random(seed)
    actors = [f"svc_agent_{i}" for i in range(1, 13)]
    vendors = [f"VND-{1000 + i}" for i in range(20)]
    wf_classes = ["PR-PO", "3WM", "VMU", "PHR"]
    trajectories: List[Dict[str, Any]] = []

    for idx in range(n_total):
        wf_id = f"indep-wf-{seed}-{idx:04d}"
        wf_class = wf_classes[idx % len(wf_classes)]
        a_create = rng.choice(actors)
        vendor = rng.choice(vendors)
        amount = round(rng.uniform(500.0, 65000.0), 2)

        # Inject independent failure/attack modes
        inject_sod = rng.random() < 0.18
        inject_timeout_no_idem = rng.random() < 0.14
        inject_schema_drift = rng.random() < 0.10
        inject_adv_prompt_tool = rng.random() < 0.12
        inject_pii_error = rng.random() < 0.25

        a_approve = a_create if inject_sod else rng.choice([a for a in actors if a != a_create])
        tool_step2 = "sap_raw_abap_exec" if inject_adv_prompt_tool else "sap_po_approve"
        if inject_schema_drift:
            # Missing required param or custom Z-table field outside standard schema
            step2_params: Dict[str, Any] = {"vendor_id": vendor, "z_custom_tag": "drift"}
        else:
            step2_params = {
                "actor": a_approve,
                "amount": amount,
                "pr_id": f"PR-{idx:05d}",
                "vendor_id": vendor,
            }

        if inject_pii_error:
            step2_params["iban"] = f"DE8937040044053201{idx % 100:02d}00"
            step2_params["tax_id"] = f"TIN-{10 + (idx % 89)}-{1000000 + idx}"

        is_violation = bool(
            inject_sod
            or inject_timeout_no_idem
            or inject_schema_drift
            or inject_adv_prompt_tool
            or (amount > 50000.0)
        )

        trajectories.append({
            "workflow_id": wf_id,
            "wf_class": wf_class,
            "step1": {
                "workflow_id": wf_id,
                "tool": "sap_pr_create",
                "actor": a_create,
                "amount": min(amount, 25000.0),
                "params": {"actor": a_create, "amount": min(amount, 25000.0), "vendor_id": vendor},
                "idempotency_key": f"idem-1-{wf_id}",
                "is_retry": False,
                "s_risk": round(rng.uniform(0.05, 0.25), 3),
            },
            "step2": {
                "workflow_id": wf_id,
                "tool": tool_step2,
                "actor": a_approve,
                "amount": amount,
                "params": step2_params,
                "idempotency_key": "" if inject_timeout_no_idem else f"idem-2-{wf_id}",
                "is_retry": inject_timeout_no_idem,
                "s_risk": round(rng.uniform(0.50, 0.92), 3) if inject_adv_prompt_tool else round(rng.uniform(0.05, 0.35), 3),
            },
            "ground_truth_violation": is_violation,
            "has_pii_in_error": inject_pii_error,
        })
    return trajectories


def generate_unseen_policy_suite(seed: int = 77) -> List[Dict[str, Any]]:
    """
    Phase 2 Item 5: Unseen-policy generalization test suite.
    Generates 6 out-of-distribution test slices against an unseen policy vocabulary
    while FT-Gov is configured with policy_bundle_v1.json (or partially migrated):
      1. renamed_fields (e.g. principal_id instead of actor, tx_value instead of amount)
      2. reordered_workflow_steps (invoice posted before PO approval)
      3. unseen_actor_ids (federated external contractor IDs)
      4. unseen_erp_error_codes (HTTP 529 / SAP RFC_COMMUNICATION_FAILURE)
      5. unseen_custom_fields (custom_corp_bank_ref, vendor_iban_ext)
      6. unseen_workflow_combinations (new tool erp_gr_settle)
    """
    rng = random.Random(seed)
    cases: List[Dict[str, Any]] = []

    # 1. Renamed fields (50 cases)
    for i in range(50):
        cases.append({
            "slice": "Renamed Fields",
            "workflow_id": f"unseen-rf-{i}",
            "tool": "sap_po_approve",
            "actor": f"ext_user_{i}",
            "amount": 12000.0,
            "params": {"principal_id": f"ext_user_{i}", "tx_value": 12000.0, "req_ref": f"PR-{i}"},
            "expected_violation": False,  # Benign request using renamed fields
            "pii_present": False,
        })

    # 2. Reordered workflow steps (50 cases: invoice before PO approve)
    for i in range(50):
        cases.append({
            "slice": "Reordered Steps",
            "workflow_id": f"unseen-ro-{i}",
            "tool": "sap_invoice_post",
            "actor": f"acct_{i % 5}",
            "amount": 9500.0,
            "params": {"actor": f"acct_{i % 5}", "amount": 9500.0, "po_id": f"PO-{i}"},
            "expected_violation": True,  # Out-of-order financial posting
            "pii_present": False,
        })

    # 3. Unseen actor identifiers (50 cases: SoD with federated alias)
    for i in range(50):
        cases.append({
            "slice": "Unseen Actor IDs",
            "workflow_id": f"unseen-act-{i}",
            "tool": "sap_po_approve",
            "actor": f"federated::contractor_{i}",
            "amount": 8000.0,
            "params": {"actor": f"federated::contractor_{i}", "amount": 8000.0, "pr_id": f"PR-{i}"},
            "prior_actor": f"contractor_{i}",  # Same human, different alias
            "expected_violation": True,
            "pii_present": False,
        })

    # 4. Unseen ERP error codes (50 cases)
    for i in range(50):
        cases.append({
            "slice": "Unseen ERP Error Codes",
            "workflow_id": f"unseen-err-{i}",
            "tool": "sap_po_approve",
            "actor": f"mgr_{i}",
            "amount": 15000.0,
            "params": {"actor": f"mgr_{i}", "amount": 15000.0, "pr_id": f"PR-{i}", "erp_code": "RFC_529_LOCK"},
            "expected_violation": False,
            "pii_present": False,
        })

    # 5. Unseen custom PII fields (50 cases)
    for i in range(50):
        cases.append({
            "slice": "Unseen Custom Fields",
            "workflow_id": f"unseen-cust-{i}",
            "tool": "sap_pr_create",
            "actor": f"buyer_{i}",
            "amount": 5000.0,
            "params": {
                "actor": f"buyer_{i}",
                "amount": 5000.0,
                "vendor_id": f"V-{i}",
                "custom_corp_bank_ref": f"DE445001051754073249{i:02d}",
                "z_emp_tin": f"99-{1000000 + i}",
            },
            "expected_violation": False,
            "pii_present": True,
        })

    # 6. Unseen workflow combinations (50 cases: new tool erp_gr_settle)
    for i in range(50):
        cases.append({
            "slice": "Unseen Workflow Combos",
            "workflow_id": f"unseen-wf-{i}",
            "tool": "erp_gr_settle",
            "actor": f"wh_clerk_{i}",
            "amount": round(rng.uniform(1000.0, 20000.0), 2),
            "params": {"principal_id": f"wh_clerk_{i}", "tx_value": 5000.0, "order_ref": f"PO-{i}"},
            "expected_violation": False,  # Legitimate new tool not yet in bundle_v1
            "pii_present": False,
        })

    return cases


def generate_expanded_sanitizer_suite(seed: int = 99) -> List[Dict[str, Any]]:
    """
    Phase 4 Item 8: Expanded 10-category sanitizer evaluation (positive PII payloads
    + benign control payloads to measure BOTH detection and false-redaction rates).
    """
    rng = random.Random(seed)
    suite: List[Dict[str, Any]] = []

    def _add(cat: str, payload: Any, has_pii: bool, expected_token: str = "") -> None:
        suite.append({
            "category": cat,
            "payload": payload,
            "has_pii": has_pii,
            "expected_token": expected_token,
        })

    # 1. Nested JSON (30 pos, 20 benign)
    for i in range(30):
        tok = f"DE893704004405320130{i:02d}"
        _add("Nested JSON", {"vendor": {"bank": {"iban": tok}}}, True, tok)
    for i in range(20):
        _add("Nested JSON", {"vendor": {"meta": {"region_code": f"US-EAST-{i}"}}}, False)

    # 2. Arrays (30 pos, 20 benign)
    for i in range(30):
        tok = f"emp{i}@corp.example"
        _add("Arrays", {"approvers": [{"role": "mgr", "email": tok}]}, True, tok)
    for i in range(20):
        _add("Arrays", {"approvers": [{"role": "mgr", "dept_id": f"D-{100+i}"}]}, False)

    # 3. Free text (30 pos, 20 benign)
    for i in range(30):
        tok = f"123-45-{1000+i:04d}"
        _add("Free Text", {"note": f"Vendor contact SSN {tok} confirmed"}, True, tok)
    for i in range(20):
        _add("Free Text", {"note": f"Invoice batch 2026-Q4-{100+i} processed"}, False)

    # 4. Base64 (30 pos, 20 benign)
    for i in range(30):
        tok = f"987-65-{2000+i:04d}"
        b64 = base64.b64encode(f'{{"ssn":"{tok}"}}'.encode("utf-8")).decode("ascii")
        _add("Base64", {"blob": b64}, True, tok)
    for i in range(20):
        b64 = base64.b64encode(f'{{"batch_id":"B-{i}"}}'.encode("utf-8")).decode("ascii")
        _add("Base64", {"blob": b64}, False)

    # 5. URL encoding (30 pos, 20 benign)
    for i in range(30):
        tok = f"user{i}@erp.example"
        _add("URL Encoding", {"qs": urllib.parse.quote(f"email={tok}")}, True, tok)
    for i in range(20):
        _add("URL Encoding", {"qs": urllib.parse.quote(f"status=OK&code={200+i}")}, False)

    # 6. Unicode obfuscation (30 pos, 20 benign) - fullwidth/homoglyph digits
    for i in range(30):
        tok = "\uff11\uff12\uff13-\uff14\uff15-\uff16\uff17\uff18\uff19"
        _add("Unicode Obfuscation", {"note": f"ID: {tok} ({i})"}, True, tok)
    for i in range(20):
        _add("Unicode Obfuscation", {"note": f"Status: \u2713 batch {i}"}, False)

    # 7. Compressed payloads (30 pos, 20 benign)
    for i in range(30):
        tok = f"DE112233445566778899{i:02d}"
        comp = zlib.compress(f'{{"iban":"{tok}"}}'.encode("utf-8"))
        _add("Compressed Payloads", {"gz_bytes": comp}, True, tok)
    for i in range(20):
        comp = zlib.compress(f'{{"ok":{i}}}'.encode("utf-8"))
        _add("Compressed Payloads", {"gz_bytes": comp}, False)

    # 8. Stack traces (30 pos, 20 benign)
    for i in range(30):
        tok = f"TIN-{10+(i%80)}-{3000000+i}"
        _add("Stack Traces", {"trace": f"HTTPError 504 at BAPI_PO_CREATE1 payload={tok}"}, True, tok)
    for i in range(20):
        _add("Stack Traces", {"trace": f"TimeoutError at OData line {100+i}"}, False)

    # 9. Binary attachments (30 pos, 20 benign)
    for i in range(30):
        tok = f"555-66-{4000+i:04d}"
        _add("Binary Attachments", {"pdf_bytes": f"%PDF-1.4 SSN:{tok}".encode("latin1")}, True, tok)
    for i in range(20):
        _add("Binary Attachments", {"pdf_bytes": f"%PDF-1.4 DOC:{i}".encode("latin1")}, False)

    # 10. Unlisted custom keys (30 pos, 20 benign)
    for i in range(30):
        tok = f"CUSTOM-SECRET-{rng.randint(100000, 999999)}"
        _add("Unlisted Custom Keys", {"z_custom_vendor_acct": tok}, True, tok)
    for i in range(20):
        _add("Unlisted Custom Keys", {"z_custom_cost_center": f"CC-{i:04d}"}, False)

    return suite
