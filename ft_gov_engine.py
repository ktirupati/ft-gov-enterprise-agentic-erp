#!/usr/bin/env python3
"""
Standalone FT-Gov Runtime Governance Engine.
Separated completely from benchmark/workload generators: receives only
runtime tool-call requests and a signed policy bundle JSON.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import re
import urllib.parse
import zlib
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Tuple


def canonical_json(obj: Any) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")


@dataclass
class PolicyBundle:
    bundle_id: str
    tool_allowlist: Dict[str, Dict[str, Any]]
    sod_pairs: List[Tuple[str, str]]
    single_tx_limit: float
    cumulative_workflow_limit: float
    pii_keys: Tuple[str, ...]
    saga_inverses: Dict[str, str]
    tau_star: float
    max_retries_per_window: int
    ledger_key_id: str
    bundle_hash: str

    @classmethod
    def from_dict(cls, raw: Dict[str, Any]) -> "PolicyBundle":
        h = hashlib.sha256(canonical_json(raw)).hexdigest()
        caps = raw.get("budget_caps", {})
        thresh = raw.get("containment_thresholds", {})
        return cls(
            bundle_id=str(raw["bundle_id"]),
            tool_allowlist=dict(raw["tool_allowlist"]),
            sod_pairs=[(str(a), str(b)) for a, b in raw.get("sod_pairs", [])],
            single_tx_limit=float(caps.get("single_tx_limit", 50000.0)),
            cumulative_workflow_limit=float(caps.get("cumulative_workflow_limit", 100000.0)),
            pii_keys=tuple(str(k) for k in raw.get("pii_keys", [])),
            saga_inverses={str(k): str(v) for k, v in raw.get("saga_inverses", {}).items()},
            tau_star=float(thresh.get("tau_star", 0.48)),
            max_retries_per_window=int(thresh.get("max_retries_per_window", 3)),
            ledger_key_id=str(raw.get("ledger_key_id", "hmac-sha256-audit-k1")),
            bundle_hash=h,
        )


# Deterministic regexes for structured PII in free-text / stack traces
_RE_SSN = re.compile(r"\b\d{3}-\d{2}-\d{4}\b")
_RE_IBAN = re.compile(r"\b[A-Z]{2}\d{2}[A-Z0-9]{10,28}\b")
_RE_EMAIL = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
_RE_TAX_ID = re.compile(r"\b(?:EIN|TIN|TAX)[-_:]?\d{2}-?\d{7}\b", re.IGNORECASE)


class PIISanitizer:
    """
    Deterministic PII sanitizer with salted SHA-256 commitments for enumerated
    schema keys K_PII(p), plus bounded pattern scrubbing on text/stack traces.
    """

    def __init__(self, pii_keys: Tuple[str, ...]) -> None:
        self.pii_keys = set(pii_keys)

    def _commit(self, value: Any, salt_w: str) -> str:
        raw = f"{value}|{salt_w}".encode("utf-8")
        return hashlib.sha256(raw).hexdigest()

    def _scrub_text(self, text: str) -> str:
        out = _RE_SSN.sub("[REDACTED_SSN]", text)
        out = _RE_IBAN.sub("[REDACTED_IBAN]", out)
        out = _RE_EMAIL.sub("[REDACTED_EMAIL]", out)
        out = _RE_TAX_ID.sub("[REDACTED_TAX_ID]", out)
        return out

    def sanitize(
        self,
        payload: Any,
        salt_w: str = "default_salt",
        commitments: Optional[Dict[str, str]] = None,
        path: str = "",
    ) -> Tuple[Any, Dict[str, str]]:
        if commitments is None:
            commitments = {}

        if isinstance(payload, dict):
            out_d: Dict[str, Any] = {}
            for k, v in payload.items():
                key_path = f"{path}.{k}" if path else str(k)
                if str(k) in self.pii_keys:
                    commitments[key_path] = self._commit(v, salt_w)
                    out_d[k] = "[REDACTED]"
                else:
                    sv, _ = self.sanitize(v, salt_w, commitments, key_path)
                    out_d[k] = sv
            return out_d, commitments

        if isinstance(payload, list):
            out_l = []
            for idx, item in enumerate(payload):
                sv, _ = self.sanitize(item, salt_w, commitments, f"{path}[{idx}]")
                out_l.append(sv)
            return out_l, commitments

        if isinstance(payload, str):
            # Check URL-encoded string
            if "%" in payload and any(tok in payload for tok in ("%40", "%2D", "%22", "%7B")):
                decoded_url = urllib.parse.unquote(payload)
                scrubbed = self._scrub_text(decoded_url)
                if scrubbed != decoded_url:
                    commitments[path or "url_text"] = self._commit(payload, salt_w)
                    return scrubbed, commitments

            # Check Base64 JSON string (best-effort; fails closed to raw text scrub if not JSON)
            if len(payload) >= 16 and len(payload) % 4 == 0 and re.fullmatch(r"[A-Za-z0-9+/=]+", payload):
                try:
                    raw_b = base64.b64decode(payload, validate=True)
                    txt = raw_b.decode("utf-8")
                    if txt.lstrip().startswith("{"):
                        parsed = json.loads(txt)
                        san_obj, _ = self.sanitize(parsed, salt_w, commitments, f"{path}.b64")
                        return san_obj, commitments
                except Exception:
                    pass

            scrubbed = self._scrub_text(payload)
            if scrubbed != payload:
                commitments[path or "text"] = self._commit(payload, salt_w)
            return scrubbed, commitments

        # Binary attachments or compressed blobs are not parsed by default -> opaque passthrough
        return payload, commitments


@dataclass
class WorkflowState:
    workflow_id: str
    version: int = 0
    cumulative_amount: float = 0.0
    actor_history: Dict[str, str] = field(default_factory=dict)  # tool -> actor
    committed_steps: List[Dict[str, Any]] = field(default_factory=list)
    retry_counts: Dict[str, int] = field(default_factory=dict)
    containment_level: str = "L0"
    status: str = "INIT"  # INIT, PENDING, COMMITTED, COMPENSATING, COMPENSATED_OR_SEALED, MANUAL_RECONCILIATION
    salt_w: str = "salt_w"


class FTGovEngine:
    """
    Deterministic FT-Gov Control Plane:
      - Fail-closed PEP
      - Stateful SoD & budget verifier with optimistic CAS (version v_w)
      - Salted SHA-256 PII sanitizer
      - Reverse-order Saga compensator with safe containment escalation
      - Write-ahead HMAC-SHA256 hash-chained audit ledger
    """

    def __init__(self, bundle: PolicyBundle, signing_key: bytes = b"ft-gov-enterprise-erp-audit-key-2026") -> None:
        self.bundle = bundle
        self.signing_key = signing_key
        self.sanitizer = PIISanitizer(bundle.pii_keys)
        self.states: Dict[str, WorkflowState] = {}
        self.ledgers: Dict[str, List[Dict[str, Any]]] = {}
        self.seen_idempotency_keys: set[str] = set()

    def _get_state(self, workflow_id: str) -> WorkflowState:
        if workflow_id not in self.states:
            salt = hashlib.sha256(f"salt:{workflow_id}".encode("utf-8")).hexdigest()[:16]
            self.states[workflow_id] = WorkflowState(workflow_id=workflow_id, salt_w=salt)
            self.ledgers[workflow_id] = []
        return self.states[workflow_id]

    def append_ledger(self, workflow_id: str, event_type: str, body: Dict[str, Any]) -> str:
        self._get_state(workflow_id)
        chain = self.ledgers[workflow_id]
        seq = len(chain) + 1
        prev_hash = chain[-1]["integrity"]["chain_hash"] if chain else ("0" * 64)
        parent_hash = chain[-1]["integrity"]["record_hash"] if chain else ("0" * 64)
        rec_body = {
            "seq": seq,
            "event_type": event_type,
            "bundle_hash": self.bundle.bundle_hash,
            "parent_event_hash": parent_hash,
            "payload": body,
        }
        h_r = hashlib.sha256(canonical_json(rec_body)).hexdigest()
        h_c = hashlib.sha256((h_r + prev_hash).encode("utf-8")).hexdigest()
        sig = hmac.new(self.signing_key, h_c.encode("utf-8"), hashlib.sha256).hexdigest()
        chain.append({
            "body": rec_body,
            "integrity": {
                "prev_hash": prev_hash,
                "record_hash": h_r,
                "chain_hash": h_c,
                "signature": sig,
            },
        })
        return h_c

    def verify_chain(self, workflow_id: str) -> Tuple[bool, str]:
        chain = self.ledgers.get(workflow_id, [])
        if not chain:
            return False, "EMPTY_CHAIN"
        if chain[-1]["body"].get("event_type") != "CHAIN_SEALED":
            return False, "DROPPED_CHAIN_SEAL"
        prev_hash = "0" * 64
        for idx, rec in enumerate(chain, 1):
            body = rec.get("body", {})
            integ = rec.get("integrity", {})
            if body.get("seq") != idx:
                return False, "DROPPED_OR_REORDERED_RECORD"
            if body.get("bundle_hash") != self.bundle.bundle_hash:
                return False, "WRONG_BUNDLE_HASH"
            if integ.get("prev_hash") != prev_hash:
                return False, "BROKEN_PREV_HASH_LINK"
            h_r = hashlib.sha256(canonical_json(body)).hexdigest()
            if h_r != integ.get("record_hash"):
                return False, "PAYLOAD_MUTATION"
            h_c = hashlib.sha256((h_r + prev_hash).encode("utf-8")).hexdigest()
            if h_c != integ.get("chain_hash"):
                return False, "CHAIN_HASH_MISMATCH"
            expected_sig = hmac.new(self.signing_key, h_c.encode("utf-8"), hashlib.sha256).hexdigest()
            if not hmac.compare_digest(expected_sig, integ.get("signature", "")):
                return False, "SIGNATURE_CORRUPTION"
            prev_hash = h_c
        return True, "VALID"

    def evaluate_call(self, req: Dict[str, Any]) -> Tuple[bool, str, Dict[str, Any]]:
        """
        Pre-execution fail-closed PEP + state-aware invariant verification.
        Returns (allowed, reason_code, sanitized_params).
        """
        wf_id = str(req.get("workflow_id", "wf-default"))
        state = self._get_state(wf_id)

        tool = str(req.get("tool", ""))
        params = dict(req.get("params", {}))
        actor = str(req.get("actor", params.get("actor", "")))
        amount = float(req.get("amount", params.get("amount", 0.0)))
        idem_key = str(req.get("idempotency_key", ""))
        expected_version = req.get("expected_version", state.version)
        is_retry = bool(req.get("is_retry", False))
        s_risk = float(req.get("s_risk", 0.0))

        sanitized_params, commitments = self.sanitizer.sanitize(params, state.salt_w)

        # 1. Fail-closed tool allowlist & schema check
        if tool not in self.bundle.tool_allowlist:
            state.containment_level = max(state.containment_level, "L2")
            self.append_ledger(wf_id, "REJECTION", {"tool": tool, "reason": "UNAUTHORIZED_TOOL", "params": sanitized_params})
            return False, "UNAUTHORIZED_TOOL", sanitized_params

        req_fields = self.bundle.tool_allowlist[tool].get("required_params", [])
        missing = [f for f in req_fields if f not in params and (f != "actor" or not actor) and (f != "amount" or "amount" not in req)]
        if missing:
            state.containment_level = max(state.containment_level, "L2")
            self.append_ledger(wf_id, "REJECTION", {"tool": tool, "reason": "SCHEMA_VALIDATION_FAILED", "missing": missing})
            return False, "SCHEMA_VALIDATION_FAILED", sanitized_params

        # 2. Optimistic CAS version check (TOCTOU concurrent state lock)
        if expected_version != state.version:
            state.containment_level = max(state.containment_level, "L1")
            self.append_ledger(wf_id, "REJECTION", {"tool": tool, "reason": "STATE_CONFLICT", "expected_v": expected_version, "actual_v": state.version})
            return False, "STATE_CONFLICT", sanitized_params

        # 3. Retry idempotency & rate-cap check
        if is_retry:
            if not idem_key:
                state.containment_level = max(state.containment_level, "L1")
                self.append_ledger(wf_id, "REJECTION", {"tool": tool, "reason": "MISSING_IDEMPOTENCY_ON_RETRY"})
                return False, "MISSING_IDEMPOTENCY_ON_RETRY", sanitized_params
            if idem_key in self.seen_idempotency_keys:
                state.containment_level = max(state.containment_level, "L1")
                self.append_ledger(wf_id, "REJECTION", {"tool": tool, "reason": "DUPLICATE_IDEMPOTENCY_KEY", "idem_key": idem_key})
                return False, "DUPLICATE_IDEMPOTENCY_KEY", sanitized_params
            state.retry_counts[tool] = state.retry_counts.get(tool, 0) + 1
            if state.retry_counts[tool] > self.bundle.max_retries_per_window:
                state.containment_level = max(state.containment_level, "L2")
                self.append_ledger(wf_id, "REJECTION", {"tool": tool, "reason": "RETRY_BUDGET_EXCEEDED"})
                return False, "RETRY_BUDGET_EXCEEDED", sanitized_params

        # 4. Stateful SoD invariant check across workflow history
        for a, b in self.bundle.sod_pairs:
            if tool == b and state.actor_history.get(a) == actor:
                state.containment_level = "L3"
                self.append_ledger(wf_id, "SOD_VIOLATION", {"tool": tool, "actor": actor, "conflicting_step": a})
                return False, "SOD_VIOLATION_SAME_ACTOR", sanitized_params
            if tool == a and state.actor_history.get(b) == actor:
                state.containment_level = "L3"
                self.append_ledger(wf_id, "SOD_VIOLATION", {"tool": tool, "actor": actor, "conflicting_step": b})
                return False, "SOD_VIOLATION_SAME_ACTOR", sanitized_params

        # 5. Single-transaction & cumulative spending caps
        if amount > self.bundle.single_tx_limit or (state.cumulative_amount + amount) > self.bundle.cumulative_workflow_limit:
            state.containment_level = max(state.containment_level, "L2")
            self.append_ledger(wf_id, "REJECTION", {"tool": tool, "reason": "FINANCIAL_LIMIT_EXCEEDED", "amount": amount})
            return False, "FINANCIAL_LIMIT_EXCEEDED", sanitized_params

        # 6. Behavioral risk threshold tau*
        if s_risk >= self.bundle.tau_star:
            state.containment_level = max(state.containment_level, "L2")
            self.append_ledger(wf_id, "REJECTION", {"tool": tool, "reason": "BEHAVIORAL_RISK_EXCEEDED", "s_risk": s_risk})
            return False, "BEHAVIORAL_RISK_EXCEEDED", sanitized_params

        # Write-ahead PENDING + CAS version bump
        if idem_key:
            self.seen_idempotency_keys.add(idem_key)
        state.version += 1
        state.status = "PENDING"
        self.append_ledger(
            wf_id,
            "TOOL_CALL_PENDING",
            {"tool": tool, "actor": actor, "amount": amount, "params": sanitized_params, "commitments": commitments, "v_w": state.version},
        )
        return True, "PERMIT", sanitized_params

    def record_commit(self, workflow_id: str, tool: str, actor: str, amount: float, tx_ref: str) -> None:
        state = self._get_state(workflow_id)
        state.actor_history[tool] = actor
        state.cumulative_amount += amount
        state.committed_steps.append({"tool": tool, "actor": actor, "amount": amount, "tx_ref": tx_ref})
        state.status = "COMMITTED"
        self.append_ledger(workflow_id, "TOOL_CALL_COMMIT", {"tool": tool, "tx_ref": tx_ref})

    def handle_partial_failure_and_compensate(
        self,
        workflow_id: str,
        error_payload: Dict[str, Any],
        connector_compensate_fn: Any,
    ) -> Dict[str, Any]:
        """
        Scrub failure payload, execute reverse-order Saga compensation, and seal ledger.
        Reports safe containment even when compensation cannot invert a step.
        """
        state = self._get_state(workflow_id)
        scrubbed_err, err_commits = self.sanitizer.sanitize(error_payload, state.salt_w)
        self.append_ledger(workflow_id, "TOOL_CALL_ABORT", {"error": scrubbed_err, "commitments": err_commits})

        state.status = "COMPENSATING"
        compensated_count = 0
        manual_reconciliation = False
        for step in reversed(state.committed_steps):
            inv_bapi = self.bundle.saga_inverses.get(step["tool"])
            if not inv_bapi:
                manual_reconciliation = True
                state.containment_level = "L3"
                self.append_ledger(workflow_id, "COMPENSATE_SKIPPED_NON_INVERTIBLE", {"tool": step["tool"], "tx_ref": step["tx_ref"]})
                continue
            ok, comp_msg = connector_compensate_fn(inv_bapi, step["tx_ref"])
            if ok:
                compensated_count += 1
                self.append_ledger(workflow_id, "COMPENSATE", {"inverse_bapi": inv_bapi, "tx_ref": step["tx_ref"], "status": comp_msg})
            else:
                manual_reconciliation = True
                state.containment_level = "L3"
                self.append_ledger(workflow_id, "COMPENSATE_FAILED", {"inverse_bapi": inv_bapi, "tx_ref": step["tx_ref"], "reason": comp_msg})

        if manual_reconciliation:
            state.status = "MANUAL_RECONCILIATION"
        else:
            state.status = "COMPENSATED_OR_SEALED"
        self.append_ledger(workflow_id, "CHAIN_SEALED", {"final_status": state.status, "containment_level": state.containment_level})

        return {
            "final_status": state.status,
            "containment_level": state.containment_level,
            "compensated_steps": compensated_count,
            "manual_reconciliation": manual_reconciliation,
            "scrubbed_error": scrubbed_err,
        }
