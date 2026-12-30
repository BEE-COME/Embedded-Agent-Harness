"""Unified JSON/text report builder enforcing L1-PASS != HW-VERIFIED separation."""

from __future__ import annotations

from typing import Any

from harness import STATUS_PASS, STATUS_TO_EXIT
from harness.gates import CapabilityGap, Violation

SCHEMA_VERSION = "0.1"


def compute_verification_tier(status: str, level_reached: str) -> str:
    """Map automated outcome to honest verification tier.

    v0.1 NEVER emits HW_VERIFIED — hardware sign-off is always manual.
    """
    if status == STATUS_PASS:
        if level_reached == "L2":
            return "L2_TARGET_BUILT"
        if level_reached == "L1":
            return "L1_HOST_PASS"
    return "L0_POLICY_ONLY"


def build_report(
    *,
    status: str,
    level_requested: str,
    level_reached: str,
    lock_integrity: str,
    breaker_snapshot: dict[str, Any],
    capability_gaps: list[CapabilityGap],
    violations: list[Violation],
    metrics: dict[str, Any],
    human_attention_required: list[str],
) -> dict[str, Any]:
    """Assemble a schema-compliant verification report dictionary."""
    exit_code = STATUS_TO_EXIT[status]
    tier = compute_verification_tier(status, level_reached)
    return {
        "schema_version": SCHEMA_VERSION,
        "status": status,
        "exit_code": exit_code,
        "verification_tier": tier,
        "hardware_signoff_required": True,
        "level_requested": level_requested,
        "level_reached": level_reached,
        "lock_integrity": lock_integrity,
        "circuit_breaker": breaker_snapshot,
        "capability_gaps": [g.to_dict() for g in capability_gaps],
        "violations": [v.to_dict() for v in violations],
        "metrics": metrics,
        "human_attention_required": sorted(set(human_attention_required)),
    }


def format_text_report(report: dict[str, Any]) -> str:
    """Render a compact, high-signal human/agent summary."""
    lines = [
        f"STATUS: {report['status']} (exit={report['exit_code']}) | "
        f"LEVEL: {report['level_reached']}/{report['level_requested']} | "
        f"TIER: {report['verification_tier']} | LOCK: {report['lock_integrity']}",
    ]
    if report["status"] == STATUS_PASS:
        tag = "L2-TARGET-BUILT" if report["verification_tier"] == "L2_TARGET_BUILT" else "L1-PASS"
        if report["verification_tier"] == "L0_POLICY_ONLY":
            tag = "L0-POLICY-ONLY"
        lines.append(f"[{tag} != HW-VERIFIED | Human hardware sign-off still required]")

    cb = report["circuit_breaker"]
    lines.append(
        f"BREAKER: {cb['state']} ({cb['consecutive_failures']}/{cb['max_consecutive_failures']})"
        + (f" reason={cb['trip_reason']}" if cb.get("trip_reason") else "")
    )

    m = report["metrics"]
    metric_parts = [f"diff={m['diff_files']}f/{m['diff_lines']}L"]
    if m.get("max_cyclomatic_complexity") is not None:
        metric_parts.append(f"max_cc={m['max_cyclomatic_complexity']}")
    if m.get("test_total") is not None:
        metric_parts.append(f"tests={m['test_passed']}/{m['test_total']}")
    if m.get("flash_bytes") is not None:
        metric_parts.append(f"flash={m['flash_bytes']}B")
    if m.get("ram_bytes") is not None:
        metric_parts.append(f"ram={m['ram_bytes']}B")
    if m.get("max_single_function_stack_bytes") is not None:
        metric_parts.append(f"max_fn_stack={m['max_single_function_stack_bytes']}B")
    lines.append("METRICS: " + " | ".join(metric_parts))
    if m.get("stack_usage_note"):
        lines.append(f"STACK_NOTE: {m['stack_usage_note']}")

    for gap in report["capability_gaps"]:
        lines.append(f"GAP [{gap['status']}] {gap['gate_id']} ({gap['tool']}): {gap['reason']}")

    for v in report["violations"]:
        loc = f"{v['file']}:{v['line']}" if v["line"] > 0 else v["file"]
        lines.append(f"  [{v['severity']}] {v['gate_id']} {v['rule_id']} @ {loc}: {v['summary']}")
        if v.get("hint"):
            lines.append(f"    hint: {v['hint']}")

    if report["human_attention_required"]:
        lines.append("HUMAN_ATTENTION_REQUIRED: " + ", ".join(report["human_attention_required"]))

    return "\n".join(lines)
