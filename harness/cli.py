"""Unified CLI for Embedded Agent Harness (verify / lock / reset-breaker)."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

from harness import (
    EXIT_FAIL,
    EXIT_PASS,
    STATUS_BLOCKED,
    STATUS_ESCALATE,
    STATUS_FAIL,
    STATUS_PASS,
    STATUS_TO_EXIT,
    __version__,
)
from harness.breaker import (
    apply_outcome,
    load_breaker_state,
    public_snapshot,
    reset_breaker,
)
from harness.config import ConfigError, load_config
from harness.gates import CapabilityGap, Violation
from harness.gates.l0_policy import run_l0_gate
from harness.gates.l1_host import run_l1_gate
from harness.gates.l2_target import run_l2_gate
from harness.git_ops import collect_git_state
from harness.lockfile import generate_lock
from harness.report import build_report, format_text_report


def _empty_metrics(diff_files: int = 0, diff_lines: int = 0) -> dict[str, Any]:
    return {
        "diff_files": diff_files,
        "diff_lines": diff_lines,
        "max_cyclomatic_complexity": None,
        "test_passed": None,
        "test_total": None,
        "flash_bytes": None,
        "ram_bytes": None,
        "max_single_function_stack_bytes": None,
        "stack_usage_note": None,
        "l2_target": None,
    }


def _emit_report(report: dict[str, Any], fmt: str) -> None:
    if fmt == "json":
        sys.stdout.write(json.dumps(report, indent=2) + "\n")
    else:
        sys.stdout.write(format_text_report(report) + "\n")


def cmd_lock(args: argparse.Namespace) -> int:
    config_path = Path(args.config).resolve()
    repo_root = config_path.parent
    try:
        config = load_config(config_path)
    except ConfigError as exc:
        sys.stderr.write(f"ERROR: {exc}\n")
        return EXIT_FAIL
    lock_path, payload = generate_lock(repo_root, config)
    sys.stdout.write(
        f"Lockfile written: {lock_path} ({len(payload['files'])} file(s), lf-sha256)\n"
    )
    return EXIT_PASS


def cmd_reset_breaker(args: argparse.Namespace) -> int:
    config_path = Path(args.config).resolve()
    repo_root = config_path.parent
    try:
        config = load_config(config_path)
    except ConfigError as exc:
        sys.stderr.write(f"ERROR: {exc}\n")
        return EXIT_FAIL
    state_path = repo_root / config["breaker"]["state_file"]
    reset_breaker(state_path)
    sys.stdout.write(f"Circuit breaker reset to CLOSED: {state_path}\n")
    return EXIT_PASS


def cmd_verify(args: argparse.Namespace) -> int:
    config_path = Path(args.config).resolve()
    repo_root = config_path.parent
    level_req: str = args.level

    try:
        config = load_config(config_path)
    except ConfigError as exc:
        report = build_report(
            status=STATUS_FAIL,
            level_requested=level_req,
            level_reached="NONE",
            lock_integrity="SKIPPED",
            breaker_snapshot={
                "state": "CLOSED",
                "consecutive_failures": 0,
                "max_consecutive_failures": 3,
                "oscillation_detected": False,
                "trip_reason": None,
            },
            capability_gaps=[],
            violations=[
                Violation(
                    gate_id="config",
                    severity="ERROR",
                    rule_id="CONFIG_INVALID",
                    file=str(config_path.name),
                    line=0,
                    summary=str(exc),
                    hint="Validate harness.yaml against harness/schemas/harness.schema.json.",
                )
            ],
            metrics=_empty_metrics(),
            human_attention_required=[],
        )
        _emit_report(report, args.format)
        return report["exit_code"]

    breaker_cfg = config["breaker"]
    state_path = repo_root / breaker_cfg["state_file"]
    max_failures = int(breaker_cfg["max_consecutive_failures"])
    osc_window = int(breaker_cfg["oscillation_window"])

    # HARD SHORT-CIRCUIT: once TRIPPED, verify MUST immediately return ESCALATE (3).
    breaker_state = load_breaker_state(state_path)
    if breaker_state["state"] == "TRIPPED":
        trip_reason = breaker_state.get("trip_reason") or "BREAKER_TRIPPED"
        report = build_report(
            status=STATUS_ESCALATE,
            level_requested=level_req,
            level_reached="NONE",
            lock_integrity="SKIPPED",
            breaker_snapshot=public_snapshot(breaker_state, max_failures),
            capability_gaps=[],
            violations=[
                Violation(
                    gate_id="breaker",
                    severity="ERROR",
                    rule_id=trip_reason,
                    file="<breaker>",
                    line=0,
                    summary=(
                        f"Circuit breaker is TRIPPED ({trip_reason}); refusing further automated runs."
                    ),
                    hint="Human engineer must review failures and run `python -m harness reset-breaker`.",
                )
            ],
            metrics=_empty_metrics(),
            human_attention_required=[],
        )
        _emit_report(report, args.format)
        return report["exit_code"]

    git_state = collect_git_state(repo_root)
    metrics = _empty_metrics(git_state.total_diff_files, git_state.total_diff_lines)
    all_violations: list[Violation] = []
    all_gaps: list[CapabilityGap] = []
    human_attention: list[str] = []
    level_reached = "NONE"
    lock_integrity = "SKIPPED"
    outcome = STATUS_PASS

    # --- L0 ---
    l0_res = run_l0_gate(repo_root, config, git_state, skip_lock=args.skip_lock)
    all_violations.extend(l0_res.violations)
    all_gaps.extend(l0_res.capability_gaps)
    human_attention.extend(l0_res.human_attention_required)
    metrics.update(l0_res.metrics)
    lock_integrity = l0_res.lock_integrity or "SKIPPED"

    if l0_res.status != STATUS_PASS:
        outcome = l0_res.status
    else:
        level_reached = "L0"

    # --- L1 ---
    if outcome == STATUS_PASS and level_req in ("L1", "L2"):
        l1_res = run_l1_gate(repo_root, config)
        all_violations.extend(l1_res.violations)
        all_gaps.extend(l1_res.capability_gaps)
        metrics.update(l1_res.metrics)
        if l1_res.status != STATUS_PASS:
            outcome = l1_res.status
        else:
            level_reached = "L1"

    # --- L2 ---
    if outcome == STATUS_PASS and level_req == "L2":
        l2_res = run_l2_gate(repo_root, config, target_name=args.l2_target)
        all_violations.extend(l2_res.violations)
        all_gaps.extend(l2_res.capability_gaps)
        metrics.update(l2_res.metrics)
        if l2_res.status != STATUS_PASS:
            outcome = l2_res.status
        else:
            level_reached = "L2"

    final_status, updated_state = apply_outcome(
        state_path,
        breaker_state,
        outcome,
        all_violations,
        max_consecutive_failures=max_failures,
        oscillation_window=osc_window,
    )

    if final_status == STATUS_ESCALATE and outcome == STATUS_FAIL:
        reason = updated_state.get("trip_reason") or "BREAKER_TRIPPED"
        all_violations.append(
            Violation(
                gate_id="breaker",
                severity="ERROR",
                rule_id=reason,
                file="<breaker>",
                line=0,
                summary=f"External circuit breaker tripped: {reason}",
                hint="Stop retrying. Hand off diagnostics to a human engineer and run `reset-breaker`.",
            )
        )

    report = build_report(
        status=final_status,
        level_requested=level_req,
        level_reached=level_reached,
        lock_integrity=lock_integrity,
        breaker_snapshot=public_snapshot(updated_state, max_failures),
        capability_gaps=all_gaps,
        violations=all_violations,
        metrics=metrics,
        human_attention_required=human_attention,
    )
    _emit_report(report, args.format)
    return STATUS_TO_EXIT[final_status]


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="harness",
        description="Embedded Agent Harness — deterministic L0/L1/L2 gate runner.",
    )
    parser.add_argument("--version", action="version", version=f"harness {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    p_verify = sub.add_parser("verify", help="Run L0 / L1 / L2 verification gates.")
    p_verify.add_argument("--level", choices=["L0", "L1", "L2"], default="L1")
    p_verify.add_argument("--format", choices=["json", "text"], default="json")
    p_verify.add_argument("--config", default="harness.yaml")
    p_verify.add_argument("--l2-target", default=None, help="Override L2 target preset name.")
    p_verify.add_argument(
        "--skip-lock",
        action="store_true",
        help="Internal/brownfield helper: skip lockfile check when no lockfile is configured.",
    )
    p_verify.set_defaults(func=cmd_verify)

    p_lock = sub.add_parser("lock", help="Generate/update LF-normalized SHA-256 contract lockfile.")
    p_lock.add_argument("--config", default="harness.yaml")
    p_lock.set_defaults(func=cmd_lock)

    p_reset = sub.add_parser("reset-breaker", help="Reset a TRIPPED circuit breaker (human action).")
    p_reset.add_argument("--config", default="harness.yaml")
    p_reset.set_defaults(func=cmd_reset_breaker)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    raise SystemExit(main())
