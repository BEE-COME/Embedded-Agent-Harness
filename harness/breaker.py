"""External circuit breaker with hard TRIPPED short-circuit and oscillation detection.

NOTE: Local breaker state is a workflow guardrail for agent loops. The final
anti-tamper trust anchor must always be CI / protected branch checks.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from harness import STATUS_BLOCKED, STATUS_ESCALATE, STATUS_FAIL, STATUS_PASS
from harness.gates import Violation

MAX_HISTORY_LEN = 5


def _default_state() -> dict[str, Any]:
    return {
        "state": "CLOSED",
        "consecutive_failures": 0,
        "history": [],
        "oscillation_detected": False,
        "trip_reason": None,
    }


def load_breaker_state(state_path: Path) -> dict[str, Any]:
    """Load persisted circuit breaker state or return a fresh CLOSED state."""
    if not state_path.exists():
        return _default_state()
    try:
        data = json.loads(state_path.read_text(encoding="utf-8"))
        if isinstance(data, dict) and data.get("state") in ("CLOSED", "TRIPPED"):
            return {
                "state": data["state"],
                "consecutive_failures": int(data.get("consecutive_failures", 0)),
                "history": list(data.get("history", [])),
                "oscillation_detected": bool(data.get("oscillation_detected", False)),
                "trip_reason": data.get("trip_reason"),
            }
    except (OSError, ValueError, TypeError):
        pass
    return _default_state()


def save_breaker_state(state_path: Path, state: dict[str, Any]) -> None:
    """Persist circuit breaker state with LF newlines."""
    state_path.parent.mkdir(parents=True, exist_ok=True)
    content = json.dumps(state, indent=2, sort_keys=True) + "\n"
    state_path.write_bytes(content.encode("utf-8"))


def reset_breaker(state_path: Path) -> dict[str, Any]:
    """Explicit human reset back to CLOSED state."""
    fresh = _default_state()
    save_breaker_state(state_path, fresh)
    return fresh


def compute_fingerprint(violations: list[Violation]) -> list[str]:
    """Compute line-number-independent normalized failure fingerprint."""
    return sorted(
        {
            f"{v.gate_id}|{v.rule_id}|{v.file}"
            for v in violations
            if v.severity == "ERROR"
        }
    )


def public_snapshot(state: dict[str, Any], max_consecutive_failures: int) -> dict[str, Any]:
    """Return the report-schema view of breaker state."""
    return {
        "state": state["state"],
        "consecutive_failures": int(state["consecutive_failures"]),
        "max_consecutive_failures": int(max_consecutive_failures),
        "oscillation_detected": bool(state.get("oscillation_detected", False)),
        "trip_reason": state.get("trip_reason"),
    }


def apply_outcome(
    state_path: Path,
    state: dict[str, Any],
    status: str,
    violations: list[Violation],
    *,
    max_consecutive_failures: int,
    oscillation_window: int,
) -> tuple[str, dict[str, Any]]:
    """Update breaker state from gate outcome and escalate if tripped.

    - PASS (only reachable when CLOSED) resets counters.
    - BLOCKED does not increment failure count or trip.
    - ESCALATE immediately trips the breaker.
    - FAIL checks oscillation BEFORE consecutive limit so oscillation is observable
      independently when max_consecutive_failures >= 4.
    """
    final_status = status

    if status == STATUS_PASS:
        state = _default_state()
    elif status == STATUS_BLOCKED:
        # Missing required tool is an environment blocker, not a code failure.
        pass
    elif status == STATUS_ESCALATE:
        reason = None
        for v in violations:
            if v.severity == "ERROR":
                reason = v.rule_id
                break
        state["state"] = "TRIPPED"
        state["trip_reason"] = reason or "TRUST_BOUNDARY_OR_BUDGET_EXCEEDED"
        state["consecutive_failures"] = int(state["consecutive_failures"]) + 1
    elif status == STATUS_FAIL:
        fp = compute_fingerprint(violations)
        recent = state.get("history", [])[-oscillation_window:]
        state["consecutive_failures"] = int(state["consecutive_failures"]) + 1

        if fp and fp in recent:
            state["state"] = "TRIPPED"
            state["oscillation_detected"] = True
            state["trip_reason"] = "OSCILLATION_DETECTED"
            final_status = STATUS_ESCALATE
        elif state["consecutive_failures"] >= max_consecutive_failures:
            state["state"] = "TRIPPED"
            state["trip_reason"] = "CONSECUTIVE_LIMIT"
            final_status = STATUS_ESCALATE

        history = list(state.get("history", []))
        if fp:
            history.append(fp)
        state["history"] = history[-MAX_HISTORY_LEN:]

    save_breaker_state(state_path, state)
    return final_status, state
