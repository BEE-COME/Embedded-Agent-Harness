"""Shared gate result, violation, and capability gap data structures."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any


@dataclass
class Violation:
    gate_id: str
    severity: str  # "ERROR" | "WARN"
    rule_id: str
    file: str
    line: int
    summary: str
    hint: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class CapabilityGap:
    gate_id: str
    tool: str
    status: str  # "SKIPPED" | "MISSING_REQUIRED"
    reason: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class GateResult:
    gate_id: str
    status: str  # "PASS" | "FAIL" | "BLOCKED" | "ESCALATE"
    violations: list[Violation] = field(default_factory=list)
    capability_gaps: list[CapabilityGap] = field(default_factory=list)
    metrics: dict[str, Any] = field(default_factory=dict)
    human_attention_required: list[str] = field(default_factory=list)
    lock_integrity: str | None = None
