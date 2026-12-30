"""L2 target gate: target build, size/.map parsing (PE + ARM ELF), and .su stack check."""

from __future__ import annotations

import re
import shutil
import subprocess
import tempfile
from pathlib import Path
from typing import Any

from harness import STATUS_BLOCKED, STATUS_FAIL, STATUS_PASS
from harness.gates import CapabilityGap, GateResult, Violation

STACK_USAGE_NOTE = (
    "Per-function static stack frame only (requires no recursion/VLA); "
    "not full call-graph max stack depth."
)

# GNU/MinGW size (Berkeley format):
#    text    data     bss     dec     hex filename
#   12345    1024     512   13881    3639 app.elf
_SIZE_ROW_RE = re.compile(r"^\s*(\d+)\s+(\d+)\s+(\d+)\s+(\d+)\s+[0-9a-fA-F]+\s+.+$")

# GCC -fstack-usage line format:
# file.c:12:5:func_name	48	static
_SU_LINE_RE = re.compile(r"^(.+?):(\d+):(?:\d+:)?([^\t]+)\t(\d+)\t(.+)$")

# GNU ld (ARM ELF / MinGW PE) top-level output section header:
# .text           0x08000000      0x4a0
# .rodata         0x080004a0       0x40
# .data           0x20000000       0x18 load address 0x080004e0
# .bss            0x20000018      0x120
_MAP_SECTION_RE = re.compile(
    r"^(\.(?:text|rodata|data|bss|isr_vector))\s+(0x[0-9a-fA-F]+)\s+(0x[0-9a-fA-F]+)"
)


def parse_size_output(stdout: str) -> dict[str, int] | None:
    """Parse Berkeley-format output from `size` / `arm-none-eabi-size`."""
    for line in stdout.splitlines():
        m = _SIZE_ROW_RE.match(line)
        if m:
            text_b, data_b, bss_b, _dec = (int(m.group(i)) for i in range(1, 5))
            return {
                "text": text_b,
                "data": data_b,
                "bss": bss_b,
                "flash_bytes": text_b + data_b,
                "ram_bytes": data_b + bss_b,
            }
    return None


def parse_map_file(text: str) -> dict[str, Any]:
    """Parse GNU ld `.map` sections for both ARM ELF and MinGW PE outputs."""
    sections: dict[str, int] = {}
    for line in text.splitlines():
        m = _MAP_SECTION_RE.match(line)
        if m:
            sec_name = m.group(1)
            sec_size = int(m.group(3), 16)
            sections[sec_name] = sections.get(sec_name, 0) + sec_size

    flash = (
        sections.get(".isr_vector", 0)
        + sections.get(".text", 0)
        + sections.get(".rodata", 0)
        + sections.get(".data", 0)
    )
    ram = sections.get(".data", 0) + sections.get(".bss", 0)
    return {
        "sections": sections,
        "flash_bytes": flash,
        "ram_bytes": ram,
    }


def parse_stack_usage_files(su_paths: list[Path], repo_root: Path) -> tuple[int, list[dict[str, Any]]]:
    """Parse GCC `-fstack-usage` (.su) files into max frame bytes and entries."""
    entries: list[dict[str, Any]] = []
    max_bytes = 0
    root_norm = str(repo_root.resolve()).replace("\\", "/")

    for su_path in su_paths:
        for line in su_path.read_text(encoding="utf-8", errors="replace").splitlines():
            m = _SU_LINE_RE.match(line.strip())
            if not m:
                continue
            raw_file, line_no, func, size_s, qualifier = m.groups()
            norm_file = raw_file.replace("\\", "/")
            if norm_file.startswith(root_norm + "/"):
                norm_file = norm_file[len(root_norm) + 1 :]
            size_b = int(size_s)
            if size_b > max_bytes:
                max_bytes = size_b
            entries.append(
                {
                    "file": norm_file,
                    "line": int(line_no),
                    "function": func.strip(),
                    "bytes": size_b,
                    "qualifier": qualifier.strip(),
                }
            )
    return max_bytes, entries


def run_l2_gate(
    repo_root: Path,
    config: dict[str, Any],
    *,
    target_name: str | None = None,
) -> GateResult:
    """Build target, check flash/ram budgets via size/.map, and check .su frames."""
    l2_cfg = config["l2"]
    chosen = target_name or l2_cfg["default_target"]
    targets = l2_cfg.get("targets", {})
    violations: list[Violation] = []
    gaps: list[CapabilityGap] = []
    metrics: dict[str, Any] = {
        "l2_target": chosen,
        "flash_bytes": None,
        "ram_bytes": None,
        "max_single_function_stack_bytes": None,
        "stack_usage_note": STACK_USAGE_NOTE,
    }

    if chosen not in targets:
        violations.append(
            Violation(
                gate_id="L2.config",
                severity="ERROR",
                rule_id="UNKNOWN_L2_TARGET",
                file="harness.yaml",
                line=0,
                summary=f"L2 target preset '{chosen}' is not defined in harness.yaml.",
                hint=f"Available targets: {', '.join(sorted(targets.keys())) or '<none>'}",
            )
        )
        return GateResult(gate_id="L2", status=STATUS_FAIL, violations=violations, metrics=metrics)

    tcfg = targets[chosen]
    compiler_name = tcfg["compiler"]
    size_name = tcfg["size_tool"]
    compiler_path = shutil.which(compiler_name)
    size_path = shutil.which(size_name)

    missing_tools = []
    if not compiler_path:
        missing_tools.append(compiler_name)
    if not size_path:
        missing_tools.append(size_name)

    if missing_tools:
        for tool in missing_tools:
            gaps.append(
                CapabilityGap(
                    gate_id="L2.target_build",
                    tool=tool,
                    status="MISSING_REQUIRED",
                    reason=f"Required L2 tool '{tool}' for target '{chosen}' not found on PATH.",
                )
            )
        violations.append(
            Violation(
                gate_id="L2.target_build",
                severity="ERROR",
                rule_id="REQUIRED_TOOL_MISSING",
                file="<env>",
                line=0,
                summary=f"Missing required L2 tool(s) for '{chosen}': {', '.join(missing_tools)}",
                hint="Install the target toolchain or select an available preset via --l2-target.",
            )
        )
        return GateResult(
            gate_id="L2",
            status=STATUS_BLOCKED,
            violations=violations,
            capability_gaps=gaps,
            metrics=metrics,
        )

    assert compiler_path is not None and size_path is not None
    inc_flags = [f"-I{repo_root / d}" for d in l2_cfg.get("include_dirs", [])]
    sources = [repo_root / s for s in l2_cfg.get("sources", [])]
    cflags = list(tcfg.get("cflags", []))

    with tempfile.TemporaryDirectory(prefix="harness_l2_") as tmp:
        tmp_dir = Path(tmp)
        obj_files: list[Path] = []
        su_files: list[Path] = []

        # Compile each TU separately so GCC emits deterministic .su files in tmp_dir.
        for idx, src in enumerate(sources):
            obj = tmp_dir / f"{idx}_{src.stem}.o"
            build_obj = subprocess.run(
                [compiler_path, *cflags, *inc_flags, "-c", str(src), "-o", str(obj)],
                cwd=str(repo_root),
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
            )
            if build_obj.returncode != 0:
                violations.append(
                    Violation(
                        gate_id="L2.compile",
                        severity="ERROR",
                        rule_id="TARGET_COMPILE_FAILED",
                        file=str(src.relative_to(repo_root)).replace("\\", "/")
                        if src.exists()
                        else str(src),
                        line=0,
                        summary=build_obj.stderr.strip()[:240] or "Target compile failed.",
                        hint="Fix target compilation errors/warnings.",
                    )
                )
                return GateResult(
                    gate_id="L2", status=STATUS_FAIL, violations=violations, metrics=metrics
                )
            obj_files.append(obj)
            su_candidate = obj.with_suffix(".su")
            if su_candidate.exists():
                su_files.append(su_candidate)

        out_bin = tmp_dir / ("target.elf" if tcfg.get("is_cross") else "target.exe")
        map_file = tmp_dir / "target.map"
        ldflags = [
            f.replace("{map_file}", str(map_file).replace("\\", "/"))
            for f in tcfg.get("ldflags", [])
        ]

        link_res = subprocess.run(
            [compiler_path, *[str(o) for o in obj_files], *ldflags, "-o", str(out_bin)],
            cwd=str(repo_root),
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
        )
        if link_res.returncode != 0:
            violations.append(
                Violation(
                    gate_id="L2.link",
                    severity="ERROR",
                    rule_id="TARGET_LINK_FAILED",
                    file="<link>",
                    line=0,
                    summary=link_res.stderr.strip()[:240] or "Target link failed.",
                    hint="Resolve undefined symbols or linker script issues.",
                )
            )
            return GateResult(
                gate_id="L2", status=STATUS_FAIL, violations=violations, metrics=metrics
            )

        # Size analysis (size tool primary, .map fallback).
        size_res = subprocess.run(
            [size_path, str(out_bin)],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
        )
        size_info = parse_size_output(size_res.stdout) if size_res.returncode == 0 else None
        map_info = (
            parse_map_file(map_file.read_text(encoding="utf-8", errors="replace"))
            if map_file.exists()
            else {"sections": {}, "flash_bytes": 0, "ram_bytes": 0}
        )

        flash_bytes = size_info["flash_bytes"] if size_info else map_info["flash_bytes"]
        ram_bytes = size_info["ram_bytes"] if size_info else map_info["ram_bytes"]
        metrics["flash_bytes"] = flash_bytes
        metrics["ram_bytes"] = ram_bytes

        max_flash = int(tcfg["max_flash_bytes"])
        max_ram = int(tcfg["max_ram_bytes"])
        if flash_bytes > max_flash:
            violations.append(
                Violation(
                    gate_id="L2.resource",
                    severity="ERROR",
                    rule_id="FLASH_BUDGET_EXCEEDED",
                    file="<binary>",
                    line=0,
                    summary=f"Flash footprint {flash_bytes}B exceeds budget {max_flash}B.",
                    hint="Reduce code/const size or review target budget.",
                )
            )
        if ram_bytes > max_ram:
            violations.append(
                Violation(
                    gate_id="L2.resource",
                    severity="ERROR",
                    rule_id="RAM_BUDGET_EXCEEDED",
                    file="<binary>",
                    line=0,
                    summary=f"RAM footprint {ram_bytes}B exceeds budget {max_ram}B.",
                    hint="Reduce static/global buffers or review target budget.",
                )
            )

        # Static single-function stack usage analysis (-fstack-usage).
        if su_files:
            max_stack, su_entries = parse_stack_usage_files(su_files, repo_root)
            metrics["max_single_function_stack_bytes"] = max_stack
            max_stack_budget = int(tcfg["max_single_function_stack_bytes"])

            for entry in su_entries:
                if "dynamic" in entry["qualifier"]:
                    violations.append(
                        Violation(
                            gate_id="L2.stack_usage",
                            severity="ERROR",
                            rule_id="DYNAMIC_STACK_DETECTED",
                            file=entry["file"],
                            line=entry["line"],
                            summary=(
                                f"Function '{entry['function']}' uses dynamic stack allocation "
                                f"({entry['qualifier']})."
                            ),
                            hint="Avoid VLAs/alloca so static per-function frame sizes stay bounded.",
                        )
                    )
                elif entry["bytes"] > max_stack_budget:
                    violations.append(
                        Violation(
                            gate_id="L2.stack_usage",
                            severity="ERROR",
                            rule_id="STACK_BUDGET_EXCEEDED",
                            file=entry["file"],
                            line=entry["line"],
                            summary=(
                                f"Function '{entry['function']}' static stack frame {entry['bytes']}B "
                                f"exceeds single-function limit {max_stack_budget}B."
                            ),
                            hint="Move large local buffers to static/caller-provided storage.",
                        )
                    )
        else:
            gaps.append(
                CapabilityGap(
                    gate_id="L2.stack_usage",
                    tool="-fstack-usage",
                    status="SKIPPED",
                    reason="No .su stack-usage files were generated by the target compiler.",
                )
            )

    status = STATUS_FAIL if any(v.severity == "ERROR" for v in violations) else STATUS_PASS
    return GateResult(
        gate_id="L2",
        status=status,
        violations=violations,
        capability_gaps=gaps,
        metrics=metrics,
    )
