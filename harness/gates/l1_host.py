"""L1 host gate: zero-warning compile, unit tests, sanitizers, complexity, cppcheck."""

from __future__ import annotations

import re
import shutil
import subprocess
import tempfile
from pathlib import Path
from typing import Any

from harness import STATUS_BLOCKED, STATUS_FAIL, STATUS_PASS
from harness.gates import CapabilityGap, GateResult, Violation
from harness.gates.l0_policy import (
    collect_policy_source_files,
    strip_c_comments_and_strings,
)

_GCC_DIAG_RE = re.compile(r"^(.+?):(\d+):(?:\d+:)?\s*(fatal error|error|warning):\s*(.+)$")
_CPPCHECK_RE = re.compile(r"^(.+?):(\d+):\s*\[(.+?)\]\s*(.+)$")
_DECISION_TOKEN_RE = re.compile(r"\b(if|for|while|case)\b|&&|\|\||\?")
_FUNC_SIG_RE = re.compile(r"\b([A-Za-z_][A-Za-z0-9_]*)\s*\([^;{}]*\)\s*\{")


def _parse_gcc_diagnostics(stderr: str, repo_root: Path) -> list[Violation]:
    violations: list[Violation] = []
    root_norm = str(repo_root.resolve()).replace("\\", "/")
    for line in stderr.splitlines():
        m = _GCC_DIAG_RE.match(line.strip())
        if not m:
            continue
        raw_file, line_no, level, msg = m.groups()
        norm_file = raw_file.replace("\\", "/")
        if norm_file.startswith(root_norm + "/"):
            norm_file = norm_file[len(root_norm) + 1 :]
        violations.append(
            Violation(
                gate_id="L1.compile",
                severity="ERROR",
                rule_id="HOST_COMPILE_WARNING_OR_ERROR",
                file=norm_file,
                line=int(line_no),
                summary=f"{level}: {msg}",
                hint="Fix compiler warnings/errors; L1 enforces zero warnings (-Werror).",
            )
        )
    return violations


def analyze_c_complexity(
    text: str,
    rel_path: str,
    *,
    max_cc: int,
    max_fn_lines: int,
) -> tuple[int, list[Violation]]:
    """Deterministic cyclomatic complexity and function-length analyzer on C code."""
    code_lines, _ = strip_c_comments_and_strings(text)
    code = "\n".join(code_lines)
    violations: list[Violation] = []
    max_seen_cc = 0
    control_keywords = {"if", "for", "while", "switch", "else", "do"}

    for m in _FUNC_SIG_RE.finditer(code):
        fn_name = m.group(1)
        if fn_name in control_keywords:
            continue
        brace_start = m.end() - 1
        depth = 0
        pos = brace_start
        while pos < len(code):
            if code[pos] == "{":
                depth += 1
            elif code[pos] == "}":
                depth -= 1
                if depth == 0:
                    break
            pos += 1
        if depth != 0:
            continue

        body = code[brace_start : pos + 1]
        start_line = code.count("\n", 0, m.start()) + 1
        end_line = code.count("\n", 0, pos) + 1
        fn_lines = end_line - start_line + 1
        cc = 1 + len(_DECISION_TOKEN_RE.findall(body))
        if cc > max_seen_cc:
            max_seen_cc = cc

        if cc > max_cc:
            violations.append(
                Violation(
                    gate_id="L1.complexity",
                    severity="ERROR",
                    rule_id="CYCLOMATIC_COMPLEXITY_EXCEEDED",
                    file=rel_path,
                    line=start_line,
                    summary=f"Function '{fn_name}' cyclomatic complexity {cc} exceeds limit {max_cc}.",
                    hint="Decompose deeply nested branches into smaller single-purpose static helpers.",
                )
            )
        if fn_lines > max_fn_lines:
            violations.append(
                Violation(
                    gate_id="L1.complexity",
                    severity="ERROR",
                    rule_id="FUNCTION_TOO_LONG",
                    file=rel_path,
                    line=start_line,
                    summary=f"Function '{fn_name}' length {fn_lines} lines exceeds limit {max_fn_lines}.",
                    hint="Extract logical sub-steps to keep functions concise and reviewable.",
                )
            )

    return max_seen_cc, violations


def _probe_sanitizers(compiler_path: str, flags: list[str]) -> tuple[bool, str]:
    """Compile and execute a trivial binary to probe sanitizer runtime support."""
    with tempfile.TemporaryDirectory(prefix="harness_san_") as tmp:
        src = Path(tmp) / "probe.c"
        exe = Path(tmp) / "probe.exe"
        src.write_text("int main(void) { return 0; }\n", encoding="utf-8")
        build = subprocess.run(
            [compiler_path, *flags, str(src), "-o", str(exe)],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
        )
        if build.returncode != 0:
            reason = (build.stderr.strip().splitlines() or ["sanitizer link failed"])[-1]
            return False, reason
        run = subprocess.run([str(exe)], capture_output=True, text=True)
        if run.returncode != 0:
            return False, f"sanitizer runtime probe exited {run.returncode}"
    return True, "ok"


def _parse_test_counts(output: str, returncode: int) -> tuple[int, int]:
    m = re.search(r"PASSED:\s*(\d+)\s*/\s*(\d+)", output)
    if m:
        return int(m.group(1)), int(m.group(2))
    if returncode == 0:
        return 1, 1
    return 0, 1


def run_l1_gate(repo_root: Path, config: dict[str, Any]) -> GateResult:
    """Execute L1 host compilation, unit tests, sanitizer probe, complexity, and cppcheck."""
    l1_cfg = config["l1"]
    violations: list[Violation] = []
    gaps: list[CapabilityGap] = []
    metrics: dict[str, Any] = {
        "max_cyclomatic_complexity": None,
        "test_passed": None,
        "test_total": None,
    }

    # 1. Required compiler check -> BLOCKED if missing.
    compiler_name = l1_cfg["compiler"]
    compiler_path = shutil.which(compiler_name)
    if not compiler_path:
        gaps.append(
            CapabilityGap(
                gate_id="L1.compile",
                tool=compiler_name,
                status="MISSING_REQUIRED",
                reason=f"Required host compiler '{compiler_name}' not found on PATH.",
            )
        )
        violations.append(
            Violation(
                gate_id="L1.compile",
                severity="ERROR",
                rule_id="REQUIRED_TOOL_MISSING",
                file="<env>",
                line=0,
                summary=f"Required host compiler '{compiler_name}' is not installed or not on PATH.",
                hint="Install GCC/Clang or update l1.compiler in harness.yaml.",
            )
        )
        return GateResult(
            gate_id="L1",
            status=STATUS_BLOCKED,
            violations=violations,
            capability_gaps=gaps,
            metrics=metrics,
        )

    cflags = list(l1_cfg.get("cflags", []))
    inc_flags = [f"-I{repo_root / d}" for d in l1_cfg.get("include_dirs", [])]
    sources = [str(repo_root / s) for s in l1_cfg.get("core_sources", []) + l1_cfg.get("test_sources", [])]

    blocked = False

    # 2. Zero-warning host compile + deterministic contract unit test run.
    with tempfile.TemporaryDirectory(prefix="harness_l1_") as tmp:
        exe_path = Path(tmp) / "test_runner.exe"
        cmd = [compiler_path, *cflags, *inc_flags, *sources, "-o", str(exe_path)]
        compile_res = subprocess.run(
            cmd,
            cwd=str(repo_root),
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
        )
        if compile_res.returncode != 0:
            parsed = _parse_gcc_diagnostics(compile_res.stderr, repo_root)
            if parsed:
                violations.extend(parsed)
            else:
                violations.append(
                    Violation(
                        gate_id="L1.compile",
                        severity="ERROR",
                        rule_id="HOST_COMPILE_WARNING_OR_ERROR",
                        file="<build>",
                        line=0,
                        summary=compile_res.stderr.strip()[:240] or "Host compile failed.",
                        hint="Fix compiler errors or warnings.",
                    )
                )
        else:
            run_res = subprocess.run(
                [str(exe_path)],
                cwd=str(repo_root),
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=30,
            )
            passed, total = _parse_test_counts(run_res.stdout + "\n" + run_res.stderr, run_res.returncode)
            metrics["test_passed"] = passed
            metrics["test_total"] = total
            if run_res.returncode != 0:
                detail = (run_res.stdout.strip() or run_res.stderr.strip() or "Non-zero exit")[:240]
                violations.append(
                    Violation(
                        gate_id="L1.unit_test",
                        severity="ERROR",
                        rule_id="CONTRACT_TEST_FAILED",
                        file=",".join(l1_cfg.get("test_sources", [])),
                        line=0,
                        summary=f"Contract unit tests failed: {detail}",
                        hint="Fix implementation logic to satisfy locked contract tests.",
                    )
                )

        # 3. Capability-probed sanitizers (ASan/UBSan).
        san_cfg = l1_cfg.get("sanitizers", {})
        if san_cfg.get("enabled", False):
            san_flags = list(san_cfg.get("flags", ["-fsanitize=address,undefined"]))
            supported, reason = _probe_sanitizers(compiler_path, san_flags)
            if not supported:
                if san_cfg.get("required", False):
                    blocked = True
                    gaps.append(
                        CapabilityGap(
                            gate_id="L1.sanitizer",
                            tool="/".join(san_flags),
                            status="MISSING_REQUIRED",
                            reason=reason,
                        )
                    )
                    violations.append(
                        Violation(
                            gate_id="L1.sanitizer",
                            severity="ERROR",
                            rule_id="REQUIRED_TOOL_MISSING",
                            file="<env>",
                            line=0,
                            summary=f"Required sanitizer runtime unavailable: {reason}",
                            hint="Install libasan/libubsan or run on Ubuntu CI.",
                        )
                    )
                else:
                    gaps.append(
                        CapabilityGap(
                            gate_id="L1.sanitizer",
                            tool="libasan/libubsan",
                            status="SKIPPED",
                            reason=f"Host compiler lacks sanitizer runtime ({reason}).",
                        )
                    )
            elif compile_res.returncode == 0:
                san_exe = Path(tmp) / "test_runner_san.exe"
                san_build = subprocess.run(
                    [compiler_path, *cflags, *san_flags, *inc_flags, *sources, "-o", str(san_exe)],
                    cwd=str(repo_root),
                    capture_output=True,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                )
                if san_build.returncode != 0:
                    violations.append(
                        Violation(
                            gate_id="L1.sanitizer",
                            severity="ERROR",
                            rule_id="SANITIZER_FAILURE",
                            file="<build>",
                            line=0,
                            summary=san_build.stderr.strip()[:240] or "Sanitizer build failed.",
                            hint="Check memory safety / undefined behavior findings.",
                        )
                    )
                else:
                    san_run = subprocess.run(
                        [str(san_exe)],
                        cwd=str(repo_root),
                        capture_output=True,
                        text=True,
                        encoding="utf-8",
                        errors="replace",
                        timeout=30,
                    )
                    if san_run.returncode != 0:
                        violations.append(
                            Violation(
                                gate_id="L1.sanitizer",
                                severity="ERROR",
                                rule_id="SANITIZER_FAILURE",
                                file=",".join(l1_cfg.get("test_sources", [])),
                                line=0,
                                summary=(san_run.stderr.strip() or san_run.stdout.strip())[:240],
                                hint="Fix ASan/UBSan reported memory or UB error.",
                            )
                        )

    # 4. Built-in deterministic C cyclomatic complexity check.
    max_cc_limit = int(l1_cfg["max_cyclomatic_complexity"])
    max_fn_lines = int(l1_cfg["max_function_lines"])
    overall_max_cc = 0
    for rel in collect_policy_source_files(repo_root, config):
        if not rel.endswith(".c"):
            continue
        fp = repo_root / rel
        if not fp.exists():
            continue
        text = fp.read_text(encoding="utf-8", errors="replace")
        file_cc, cc_violations = analyze_c_complexity(
            text, rel, max_cc=max_cc_limit, max_fn_lines=max_fn_lines
        )
        if file_cc > overall_max_cc:
            overall_max_cc = file_cc
        violations.extend(cc_violations)
    metrics["max_cyclomatic_complexity"] = overall_max_cc

    # 5. Optional cppcheck static analysis.
    cpp_cfg = l1_cfg.get("cppcheck", {})
    if cpp_cfg.get("enabled", False):
        cpp_cmd = cpp_cfg.get("command", "cppcheck")
        cpp_path = shutil.which(cpp_cmd)
        if not cpp_path:
            if cpp_cfg.get("required", False):
                blocked = True
                gaps.append(
                    CapabilityGap(
                        gate_id="L1.cppcheck",
                        tool=cpp_cmd,
                        status="MISSING_REQUIRED",
                        reason=f"Required static analyzer '{cpp_cmd}' not found on PATH.",
                    )
                )
                violations.append(
                    Violation(
                        gate_id="L1.cppcheck",
                        severity="ERROR",
                        rule_id="REQUIRED_TOOL_MISSING",
                        file="<env>",
                        line=0,
                        summary=f"Required static analyzer '{cpp_cmd}' is not installed.",
                        hint="Install cppcheck or set l1.cppcheck.required=false.",
                    )
                )
            else:
                gaps.append(
                    CapabilityGap(
                        gate_id="L1.cppcheck",
                        tool=cpp_cmd,
                        status="SKIPPED",
                        reason=f"Optional tool '{cpp_cmd}' not found on PATH.",
                    )
                )
        else:
            targets = [str(repo_root / s) for s in l1_cfg.get("core_sources", [])]
            if targets:
                res = subprocess.run(
                    [
                        cpp_path,
                        "--enable=warning,performance,portability",
                        "--error-exitcode=1",
                        "--quiet",
                        "--template={file}:{line}: [{id}] {message}",
                        *inc_flags,
                        *targets,
                    ],
                    cwd=str(repo_root),
                    capture_output=True,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                )
                if res.returncode != 0:
                    for raw_line in (res.stderr + "\n" + res.stdout).splitlines():
                        m = _CPPCHECK_RE.match(raw_line.strip())
                        if m:
                            f_p, ln, rule, msg = m.groups()
                            violations.append(
                                Violation(
                                    gate_id="L1.cppcheck",
                                    severity="ERROR",
                                    rule_id=f"CPPCHECK_{rule.upper()}",
                                    file=f_p.replace("\\", "/"),
                                    line=int(ln),
                                    summary=msg,
                                    hint="Fix the static analysis issue reported by cppcheck.",
                                )
                            )

    if blocked:
        status = STATUS_BLOCKED
    elif any(v.severity == "ERROR" for v in violations):
        status = STATUS_FAIL
    else:
        status = STATUS_PASS

    return GateResult(
        gate_id="L1",
        status=status,
        violations=violations,
        capability_gaps=gaps,
        metrics=metrics,
    )
