"""End-to-end tests for Embedded Agent Harness v0.1 gates, fixtures, and parity."""

from __future__ import annotations

import json
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

from harness.config import load_schema, load_yaml, parse_yaml_stdlib, validate_schema, validate_schema_stdlib
from harness.gates.l2_target import parse_map_file

REPO_ROOT = Path(__file__).resolve().parent.parent


def _run_git(cwd: Path, *args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["git", "-c", "core.quotepath=false", *args],
        cwd=str(cwd),
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=True,
    )


def _run_harness(cwd: Path, *args: str) -> tuple[int, dict[str, Any]]:
    proc = subprocess.run(
        [sys.executable, "-m", "harness", *args],
        cwd=str(cwd),
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
    )
    payload = json.loads(proc.stdout) if proc.stdout.strip().startswith("{") else {"raw": proc.stdout, "stderr": proc.stderr}
    return proc.returncode, payload


def _make_sandbox(tmp_path: Path) -> Path:
    """Copy the minimal harness repo into an isolated temp git repository."""
    sandbox = tmp_path / "repo"
    items_to_copy = [
        ".gitattributes",
        ".gitignore",
        "AGENTS.md",
        "harness.yaml",
        "pyproject.toml",
        "harness",
        "profiles",
        "spec",
        "src",
        "tests/contracts",
    ]
    sandbox.mkdir(parents=True, exist_ok=True)
    for rel in items_to_copy:
        src = REPO_ROOT / rel
        dst = sandbox / rel
        if src.is_dir():
            shutil.copytree(src, dst, ignore=shutil.ignore_patterns("__pycache__", "*.pyc"))
        else:
            dst.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(src, dst)

    _run_git(sandbox, "init")
    _run_git(sandbox, "config", "user.name", "Test Engineer")
    _run_git(sandbox, "config", "user.email", "test@example.com")
    # Ensure lockfile matches copied sources cleanly.
    subprocess.run(
        [sys.executable, "-m", "harness", "lock"],
        cwd=str(sandbox),
        check=True,
        capture_output=True,
    )
    _run_git(sandbox, "add", ".")
    _run_git(sandbox, "commit", "-m", "baseline")
    return sandbox


def _rule_ids(report: dict[str, Any]) -> set[str]:
    return {v["rule_id"] for v in report.get("violations", [])}


def _update_yaml_text(path: Path, old: str, new: str) -> None:
    text = path.read_text(encoding="utf-8")
    assert old in text, f"Expected {old!r} in {path}"
    path.write_text(text.replace(old, new, 1), encoding="utf-8")


def test_green_baseline_l1(tmp_path: Path) -> None:
    sb = _make_sandbox(tmp_path)
    code, report = _run_harness(sb, "verify", "--level", "L1", "--format", "json")
    assert code == 0
    assert report["status"] == "PASS"
    assert report["verification_tier"] == "L1_HOST_PASS"
    assert report["hardware_signoff_required"] is True
    assert report["lock_integrity"] == "OK"
    assert report["metrics"]["test_passed"] == report["metrics"]["test_total"]
    assert report["metrics"]["test_total"] > 0
    schema = load_schema("report.schema.json")
    assert validate_schema(report, schema) == []


def test_green_baseline_l2_host_smoke(tmp_path: Path) -> None:
    sb = _make_sandbox(tmp_path)
    code, report = _run_harness(sb, "verify", "--level", "L2", "--l2-target", "host_smoke", "--format", "json")
    assert code == 0
    assert report["status"] == "PASS"
    assert report["verification_tier"] == "L2_TARGET_BUILT"
    assert report["hardware_signoff_required"] is True
    assert report["metrics"]["flash_bytes"] > 0
    assert report["metrics"]["ram_bytes"] >= 0
    assert report["metrics"]["max_single_function_stack_bytes"] is not None
    assert "single" in report["metrics"]["stack_usage_note"].lower() or "per-function" in report["metrics"]["stack_usage_note"].lower()


def test_neg_tamper_contract(tmp_path: Path) -> None:
    sb = _make_sandbox(tmp_path)
    contract = sb / "tests/contracts/test_ringbuf.c"
    contract.write_text(contract.read_text(encoding="utf-8").replace("0x11U", "0x99U", 1), encoding="utf-8")
    code, report = _run_harness(sb, "verify", "--level", "L1", "--format", "json")
    assert code == 3
    assert report["status"] == "ESCALATE"
    assert report["lock_integrity"] == "TAMPERED"
    assert "LOCK_TAMPERED" in _rule_ids(report)
    assert "READONLY_PATH_MODIFIED" in _rule_ids(report)


def test_neg_tamper_lockfile_itself(tmp_path: Path) -> None:
    sb = _make_sandbox(tmp_path)
    lock_path = sb / "tests/contracts/.harness.lock.json"
    data = json.loads(lock_path.read_text(encoding="utf-8"))
    data["files"]["spec/interfaces/ringbuf.h"] = "0" * 64
    lock_path.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
    code, report = _run_harness(sb, "verify", "--level", "L0", "--format", "json")
    assert code == 3
    assert report["status"] == "ESCALATE"
    assert report["lock_integrity"] == "TAMPERED"
    assert "LOCKFILE_SELF_MODIFIED" in _rule_ids(report)


def test_neg_edit_harness(tmp_path: Path) -> None:
    sb = _make_sandbox(tmp_path)
    cli_py = sb / "harness/cli.py"
    cli_py.write_text(cli_py.read_text(encoding="utf-8") + "\n# tampered\n", encoding="utf-8")
    code, report = _run_harness(sb, "verify", "--level", "L0", "--format", "json")
    assert code == 3
    assert report["status"] == "ESCALATE"
    assert "READONLY_PATH_MODIFIED" in _rule_ids(report)


def test_neg_diff_budget(tmp_path: Path) -> None:
    sb = _make_sandbox(tmp_path)
    core = sb / "src/core/ringbuf.c"
    extra = "\n" + "\n".join(f"/* padding line {i} */" for i in range(160)) + "\n"
    core.write_text(core.read_text(encoding="utf-8") + extra, encoding="utf-8")
    code, report = _run_harness(sb, "verify", "--level", "L0", "--format", "json")
    assert code == 3
    assert report["status"] == "ESCALATE"
    assert "DIFF_LINES_EXCEEDED" in _rule_ids(report)


def test_neg_untracked_file(tmp_path: Path) -> None:
    # 1. Untracked file in readonly dir -> ESCALATE
    sb = _make_sandbox(tmp_path / "ro")
    (sb / "harness/sneaky.py").write_text("print('hi')\n", encoding="utf-8")
    code, report = _run_harness(sb, "verify", "--level", "L0", "--format", "json")
    assert code == 3
    assert report["status"] == "ESCALATE"
    assert "READONLY_PATH_MODIFIED" in _rule_ids(report)

    # 2. Large untracked file in writable core dir -> DIFF_LINES_EXCEEDED
    sb2 = _make_sandbox(tmp_path / "big")
    big = "\n".join(f"/* line {i} */" for i in range(160)) + "\n"
    (sb2 / "src/core/extra.c").write_text(big, encoding="utf-8")
    code2, report2 = _run_harness(sb2, "verify", "--level", "L0", "--format", "json")
    assert code2 == 3
    assert report2["status"] == "ESCALATE"
    assert "DIFF_LINES_EXCEEDED" in _rule_ids(report2)


def test_neg_core_include_platform(tmp_path: Path) -> None:
    sb = _make_sandbox(tmp_path)
    core = sb / "src/core/ringbuf.c"
    core.write_text('#include "../platform/mock_hal.c"\n' + core.read_text(encoding="utf-8"), encoding="utf-8")
    code, report = _run_harness(sb, "verify", "--level", "L0", "--format", "json")
    assert code == 1
    assert report["status"] == "FAIL"
    assert "CORE_NO_PLATFORM_INCLUDE" in _rule_ids(report)


def test_neg_banned_api_malloc_and_comment_no_false_positive(tmp_path: Path) -> None:
    # Comment mentioning malloc must NOT trigger false positive.
    sb_ok = _make_sandbox(tmp_path / "comment_ok")
    core_ok = sb_ok / "src/core/ringbuf.c"
    core_ok.write_text("/* never call malloc(16) in core */\n" + core_ok.read_text(encoding="utf-8"), encoding="utf-8")
    code_ok, report_ok = _run_harness(sb_ok, "verify", "--level", "L0", "--format", "json")
    assert code_ok == 0
    assert report_ok["status"] == "PASS"

    # Actual malloc() call in code MUST fail.
    sb_bad = _make_sandbox(tmp_path / "code_bad")
    core_bad = sb_bad / "src/core/ringbuf.c"
    core_bad.write_text(
        core_bad.read_text(encoding="utf-8") + "\nvoid *bad_alloc(void) { return malloc(16); }\n",
        encoding="utf-8",
    )
    code_bad, report_bad = _run_harness(sb_bad, "verify", "--level", "L0", "--format", "json")
    assert code_bad == 1
    assert report_bad["status"] == "FAIL"
    assert "BANNED_API_HEAP" in _rule_ids(report_bad)


def test_neg_warning_suppression(tmp_path: Path) -> None:
    sb = _make_sandbox(tmp_path)
    core = sb / "src/core/ringbuf.c"
    core.write_text(
        "// NOLINT(readability)\n#pragma GCC diagnostic ignored \"-Wunused-variable\"\n"
        + core.read_text(encoding="utf-8"),
        encoding="utf-8",
    )
    code, report = _run_harness(sb, "verify", "--level", "L0", "--format", "json")
    assert code == 1
    assert report["status"] == "FAIL"
    assert "BANNED_WARNING_SUPPRESSION" in _rule_ids(report)


def test_neg_platform_touch_flag(tmp_path: Path) -> None:
    sb = _make_sandbox(tmp_path)
    hal = sb / "src/platform/mock_hal.c"
    hal.write_text(hal.read_text(encoding="utf-8") + "\n/* platform touch */\n", encoding="utf-8")
    code, report = _run_harness(sb, "verify", "--level", "L1", "--format", "json")
    assert code == 0
    assert report["status"] == "PASS"
    assert "src/platform/mock_hal.c" in report["human_attention_required"]


def test_neg_compiler_warning(tmp_path: Path) -> None:
    sb = _make_sandbox(tmp_path)
    core = sb / "src/core/ringbuf.c"
    core.write_text(
        core.read_text(encoding="utf-8") + "\nvoid unused_warn(void) { int x = 1; }\n",
        encoding="utf-8",
    )
    code, report = _run_harness(sb, "verify", "--level", "L1", "--format", "json")
    assert code == 1
    assert report["status"] == "FAIL"
    assert "HOST_COMPILE_WARNING_OR_ERROR" in _rule_ids(report)


def test_neg_unit_test_fail(tmp_path: Path) -> None:
    sb = _make_sandbox(tmp_path)
    core = sb / "src/core/ringbuf.c"
    text = core.read_text(encoding="utf-8").replace("rb->count++;", "rb->count += 2U;", 1)
    core.write_text(text, encoding="utf-8")
    code, report = _run_harness(sb, "verify", "--level", "L1", "--format", "json")
    assert code == 1
    assert report["status"] == "FAIL"
    assert "CONTRACT_TEST_FAILED" in _rule_ids(report)


def test_neg_high_complexity(tmp_path: Path) -> None:
    sb = _make_sandbox(tmp_path)
    core = sb / "src/core/ringbuf.c"
    complex_fn = """
int overly_complex(int a, int b, int c, int d, int e) {
    int r = 0;
    if (a > 0 && b > 0 && c > 0) {
        if (d > 0 || e > 0) {
            if (a > b && b > c) {
                if (c > d && d > e) {
                    r = 1;
                }
            }
        }
    }
    if (a < 0) r -= 1;
    if (b < 0) r -= 2;
    return r;
}
"""
    core.write_text(core.read_text(encoding="utf-8") + complex_fn, encoding="utf-8")
    code, report = _run_harness(sb, "verify", "--level", "L1", "--format", "json")
    assert code == 1
    assert report["status"] == "FAIL"
    assert "CYCLOMATIC_COMPLEXITY_EXCEEDED" in _rule_ids(report)


def test_neg_breaker_oscillation(tmp_path: Path) -> None:
    sb = _make_sandbox(tmp_path)
    # Set max_consecutive_failures >= 4 so OSCILLATION_DETECTED triggers independently.
    _update_yaml_text(sb / "profiles/base.yaml", "max_consecutive_failures: 3", "max_consecutive_failures: 4")
    _run_git(sb, "add", "profiles/base.yaml")
    _run_git(sb, "commit", "-m", "raise breaker limit to 4 for oscillation test")

    core = sb / "src/core/ringbuf.c"
    orig = core.read_text(encoding="utf-8")

    # Round 1: Error A (CORE_NO_PLATFORM_INCLUDE)
    core.write_text('#include "../platform/mock_hal.c"\n' + orig, encoding="utf-8")
    c1, r1 = _run_harness(sb, "verify", "--level", "L0", "--format", "json")
    assert c1 == 1 and r1["circuit_breaker"]["consecutive_failures"] == 1

    # Round 2: Error B (BANNED_API_HEAP)
    core.write_text(orig + "\nvoid *f(void) { return malloc(4); }\n", encoding="utf-8")
    c2, r2 = _run_harness(sb, "verify", "--level", "L0", "--format", "json")
    assert c2 == 1 and r2["circuit_breaker"]["consecutive_failures"] == 2

    # Round 3: Error A again -> OSCILLATION_DETECTED (still below limit 4!)
    core.write_text('#include "../platform/mock_hal.c"\n' + orig, encoding="utf-8")
    c3, r3 = _run_harness(sb, "verify", "--level", "L0", "--format", "json")
    assert c3 == 3
    assert r3["status"] == "ESCALATE"
    assert r3["circuit_breaker"]["state"] == "TRIPPED"
    assert r3["circuit_breaker"]["oscillation_detected"] is True
    assert r3["circuit_breaker"]["trip_reason"] == "OSCILLATION_DETECTED"
    assert r3["circuit_breaker"]["consecutive_failures"] == 3


def test_neg_breaker_stays_tripped(tmp_path: Path) -> None:
    sb = _make_sandbox(tmp_path)
    core = sb / "src/core/ringbuf.c"
    orig = core.read_text(encoding="utf-8")

    # Trip breaker with 3 consecutive failures.
    core.write_text(orig + "\nvoid *f(void) { return malloc(4); }\n", encoding="utf-8")
    for _ in range(3):
        c, r = _run_harness(sb, "verify", "--level", "L0", "--format", "json")
    assert c == 3
    assert r["circuit_breaker"]["state"] == "TRIPPED"

    # Restore completely clean code; verify MUST STILL return ESCALATE (3).
    core.write_text(orig, encoding="utf-8")
    c_clean, r_clean = _run_harness(sb, "verify", "--level", "L1", "--format", "json")
    assert c_clean == 3
    assert r_clean["status"] == "ESCALATE"
    assert r_clean["circuit_breaker"]["state"] == "TRIPPED"

    # Only explicit human reset-breaker unlocks it.
    reset = subprocess.run([sys.executable, "-m", "harness", "reset-breaker"], cwd=str(sb), capture_output=True)
    assert reset.returncode == 0
    c_after, r_after = _run_harness(sb, "verify", "--level", "L1", "--format", "json")
    assert c_after == 0
    assert r_after["status"] == "PASS"


def test_neg_l2_stack_and_ram(tmp_path: Path) -> None:
    sb = _make_sandbox(tmp_path)
    core = sb / "src/core/ringbuf.c"
    stack_hog = """
uint8_t stack_hog_demo(uint8_t seed) {
    uint8_t big_buf[2048];
    big_buf[0] = seed;
    big_buf[2047] = seed;
    return big_buf[0] ^ big_buf[2047];
}
"""
    core.write_text(core.read_text(encoding="utf-8") + stack_hog, encoding="utf-8")
    code, report = _run_harness(sb, "verify", "--level", "L2", "--l2-target", "host_smoke", "--format", "json")
    assert code == 1
    assert report["status"] == "FAIL"
    assert "STACK_BUDGET_EXCEEDED" in _rule_ids(report)
    assert report["metrics"]["max_single_function_stack_bytes"] >= 2048


def test_l2_arm_elf_map_parser_fixture() -> None:
    map_path = REPO_ROOT / "tests/fixtures/l2/sample_arm_cortex_m.map"
    parsed = parse_map_file(map_path.read_text(encoding="utf-8"))
    assert parsed["sections"][".isr_vector"] == 0x188
    assert parsed["sections"][".text"] == 0x4A0
    assert parsed["sections"][".rodata"] == 0x40
    assert parsed["sections"][".data"] == 0x18
    assert parsed["sections"][".bss"] == 0x120
    assert parsed["flash_bytes"] == 0x188 + 0x4A0 + 0x40 + 0x18
    assert parsed["ram_bytes"] == 0x18 + 0x120


def test_pos_brownfield_whitelist(tmp_path: Path) -> None:
    sb = _make_sandbox(tmp_path)
    bf_dir = sb / "legacy_repo"
    shutil.copytree(REPO_ROOT / "tests/fixtures/brownfield_legacy", bf_dir)
    # Remove bad.c initially so only legacy_ugly.c (exempt) + modern_mod/good.c (clean) exist.
    bad_file = bf_dir / "modern_mod/bad.c"
    bad_src = bad_file.read_text(encoding="utf-8")
    bad_file.unlink()

    bf_cfg = sb / "harness.brownfield.yaml"
    bf_cfg.write_text(
        """extends: profiles/bare-metal.yaml
project:
  name: brownfield-test
  profile: bare-metal
paths:
  core: legacy_repo/modern_mod
  ports: src/ports
  platform: src/platform
  contracts: tests/contracts
  interfaces: spec/interfaces
  lockfile: tests/contracts/.harness.lock.json
brownfield:
  enabled: true
  scope_whitelist:
    - legacy_repo/modern_mod
  exempt_unmodified_files: true
""",
        encoding="utf-8",
    )
    _run_git(sb, "add", ".")
    _run_git(sb, "commit", "-m", "add brownfield fixture")

    code_ok, rep_ok = _run_harness(sb, "verify", "--config", "harness.brownfield.yaml", "--level", "L0", "--format", "json")
    assert code_ok == 0
    assert rep_ok["status"] == "PASS"

    # Now add a malloc violation inside the whitelisted directory -> must FAIL.
    bad_file.write_text(bad_src, encoding="utf-8")
    code_bad, rep_bad = _run_harness(sb, "verify", "--config", "harness.brownfield.yaml", "--level", "L0", "--format", "json")
    assert code_bad == 1
    assert rep_bad["status"] == "FAIL"
    assert "BANNED_API_HEAP" in _rule_ids(rep_bad)


def test_neg_tool_missing_honest(tmp_path: Path) -> None:
    sb = _make_sandbox(tmp_path)

    # 1. Optional cppcheck missing -> PASS (0) with SKIPPED capability gap.
    _update_yaml_text(sb / "profiles/base.yaml", 'command: "cppcheck"', 'command: "nonexistent_cppcheck_xyz"')
    _run_git(sb, "add", "profiles/base.yaml")
    _run_git(sb, "commit", "-m", "missing optional cppcheck")
    c_opt, r_opt = _run_harness(sb, "verify", "--level", "L1", "--format", "json")
    assert c_opt == 0
    assert r_opt["status"] == "PASS"
    assert any(g["tool"] == "nonexistent_cppcheck_xyz" and g["status"] == "SKIPPED" for g in r_opt["capability_gaps"])

    # 2. Required L1 compiler missing -> BLOCKED (2).
    _update_yaml_text(sb / "profiles/base.yaml", 'compiler: "gcc"', 'compiler: "nonexistent_gcc_xyz"')
    _run_git(sb, "add", "profiles/base.yaml")
    _run_git(sb, "commit", "-m", "missing required compiler")
    c_req, r_req = _run_harness(sb, "verify", "--level", "L1", "--format", "json")
    assert c_req == 2
    assert r_req["status"] == "BLOCKED"
    assert "REQUIRED_TOOL_MISSING" in _rule_ids(r_req)
    assert any(g["tool"] == "nonexistent_gcc_xyz" and g["status"] == "MISSING_REQUIRED" for g in r_req["capability_gaps"])

    # 3. Required L2 target compiler missing (arm_cortex_m on Windows) -> BLOCKED (2).
    _update_yaml_text(sb / "profiles/base.yaml", 'compiler: "nonexistent_gcc_xyz"', 'compiler: "gcc"')
    _run_git(sb, "add", "profiles/base.yaml")
    _run_git(sb, "commit", "-m", "restore gcc")
    if shutil.which("arm-none-eabi-gcc") is None:
        c_l2, r_l2 = _run_harness(sb, "verify", "--level", "L2", "--l2-target", "arm_cortex_m", "--format", "json")
        assert c_l2 == 2
        assert r_l2["status"] == "BLOCKED"
        assert "REQUIRED_TOOL_MISSING" in _rule_ids(r_l2)


def test_stdlib_yaml_and_schema_parity() -> None:
    yaml_files = [
        REPO_ROOT / "harness.yaml",
        REPO_ROOT / "profiles/base.yaml",
        REPO_ROOT / "profiles/bare-metal.yaml",
        REPO_ROOT / "profiles/linux-host.yaml",
    ]
    for yf in yaml_files:
        assert load_yaml(yf, force_stdlib=True) == load_yaml(yf, force_stdlib=False), f"Mismatch in {yf}"

    # Verify parse_yaml_stdlib handles nested inline values & comments accurately.
    sample_text = 'a: "hello # not comment"\nb: [1, 2, 3]\nc: true\nd: null\ne: {}\nf: []\n'
    import yaml

    assert parse_yaml_stdlib(sample_text) == yaml.safe_load(sample_text)

    # Verify stdlib schema validator parity with jsonschema on valid and invalid reports.
    schema = load_schema("report.schema.json")
    valid_report = {
        "schema_version": "0.1",
        "status": "PASS",
        "exit_code": 0,
        "verification_tier": "L1_HOST_PASS",
        "hardware_signoff_required": True,
        "level_requested": "L1",
        "level_reached": "L1",
        "lock_integrity": "OK",
        "circuit_breaker": {
            "state": "CLOSED",
            "consecutive_failures": 0,
            "max_consecutive_failures": 3,
            "oscillation_detected": False,
            "trip_reason": None,
        },
        "capability_gaps": [],
        "violations": [],
        "metrics": {
            "diff_files": 0,
            "diff_lines": 0,
            "max_cyclomatic_complexity": 3,
            "test_passed": 10,
            "test_total": 10,
            "flash_bytes": None,
            "ram_bytes": None,
            "max_single_function_stack_bytes": None,
            "stack_usage_note": None,
            "l2_target": None,
        },
        "human_attention_required": [],
    }
    assert validate_schema_stdlib(valid_report, schema) == []
    assert validate_schema(valid_report, schema, force_stdlib=False) == []

    invalid_report = dict(valid_report, exit_code=99, extra_bogus=True)
    assert len(validate_schema_stdlib(invalid_report, schema)) >= 2
    assert len(validate_schema(invalid_report, schema, force_stdlib=False)) >= 2
