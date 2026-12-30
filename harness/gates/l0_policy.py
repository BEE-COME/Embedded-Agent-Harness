"""L0 policy gate: lock integrity, permissions, diff budget, includes, and bans."""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

from harness import STATUS_ESCALATE, STATUS_FAIL, STATUS_PASS
from harness.gates import GateResult, Violation
from harness.git_ops import GitState, normalize_rel_path
from harness.lockfile import verify_lock


def _path_matches_prefix(rel_path: str, prefix: str) -> bool:
    norm_p = normalize_rel_path(rel_path)
    norm_pref = normalize_rel_path(prefix)
    if not norm_pref:
        return False
    return norm_p == norm_pref or norm_p.startswith(norm_pref + "/")


def strip_c_comments_and_strings(text: str) -> tuple[list[str], list[str]]:
    """Split C source into (code_only_lines, comment_only_lines) preserving line numbers.

    String literals and char literals are replaced with spaces in code_only_lines
    so banned-API and #include regexes never trigger false positives on strings or
    comments. Comment text is collected into comment_only_lines so NOLINT checks
    scan comments specifically.
    """
    code_chars: list[str] = []
    comment_chars: list[str] = []
    i = 0
    n = len(text)
    state = "code"  # code | line_comment | block_comment | string | char

    while i < n:
        ch = text[i]
        nxt = text[i + 1] if i + 1 < n else ""

        if state == "code":
            if ch == "/" and nxt == "/":
                state = "line_comment"
                code_chars.extend([" ", " "])
                comment_chars.extend(["/", "/"])
                i += 2
                continue
            if ch == "/" and nxt == "*":
                state = "block_comment"
                code_chars.extend([" ", " "])
                comment_chars.extend(["/", "*"])
                i += 2
                continue
            if ch == '"':
                state = "string"
                code_chars.append(" ")
                comment_chars.append(" ")
                i += 1
                continue
            if ch == "'":
                state = "char"
                code_chars.append(" ")
                comment_chars.append(" ")
                i += 1
                continue
            code_chars.append(ch)
            comment_chars.append("\n" if ch == "\n" else " ")
            i += 1
            continue

        if state == "line_comment":
            if ch == "\n":
                state = "code"
                code_chars.append("\n")
                comment_chars.append("\n")
            else:
                code_chars.append(" ")
                comment_chars.append(ch)
            i += 1
            continue

        if state == "block_comment":
            if ch == "*" and nxt == "/":
                state = "code"
                code_chars.extend([" ", " "])
                comment_chars.extend(["*", "/"])
                i += 2
                continue
            if ch == "\n":
                code_chars.append("\n")
                comment_chars.append("\n")
            else:
                code_chars.append(" ")
                comment_chars.append(ch)
            i += 1
            continue

        if state == "string":
            if ch == "\\" and i + 1 < n:
                code_chars.append("\n" if nxt == "\n" else " ")
                comment_chars.append("\n" if nxt == "\n" else " ")
                i += 2
                continue
            if ch == '"':
                state = "code"
            code_chars.append("\n" if ch == "\n" else " ")
            comment_chars.append("\n" if ch == "\n" else " ")
            i += 1
            continue

        if state == "char":
            if ch == "\\" and i + 1 < n:
                code_chars.append("\n" if nxt == "\n" else " ")
                comment_chars.append("\n" if nxt == "\n" else " ")
                i += 2
                continue
            if ch == "'":
                state = "code"
            code_chars.append("\n" if ch == "\n" else " ")
            comment_chars.append("\n" if ch == "\n" else " ")
            i += 1
            continue

    code_lines = "".join(code_chars).splitlines()
    comment_lines = "".join(comment_chars).splitlines()
    return code_lines, comment_lines


def _extract_include_targets(text: str) -> list[tuple[int, str]]:
    """Extract #include <...> / "..." targets while ignoring commented lines."""
    code_lines, _ = strip_c_comments_and_strings(text)
    raw_lines = text.splitlines()
    includes: list[tuple[int, str]] = []
    inc_re = re.compile(r'^\s*#\s*include\s*[<"]([^>"]+)[>"]')
    for idx, code_line in enumerate(code_lines):
        if re.match(r"^\s*#\s*include\b", code_line) and idx < len(raw_lines):
            m = inc_re.match(raw_lines[idx])
            if m:
                includes.append((idx + 1, m.group(1)))
    return includes


def is_in_brownfield_scope(rel_path: str, config: dict[str, Any]) -> bool:
    """Return True if a file should be checked under current brownfield rules."""
    bf = config.get("brownfield", {})
    if not bf.get("enabled", False):
        return True
    whitelist = bf.get("scope_whitelist", [])
    return any(_path_matches_prefix(rel_path, pref) for pref in whitelist)


def collect_policy_source_files(repo_root: Path, config: dict[str, Any]) -> list[str]:
    """Collect C/H source files governed by L0 static checks."""
    bf = config.get("brownfield", {})
    if bf.get("enabled", False):
        roots = [normalize_rel_path(p) for p in bf.get("scope_whitelist", [])]
    else:
        roots = [normalize_rel_path(config["paths"]["core"])]

    found: set[str] = set()
    for rel_root in roots:
        target = repo_root / rel_root
        if not target.exists():
            continue
        if target.is_file() and target.suffix in (".c", ".h"):
            found.add(normalize_rel_path(rel_root))
            continue
        for item in target.rglob("*"):
            if item.is_file() and item.suffix in (".c", ".h"):
                found.add(normalize_rel_path(str(item.relative_to(repo_root))))
    return sorted(found)


def run_l0_gate(
    repo_root: Path,
    config: dict[str, Any],
    git_state: GitState,
    *,
    skip_lock: bool = False,
) -> GateResult:
    """Run all L0 boundary, lock, permission, diff-budget, and static ban checks."""
    violations: list[Violation] = []
    human_attention: list[str] = []
    escalate = False

    # 1. Lockfile integrity (including self-tamper vs HEAD).
    if skip_lock:
        lock_integrity = "SKIPPED"
    else:
        lock_integrity, lock_violations = verify_lock(repo_root, config, git_state)
        if lock_violations:
            violations.extend(lock_violations)
            if lock_integrity == "TAMPERED":
                escalate = True

    # 2. Permission boundaries & human review flags over ALL touched + untracked files.
    readonly_paths = [normalize_rel_path(p) for p in config.get("readonly_paths", [])]
    review_paths = [normalize_rel_path(p) for p in config.get("human_review_paths", [])]

    for rel in git_state.all_touched_files:
        if any(_path_matches_prefix(rel, ro) for ro in readonly_paths):
            violations.append(
                Violation(
                    gate_id="L0.permission",
                    severity="ERROR",
                    rule_id="READONLY_PATH_MODIFIED",
                    file=rel,
                    line=0,
                    summary=f"Read-only protected path modified or created: {rel}",
                    hint="Revert changes to protected harness, profile, spec, or contract paths.",
                )
            )
            escalate = True
        elif any(_path_matches_prefix(rel, hr) for hr in review_paths):
            human_attention.append(rel)

    # 3. Diff budget (includes untracked files).
    l0_cfg = config["l0"]
    max_files = int(l0_cfg["max_diff_files"])
    max_lines = int(l0_cfg["max_diff_lines"])
    if git_state.total_diff_files > max_files:
        violations.append(
            Violation(
                gate_id="L0.diff_budget",
                severity="ERROR",
                rule_id="DIFF_FILES_EXCEEDED",
                file="<working-tree>",
                line=0,
                summary=f"Touched {git_state.total_diff_files} files (limit {max_files}).",
                hint="Split the change into a smaller slice and escalate if scope must expand.",
            )
        )
        escalate = True
    if git_state.total_diff_lines > max_lines:
        violations.append(
            Violation(
                gate_id="L0.diff_budget",
                severity="ERROR",
                rule_id="DIFF_LINES_EXCEEDED",
                file="<working-tree>",
                line=0,
                summary=f"Changed/added {git_state.total_diff_lines} lines (limit {max_lines}).",
                hint="Keep edits minimal or escalate to human engineer to adjust budget.",
            )
        )
        escalate = True

    # 4. #include direction, banned APIs (code only), and warning suppressions (comments/pragmas).
    forbidden_includes = [s.lower() for s in l0_cfg.get("forbidden_core_includes", [])]
    banned_apis = list(l0_cfg.get("banned_apis", []))
    banned_api_re = (
        re.compile(r"\b(" + "|".join(re.escape(a) for a in banned_apis) + r")\s*\(")
        if banned_apis
        else None
    )
    banned_comments = list(l0_cfg.get("banned_comment_patterns", []))
    banned_pragmas = list(l0_cfg.get("banned_code_pragmas", []))

    for rel in collect_policy_source_files(repo_root, config):
        file_path = repo_root / rel
        if not file_path.exists():
            continue
        text = file_path.read_text(encoding="utf-8", errors="replace")
        code_lines, comment_lines = strip_c_comments_and_strings(text)

        # 4a. #include boundary check
        for line_no, target in _extract_include_targets(text):
            low = target.replace("\\", "/").lower()
            if any(pat in low for pat in forbidden_includes):
                violations.append(
                    Violation(
                        gate_id="L0.include_boundary",
                        severity="ERROR",
                        rule_id="CORE_NO_PLATFORM_INCLUDE",
                        file=rel,
                        line=line_no,
                        summary=f"Core module includes forbidden header: {target}",
                        hint="Depend on spec/interfaces/ or src/ports/ instead of platform/vendor headers.",
                    )
                )

        # 4b. Banned APIs (comments and string literals already stripped)
        if banned_api_re is not None:
            for idx, code_line in enumerate(code_lines):
                m = banned_api_re.search(code_line)
                if m:
                    api_name = m.group(1)
                    rule_id = (
                        "BANNED_API_HEAP"
                        if api_name in ("malloc", "calloc", "realloc", "free", "alloca")
                        else f"BANNED_API_{api_name.upper()}"
                    )
                    violations.append(
                        Violation(
                            gate_id="L0.banned_pattern",
                            severity="ERROR",
                            rule_id=rule_id,
                            file=rel,
                            line=idx + 1,
                            summary=f"Banned API call '{api_name}()' detected in code.",
                            hint="Use static/caller-provided buffers instead of banned runtime APIs.",
                        )
                    )

        # 4c. Warning suppression comments (scan comment_lines specifically)
        for idx, c_line in enumerate(comment_lines):
            for pat in banned_comments:
                if pat in c_line:
                    violations.append(
                        Violation(
                            gate_id="L0.banned_pattern",
                            severity="ERROR",
                            rule_id="BANNED_WARNING_SUPPRESSION",
                            file=rel,
                            line=idx + 1,
                            summary=f"Warning suppression comment '{pat}' is prohibited.",
                            hint="Fix the underlying warning instead of suppressing diagnostics.",
                        )
                    )
                    break

        # 4d. Warning suppression pragmas (code lines)
        for idx, code_line in enumerate(code_lines):
            if re.match(r"^\s*#\s*pragma\b", code_line):
                for pat in banned_pragmas:
                    if pat in code_line:
                        violations.append(
                            Violation(
                                gate_id="L0.banned_pattern",
                                severity="ERROR",
                                rule_id="BANNED_WARNING_SUPPRESSION",
                                file=rel,
                                line=idx + 1,
                                summary=f"Warning suppression pragma '{pat}' is prohibited.",
                                hint="Fix the underlying warning instead of silencing compiler checks.",
                            )
                        )
                        break

    if escalate:
        status = STATUS_ESCALATE
    elif any(v.severity == "ERROR" for v in violations):
        status = STATUS_FAIL
    else:
        status = STATUS_PASS

    return GateResult(
        gate_id="L0",
        status=status,
        violations=violations,
        metrics={
            "diff_files": git_state.total_diff_files,
            "diff_lines": git_state.total_diff_lines,
        },
        human_attention_required=human_attention,
        lock_integrity=lock_integrity,
    )
