"""Git working tree inspection with untracked-file and POSIX path normalization."""

from __future__ import annotations

import subprocess
from dataclasses import dataclass, field
from pathlib import Path


@dataclass
class GitState:
    is_repo: bool = False
    has_head: bool = False
    changed_files: list[str] = field(default_factory=list)
    untracked_files: list[str] = field(default_factory=list)
    all_touched_files: list[str] = field(default_factory=list)
    diff_lines_by_file: dict[str, int] = field(default_factory=dict)
    total_diff_files: int = 0
    total_diff_lines: int = 0


def normalize_rel_path(path: str) -> str:
    """Normalize a path string to POSIX relative form without leading './'."""
    norm = path.replace("\\", "/").strip()
    if norm.startswith('"') and norm.endswith('"'):
        norm = norm[1:-1]
    while norm.startswith("./"):
        norm = norm[2:]
    return norm.rstrip("/") if norm != "/" else norm


def _run_git(repo_root: Path, args: list[str]) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["git", "-c", "core.quotepath=false", *args],
        cwd=str(repo_root),
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
    )


def _count_file_lines(file_path: Path) -> int:
    """Count lines in an untracked file safely, treating binary files as 1 line."""
    try:
        raw = file_path.read_bytes()
    except OSError:
        return 0
    if b"\x00" in raw[:4096]:
        return 1
    text = raw.decode("utf-8", errors="replace")
    if not text:
        return 0
    return len(text.splitlines())


def is_file_dirty_vs_head(repo_root: Path, rel_path: str) -> bool:
    """Return True if rel_path is modified, deleted, staged, or untracked vs HEAD."""
    norm = normalize_rel_path(rel_path)
    res = _run_git(repo_root, ["status", "--porcelain", "--", norm])
    if res.returncode == 0 and res.stdout.strip():
        return True
    diff_res = _run_git(repo_root, ["diff", "HEAD", "--name-only", "--", norm])
    if diff_res.returncode == 0 and diff_res.stdout.strip():
        return True
    return False


def collect_git_state(repo_root: Path) -> GitState:
    """Collect modified, staged, deleted, renamed, and untracked files + line counts."""
    state = GitState()
    inside = _run_git(repo_root, ["rev-parse", "--is-inside-work-tree"])
    if inside.returncode != 0 or inside.stdout.strip().lower() != "true":
        return state
    state.is_repo = True

    head_check = _run_git(repo_root, ["rev-parse", "--verify", "HEAD"])
    state.has_head = head_check.returncode == 0

    status_res = _run_git(repo_root, ["status", "--porcelain", "-uall"])
    changed: list[str] = []
    untracked: list[str] = []
    if status_res.returncode == 0:
        for line in status_res.stdout.splitlines():
            if len(line) < 4:
                continue
            code = line[:2]
            raw_path = line[3:]
            if " -> " in raw_path:
                old_p, new_p = raw_path.split(" -> ", 1)
                changed.append(normalize_rel_path(old_p))
                changed.append(normalize_rel_path(new_p))
                continue
            norm = normalize_rel_path(raw_path)
            if code == "??":
                untracked.append(norm)
            else:
                changed.append(norm)

    diff_lines: dict[str, int] = {}
    diff_args = ["diff", "--numstat", "HEAD"] if state.has_head else ["diff", "--numstat", "--cached"]
    numstat = _run_git(repo_root, diff_args)
    if numstat.returncode == 0:
        for line in numstat.stdout.splitlines():
            parts = line.split("\t")
            if len(parts) < 3:
                continue
            added_s, deleted_s, raw_p = parts[0], parts[1], parts[2]
            if " => " in raw_p:
                raw_p = raw_p.split(" => ", 1)[1].replace("}", "").replace("{", "")
            norm = normalize_rel_path(raw_p)
            added = int(added_s) if added_s.isdigit() else 1
            deleted = int(deleted_s) if deleted_s.isdigit() else 1
            diff_lines[norm] = diff_lines.get(norm, 0) + added + deleted

    for ufile in untracked:
        diff_lines[ufile] = _count_file_lines(repo_root / ufile)

    all_touched = sorted(set(changed + untracked))
    state.changed_files = sorted(set(changed))
    state.untracked_files = sorted(set(untracked))
    state.all_touched_files = all_touched
    state.diff_lines_by_file = diff_lines
    state.total_diff_files = len(all_touched)
    state.total_diff_lines = sum(diff_lines.values())
    return state
