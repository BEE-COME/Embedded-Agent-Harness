"""LF-normalized SHA-256 contract lockfile generation and anti-tamper checks."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any

from harness.gates import Violation
from harness.git_ops import GitState, is_file_dirty_vs_head, normalize_rel_path

LOCK_SCHEMA_VERSION = "0.1"


def sha256_lf_normalized(file_path: Path) -> str:
    """Compute SHA-256 after normalizing CRLF/CR to LF for text files."""
    raw = file_path.read_bytes()
    if b"\x00" not in raw[:4096]:
        raw = raw.replace(b"\r\n", b"\n").replace(b"\r", b"\n")
    return hashlib.sha256(raw).hexdigest()


def _collect_locked_files(repo_root: Path, config: dict[str, Any]) -> list[str]:
    paths_cfg = config["paths"]
    lockfile_rel = normalize_rel_path(paths_cfg["lockfile"])
    dirs = [
        normalize_rel_path(paths_cfg["contracts"]),
        normalize_rel_path(paths_cfg["interfaces"]),
    ]
    files: set[str] = set()
    for rel_dir in dirs:
        target = repo_root / rel_dir
        if not target.exists():
            continue
        if target.is_file():
            norm = normalize_rel_path(rel_dir)
            if norm != lockfile_rel:
                files.add(norm)
            continue
        for item in target.rglob("*"):
            if item.is_file():
                rel = normalize_rel_path(str(item.relative_to(repo_root)))
                if rel != lockfile_rel:
                    files.add(rel)
    return sorted(files)


def generate_lock(repo_root: Path, config: dict[str, Any]) -> tuple[Path, dict[str, Any]]:
    """Generate deterministic LF-normalized SHA-256 lockfile for contracts and interfaces."""
    lockfile_rel = normalize_rel_path(config["paths"]["lockfile"])
    lockfile_path = repo_root / lockfile_rel
    file_hashes = {
        rel: sha256_lf_normalized(repo_root / rel)
        for rel in _collect_locked_files(repo_root, config)
    }
    payload = {
        "schema_version": LOCK_SCHEMA_VERSION,
        "normalization": "lf-sha256",
        "files": file_hashes,
    }
    lockfile_path.parent.mkdir(parents=True, exist_ok=True)
    content = json.dumps(payload, indent=2, sort_keys=True) + "\n"
    lockfile_path.write_bytes(content.encode("utf-8"))
    return lockfile_path, payload


def verify_lock(
    repo_root: Path,
    config: dict[str, Any],
    git_state: GitState,
) -> tuple[str, list[Violation]]:
    """Verify lockfile existence, HEAD cleanliness of lockfile itself, and file hashes."""
    lockfile_rel = normalize_rel_path(config["paths"]["lockfile"])
    lockfile_path = repo_root / lockfile_rel
    violations: list[Violation] = []

    if not lockfile_path.exists():
        violations.append(
            Violation(
                gate_id="L0.lock",
                severity="ERROR",
                rule_id="LOCK_MISSING",
                file=lockfile_rel,
                line=0,
                summary=f"Contract lockfile not found: {lockfile_rel}",
                hint="Human engineer should run `python -m harness lock` and commit the lockfile.",
            )
        )
        return "MISSING", violations

    # Check lockfile itself was not tampered relative to HEAD.
    if git_state.is_repo and git_state.has_head and is_file_dirty_vs_head(repo_root, lockfile_rel):
        violations.append(
            Violation(
                gate_id="L0.lock",
                severity="ERROR",
                rule_id="LOCKFILE_SELF_MODIFIED",
                file=lockfile_rel,
                line=0,
                summary="Lockfile itself has uncommitted changes relative to HEAD.",
                hint="Restore the lockfile from HEAD; only human-reviewed commits may update locks.",
            )
        )
        return "TAMPERED", violations

    try:
        lock_data = json.loads(lockfile_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        violations.append(
            Violation(
                gate_id="L0.lock",
                severity="ERROR",
                rule_id="LOCK_TAMPERED",
                file=lockfile_rel,
                line=0,
                summary=f"Lockfile is unreadable or corrupted: {exc}",
                hint="Restore the lockfile from HEAD.",
            )
        )
        return "TAMPERED", violations

    expected: dict[str, str] = lock_data.get("files", {})
    actual_files = _collect_locked_files(repo_root, config)
    expected_files = sorted(expected.keys())

    for rel in actual_files:
        if rel not in expected:
            violations.append(
                Violation(
                    gate_id="L0.lock",
                    severity="ERROR",
                    rule_id="LOCK_TAMPERED",
                    file=rel,
                    line=0,
                    summary=f"Unexpected unlocked file added in protected directory: {rel}",
                    hint="Do not add/modify files under tests/contracts or spec/interfaces during implementation.",
                )
            )
        else:
            actual_hash = sha256_lf_normalized(repo_root / rel)
            if actual_hash != expected[rel]:
                violations.append(
                    Violation(
                        gate_id="L0.lock",
                        severity="ERROR",
                        rule_id="LOCK_TAMPERED",
                        file=rel,
                        line=0,
                        summary=f"Protected file hash mismatch: {rel}",
                        hint="Revert unauthorized changes to contract tests or interfaces.",
                    )
                )

    for rel in expected_files:
        if rel not in actual_files:
            violations.append(
                Violation(
                    gate_id="L0.lock",
                    severity="ERROR",
                    rule_id="LOCK_TAMPERED",
                    file=rel,
                    line=0,
                    summary=f"Protected file missing or deleted: {rel}",
                    hint="Restore the deleted contract or interface file.",
                )
            )

    if violations:
        return "TAMPERED", violations
    return "OK", []
