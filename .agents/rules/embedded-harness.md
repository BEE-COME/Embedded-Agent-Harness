---
trigger: always_on
---
# Embedded Agent Harness (Antigravity Pointer)

Follow the repository root `AGENTS.md` as the single source of truth for all rules, permissions, and stop conditions.

- Always verify C/config edits with `python -m harness verify --level L1 --format json`.
- On exit code `2` (`BLOCKED`) or `3` (`ESCALATE`), stop immediately and hand off to the user.
- Do not modify `readonly_paths`, lockfiles, or breaker state directly.
