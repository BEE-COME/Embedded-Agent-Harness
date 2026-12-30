# AGENTS.md — Embedded Agent Harness Protocol

Single source of truth for configuration, paths, budgets, and bans: `harness.yaml` (and its inherited `profiles/*.yaml`). Do not duplicate thresholds here.

## Execution State Machine

1. **Read entry**: Read `harness.yaml` and relevant headers under `paths.interfaces` / `paths.ports`.
2. **Verify contract**: If contract tests are missing or requirements are ambiguous, stop and ask the human.
3. **Minimal edit**: Modify only authorized writable paths (never `readonly_paths`). Touches under `human_review_paths` are flagged for human review.
4. **Run gate**: Execute `python -m harness verify --level L1 --format json` (or `--level L2` when requested).
5. **Handle exit code**:
   - `0` (`PASS`): Report `verification_tier`, any `capability_gaps`, and `human_attention_required`. Never claim hardware verification (`L1-PASS != HW-VERIFIED`).
   - `1` (`FAIL`): Fix reported `violations[]` with minimal targeted edits and re-run.
   - `2` (`BLOCKED`): Required tool is missing. Report `capability_gaps[]` and stop.
   - `3` (`ESCALATE`): Circuit breaker tripped, contract/lockfile tampered, readonly path modified, or diff budget exceeded. **Stop immediately** and hand diagnostics to a human engineer. Never run `reset-breaker` or `lock` yourself.

## Honest Boundaries

- **Anti-tamper**: Local `.harness/breaker_state.json` and lock checks are workflow guardrails; protected-branch CI is the final trust anchor.
- **Stack usage**: `-fstack-usage` (`.su`) reports **per-function static stack frames only** (requires no recursion/VLA), not full call-graph worst-case stack depth.
- **Hardware sign-off**: Automated v0.1 gates never emit `HW_VERIFIED`.
