# Quickstart (15 Minutes to Your First Gate)

## 1. Run the Built-In Demo

Requires Python 3.10+ (zero mandatory third-party packages; `PyYAML` and `jsonschema` are optional upgrades) and a C compiler (`gcc` / `clang`).

```bash
python -m harness verify --level L1 --format json
python -m harness verify --level L2 --format json
```

Exit codes:
- `0` (`PASS`): Requested gates passed (`L1_HOST_PASS` or `L2_TARGET_BUILT`, **never** `HW_VERIFIED`).
- `1` (`FAIL`): Gate violation(s) reported in `violations[]`.
- `2` (`BLOCKED`): A **required** tool for the requested level is missing.
- `3` (`ESCALATE`): Circuit breaker tripped, lock/contract tampered, read-only path touched, or diff budget exceeded.

## 2. Switching L2 Targets (MinGW Smoke vs ARM Cortex-M CI)

`profiles/bare-metal.yaml` defines two named presets under `l2.targets`:
- Local Windows/MinGW smoke test (default):
  ```bash
  python -m harness verify --level L2 --l2-target host_smoke --format json
  ```
- ARM Cortex-M cross-build (Ubuntu CI or machines with `arm-none-eabi-gcc`):
  ```bash
  python -m harness verify --level L2 --l2-target arm_cortex_m --format json
  ```

If a required compiler/size tool for the selected preset is missing, the harness exits `2` (`BLOCKED`). Optional capabilities (`libasan/libubsan` on MinGW, `cppcheck`) are reported as `SKIPPED` in `capability_gaps[]` and never disguised as `PASS`.

## 3. Incremental Brownfield Onboarding

Do not reorganize your legacy repo. Add a `harness.yaml` mapping your real directories and enable `brownfield.scope_whitelist`:

```yaml
extends: profiles/bare-metal.yaml
paths:
  core: firmware/app/new_ctrl
  ports: firmware/app/ports
  platform: firmware/bsp
  contracts: host_tests/contracts
brownfield:
  enabled: true
  scope_whitelist:
    - firmware/app/new_ctrl
  exempt_unmodified_files: true
```

Only files inside `scope_whitelist` are subject to L0 `#include`, banned-API, warning-suppression, and L1 complexity checks. Legacy code outside the whitelist is exempted.

## 4. Honest Security & Safety Caveats

- **Trust anchor**: Local `.harness/breaker_state.json` and `.harness.lock.json` are workflow guardrails to stop runaway agent loops. A shell-capable agent could theoretically modify local files; **CI on a protected branch is the final trust anchor**.
- **Stack usage**: `-fstack-usage` reports **single-function static stack frames only** (requires no recursion/VLA). It is not full call-graph worst-case stack depth.
- **L1-PASS != HW-VERIFIED**: Always perform hardware-in-the-loop and electrical review before shipping.
