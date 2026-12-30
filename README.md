# Embedded Agent Harness

[![CI](https://github.com/BEE-COME/Embedded-Agent-Harness/actions/workflows/ci.yml/badge.svg)](https://github.com/BEE-COME/Embedded-Agent-Harness/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Python 3.10+](https://img.shields.io/badge/Python-3.10%2B-3776AB.svg)](pyproject.toml)
[![Zero Mandatory Deps](https://img.shields.io/badge/deps-stdlib%20first-2ea44f.svg)](pyproject.toml)

> **Vendor-agnostic, tool-agnostic deterministic gate runner for embedded AI agent workflows.**
>
> **面向嵌入式 AI Agent 的厂商无关、工具无关确定性门禁内核。**

---

## Core Principle: `L1-PASS ≠ HW-VERIFIED`

AI agents can write embedded C faster than they can prove it is safe on silicon. This harness separates **policy/host verification** from **hardware sign-off**:

- **`L0` (Policy & Boundary)**: Read-only path isolation, LF-normalized SHA-256 contract lockfile (including self-tamper check against `HEAD`), diff budget, `#include` direction boundaries, banned APIs (`malloc`/`free` in bare-metal), and warning-suppression checks (`NOLINT`, `#pragma GCC diagnostic ignored`).
- **`L1` (Host Deterministic TDD)**: Zero-warning compile (`-Wall -Wextra -Werror`), unit tests, capability-probed `ASan/UBSan`, deterministic cyclomatic complexity & function-length checks, and optional `cppcheck`.
- **`L2` (Target Build & Resource Budgets)**: `size` / `.map` Flash & RAM budgets (MinGW PE + ARM ELF) and `-fstack-usage` (`.su`) per-function static stack frames.
- **External Circuit Breaker**: Hard persistent stop on repeated failures, failure-fingerprint oscillation, tampering, or diff-budget overrun — returns `ESCALATE (3)` and **never** auto-clears once `TRIPPED`.
- **No False Green**: v0.1 **never** emits `HW_VERIFIED`. Missing optional tools (`libasan`, `cppcheck`) report `SKIPPED` in `capability_gaps[]`; missing required tools return `BLOCKED (2)`.

---

## 15-Minute Quickstart

Requires **Python 3.10+** (pure stdlib fallback; `PyYAML` and `jsonschema` auto-upgrade validation when installed) and a C compiler (`gcc` / `clang`).

```bash
git clone https://github.com/BEE-COME/Embedded-Agent-Harness.git
cd Embedded-Agent-Harness

# L0 + L1: policy, lock integrity, zero-warning host build, tests, complexity
python -m harness verify --level L1 --format json

# L2 (local MinGW / host smoke test using -fstack-usage + .map + size)
python -m harness verify --level L2 --l2-target host_smoke --format json

# L2 (ARM Cortex-M cross-build, e.g. Ubuntu CI with arm-none-eabi-gcc)
python -m harness verify --level L2 --l2-target arm_cortex_m --format json

# Run the negative-fixture suite (21 tests proving every gate really blocks)
pytest -v tests/test_harness_gates.py
```

### CLI Commands

| Command | Purpose |
| :--- | :--- |
| `python -m harness verify --level L0\|L1\|L2 --format json\|text` | Run gates and emit unified report |
| `python -m harness lock` | Generate/update LF-normalized SHA-256 contract lockfile |
| `python -m harness reset-breaker` | Human-only reset of a `TRIPPED` circuit breaker |

### Unified Exit Codes

| Exit Code | Status | Meaning |
| :---: | :--- | :--- |
| `0` | `PASS` | Requested gates passed (`L1_HOST_PASS` or `L2_TARGET_BUILT`, **never** `HW_VERIFIED`) |
| `1` | `FAIL` | Deterministic gate violation(s) reported in `violations[]` |
| `2` | `BLOCKED` | Required tool for the requested level is missing (does **not** trip breaker) |
| `3` | `ESCALATE` | Breaker tripped, lock/contract tampered, read-only path touched, or diff budget exceeded |

---

## Incremental Brownfield Onboarding

You do not need to reorganize a legacy repository. Point `harness.yaml` at your real directories and enable a single-module whitelist:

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

Legacy code outside `scope_whitelist` is exempted; new/whitelisted code is strictly gated.

---

## Honest Boundaries

- **Anti-tamper trust anchor**: Local `.harness/breaker_state.json` and lock checks are workflow guardrails; protected-branch CI is the final trust anchor.
- **Stack usage**: `-fstack-usage` (`.su`) measures **per-function static stack frames only** (requires no recursion/VLA), not full call-graph worst-case stack depth.
- **Out of scope in v0.1 (no fake stubs)**: L3 QEMU/Renode, L4 real-board HIL, Keil/IAR commercial adapters, and MCP servers. See [docs/adapter-contract.md](docs/adapter-contract.md) for the reserved exit-code and JSON contract.

---

## Repository Layout

| Path | Description |
| :--- | :--- |
| `AGENTS.md` | Minimal universal agent protocol (state machine & stop conditions) |
| `.agents/rules/embedded-harness.md` | Flat Antigravity pointer rule referencing `AGENTS.md` |
| `harness.yaml` | Single source of truth for paths, budgets, bans, and targets |
| `profiles/` | Inherited base profiles (`base.yaml`, `bare-metal.yaml`, `linux-host.yaml`) |
| `harness/` | Deterministic CLI runner, gates (`l0_policy`, `l1_host`, `l2_target`), and JSON Schemas |
| `spec/` · `src/` · `tests/` | Minimal `ringbuf` C11 demo, contract lockfile, brownfield & negative fixtures |
| `docs/` | [Quickstart](docs/quickstart.md) and [External Adapter Contract](docs/adapter-contract.md) |

---

## License

Released under the [MIT License](LICENSE).
