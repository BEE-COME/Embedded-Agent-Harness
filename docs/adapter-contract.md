# External Adapter Contract (v0.1 Specification Only)

v0.1 intentionally ships **no** stub implementations for Keil, IAR, QEMU/Renode (L3), or real-board HIL (L4). Any external toolchain or verification script integrates with the harness by honoring this contract.

## 1. Exit Codes

| Exit Code | Meaning | Harness Action |
| :---: | :--- | :--- |
| `0` | Adapter passed | Advance to next gate |
| `1` | Deterministic code/test failure | Record failure fingerprint in breaker |
| `2` | Required tool/hardware unavailable (`BLOCKED`) | Do **not** trip breaker; surface `capability_gaps[]` |
| `3` | Trust boundary violation (`ESCALATE`) | Trip breaker immediately; stop agent loop |
| `4` | Non-deterministic environment error (`INFRA_ERROR`, reserved for L4) | Never feed back to agent as a code bug |

## 2. Stdout JSON Contract

Adapters must emit a single JSON object to `stdout` (keep raw verbose compiler/debugger logs out of stdout or write them to a file referenced by summary):

```json
{
  "gate_id": "L3.qemu",
  "status": "PASS | FAIL | BLOCKED | ESCALATE | INFRA_ERROR",
  "violations": [
    {
      "gate_id": "L3.qemu",
      "severity": "ERROR | WARN",
      "rule_id": "QEMU_ASSERT_FAILED",
      "file": "src/core/module.c",
      "line": 42,
      "summary": "Concise human/agent-readable failure summary",
      "hint": "Actionable next step"
    }
  ],
  "capability_gaps": [],
  "metrics": {}
}
```

## 3. Reserved `harness.yaml` Slots

`harness/schemas/harness.schema.json` reserves empty optional `l3: {}` and `l4: {}` objects so future adapter configs can be added without breaking v0.1 validation.
