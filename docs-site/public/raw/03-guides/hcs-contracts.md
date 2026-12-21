---
source_url: "https://hyperii.pages.dev/03-guides/hcs-contracts/"
markdown_url: "https://hyperii.pages.dev/raw/03-guides/hcs-contracts.md"
title: "HCS v3 Contracts"
section: "Engineering Guides"
version: "3.1.0"
description: "Author, lint, and compile declarative HyperII Contract Schema (.hcs) files that enforce strict binary types, FLIP idempotency, and Layer 5 AI taint rules."
---

> **Plain-English Summary**
**What a `.hcs` contract is:** Think of a `.hcs` file as the **architectural blueprint and security checklist** for your API. Instead of scattering validation rules across 20 backend files, you declare every allowed operation, exact field type, taint rule (`0x05`), and human-approval requirement (`0x04`) in one clean file verified automatically in CI.

## 1. Why Declarative Security Contracts Matter

### Plain-English Explanation
With OpenAPI/Swagger or Protobuf, schemas only describe data *shapes* (like "string" or "number"). They cannot express *security intent*—such as *"this field came from an untrusted user prompt and must never reach SQL directly"* or *"this delete operation requires a signed human approval"*. **HyperII Contract Schema (HCS v3)** bakes those security rules directly into the contract.

### What HCS v3 Enforces Automatically
- **Strict Type & Size Bounds:** Prevents oversized payload floods and ambiguous JSON coercion (`"123"` vs `123`).
- **Operation ID Registry (`opId`):** Assigns explicit numeric IDs to every binary operation so clients and servers never drift.
- **Layer 5 Security Annotations:** Marks untrusted inputs (`tainted<text>`) and human-enclave-gated actions right inside the schema.
- **Additive Schema Evolution:** Lints contracts so `3.x` changes stay backwards-compatible across rolling deployments.

---

## 2. Anatomy of a `.hcs` Contract File

```text title="contracts/app.hcs"
// contracts/app.hcs — Declarative HyperII v3.0 Service Contract
contract OrderService v3 {
    // 1. Safe read query (P1/P2, no FLIP required)
    op 10 GetOrder(order_id: u64) -> OrderView;

    // 2. Idempotent mutation (Layer 2 FLIP bound)
    op 20 CreateOrder(
        sku: text,
        quantity: u32,
        customer_note: tainted<text>
    ) -> OrderReceipt;

    // 3. Destructive action (Layer 5 Human Enclave 0x04 required)
    op 42 DeleteOrder(
        order_id: u64,
        reason: tainted<text>
    ) requires human_enclave -> DeleteReceipt;
}
```

### Understanding Each Contract Building Block
- **`op <id>`:** Fixed numeric operation identifier sent inside the binary `HES-Aligned v3` envelope (`opId`). Never reuse a retired ID for a different operation!
- **`tainted<T>`:** Forces the generated Rust handler to receive a `Tainted<T>` wrapper—making it a **compile-time and wire-level error (`0x05`)** to pass untrusted text into a trusted sink without explicit sanitization.
- **`requires human_enclave`:** Flags the operation as high-impact so Layer 5 demands a valid Ed25519 parameter-committed approval (`0x04`).

---

## 3. Linting & Compiling Contracts Locally and in CI

### Step 1 — Lint Your Contract for Security & Compatibility Issues

```bash
hyperii contract lint contracts/app.hcs
```

### Step 2 — Compile & Validate Binary Layout

```bash
hyperii contract compile contracts/app.hcs
```

### Expected Verification Output

```text
[PASS] Parsed HCS v3 contract: OrderService (3 operations)
[PASS] Zero duplicate opIds, zero unbounded tainted sinks
[PASS] Contract compilation succeeded (exit 0)
```

### Step 3 — Run in Rust Programmatically (`hyperii::prelude::*`)

```rust
use hyperii::prelude::*;

let src = include_str!("../contracts/app.hcs");
let parsed = parse_hcs_contract(src).expect("valid HCS v3 syntax");
let lint_report = lint_hcs_contract(&parsed);
assert!(lint_report.is_clean(), "contract lint errors: {lint_report:?}");
```

---

## 4. Common Pitfalls & Best Practices

- **Never renumber existing `op` IDs in production:** Always add new operations with fresh IDs to preserve zero-downtime rolling upgrades.
- **Mark ALL external user/LLM text as `tainted<text>`:** Never assume frontend validation protects your backend—always declare external text tainted at the contract boundary.
- **Run `hyperii contract lint` in CI:** Fail pull requests automatically if a contract introduces a duplicate `opId` or strips a security annotation.

## Related Documentation
- Wire serialization details: [HES-Aligned v3 Wire Format](/04-specification/wire-format/)
- AI agent guide: [Recipe: Add a New Protocol Operation](/07-agents/recipe-add-operation/)
