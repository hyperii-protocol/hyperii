---
title: HCS v3 Contracts
description: Author, lint, and compile HyperII Contract Specification (HCS v3) files with explicit security annotations, taint policies, and cost budgets.
---

**HCS v3 (HyperII Contract Specification)** is a declarative schema language that defines operations, binary payload layouts, capability scopes, AI taint boundaries (`tainted<T>`), and human-enclave requirements directly at the protocol layer.

## Why Protocol-Level Contracts Matter

In conventional APIs, security policy is scattered across OpenAPI YAML, web middleware, and ad-hoc controller `if` checks. In HCS v3, security constraints are first-class contract properties validated at compile time and enforced at the wire boundary before business logic runs.

## Example HCS v3 Contract

```txt title="editorial.hcs"
contract EditorialService v3 {
  namespace "editorial.dispatch.v3";

  struct TriageSubmission {
    1: post_id u64;
    2: external_note tainted<text>;
  }

  operation create_post {
    opcode = 10;
    lane = P1_INTERACTIVE;
    idempotency = FLIP_FENCED;
    capability = "editorial:write";
  }

  operation ai_triage_delete {
    opcode = 14;
    lane = P1_INTERACTIVE;
    capability = "editorial:triage";
    taint_policy = REQUIRE_SANITIZER("clean_summary");
    human_enclave = REQUIRED;
  }
}
```

## Validating Contracts via `hyperii-cli`

```bash
# Lint syntax, opcode uniqueness, and taint safety rules
hyperii contract lint specs/contracts/commerce_and_agent.hcs

# Compile into deterministic binary contract metadata
hyperii contract compile specs/contracts/commerce_and_agent.hcs
```

## Contract Evolution & Flexible Persistence

When pairing HCS v3 binary operations with structured JSONB columns (such as PostgreSQL 18 `metadata_jsonb`), teams can add arbitrary custom application attributes at runtime with zero schema migration while preserving strict cryptographic framing and opcode-level capability checks.
