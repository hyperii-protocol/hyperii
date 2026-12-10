---
title: Using AI Coding Agents with HyperII
description: Machine-readable guidance, AGENTS.md conventions, and llms.txt index for autonomous coding agents working on or integrating with HyperII v3.0.
---

HyperII ships first-class, machine-readable context files so AI coding assistants (Claude Code, Cursor, Antigravity, Copilot Workspace, Codex, etc.) follow HyperII's cryptographic and architectural invariants automatically.

## Machine-Readable Entry Points

- **Repository Instructions:** [`AGENTS.md`](https://github.com/hyperii-protocol/hyperii/blob/main/AGENTS.md) (also mirrored at `/AGENTS.md` on this documentation site)
- **LLM Documentation Index:** [`/llms.txt`](/llms.txt) — concise, token-efficient map of every normative HyperII documentation page

## Non-Negotiable Rules for AI Agents

When instructing an AI coding agent to integrate or modify HyperII code, enforce these five invariants:

1. **Preserve `#![forbid(unsafe_code)]`:** Never add `unsafe` blocks outside `hyperii-ffi` or `hyperii-xdp`.
2. **Never Disable Security Layers:** Do not bypass `AEAD` verification, `FLIP` idempotency, `HCapTokenV3` holder binding, `Tainted<T>` sanitization (`0x05`), or Ed25519 HITL commitment checks (`0x04`) to make a test pass.
3. **Never Hardcode or Log Secrets:** Never read, print, or commit `.env` secrets, private keys, or registry tokens.
4. **Maintain Version Parity:** Keep `[workspace.package].version`, pinned `=X.Y.Z` internal path dependencies, `crates/hyperii/src/lib.rs`, and `packages/client/package.json` strictly synchronized.
5. **Run Full Verification Before Completion:** Always verify `cargo fmt`, `cargo clippy -D warnings`, `cargo test --workspace --release`, and `npm test` inside `packages/client`.

## Agent-Ready Engineering Recipes

- [Recipe: Add a New Protocol Operation](/07-agents/recipe-add-operation/)
- [Recipe: Wire a Human Enclave Gate](/07-agents/recipe-wire-human-enclave/)
- [Recipe: Migrate a Legacy REST Endpoint](/07-agents/recipe-migrate-rest/)
