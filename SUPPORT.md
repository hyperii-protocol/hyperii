# Support & Community Routing

Use the table below to reach the fastest, most accurate resource for your question or issue with **HyperII v3.0**:

| Need | Recommended Channel | Notes |
| :--- | :--- | :--- |
| **Quickstarts, Guides, Wire Specs & Error Runbooks** | [Enterprise Documentation Portal](https://hyperii.pages.dev/) | Full Diátaxis docs covering Rust, `@hyperii/client` WASM/TS, `.hcs` contracts, Docker, and error codes (`0x04`, `0x05`, `AEAD_TAG_FAIL`, `HCAP_REVOKED_CCBF`, `FLIP_DEDUPLICATED`) |
| **AI Coding Assistants (Cursor, Copilot, Claude, Antigravity)** | [`https://hyperii.pages.dev/llms.txt`](https://hyperii.pages.dev/llms.txt) & [`AGENTS.md`](AGENTS.md) | Machine-readable index, protocol invariants, and step-by-step agent recipes |
| **Bug Reports** | [Open a Bug Report](https://github.com/hyperii-protocol/hyperii/issues/new?template=bug_report.yml) | Include HyperII version, OS, component, error code, and minimal reproduction steps |
| **Feature Requests & Protocol RFCs** | [Open a Feature / RFC Proposal](https://github.com/hyperii-protocol/hyperii/issues/new?template=feature_rfc.yml) | Required for wire-format, `.hcs`, or C-ABI proposals |
| **Documentation Fixes & Clarifications** | [Open a Docs Improvement Issue](https://github.com/hyperii-protocol/hyperii/issues/new?template=docs_improvement.yml) | Report broken links, unclear examples, or request new integration guides |
| **Security Vulnerabilities** | [Private Security Advisory](https://github.com/hyperii-protocol/hyperii/security/advisories/new) | **Never** post suspected security vulnerabilities in public issues (see [`SECURITY.md`](SECURITY.md)) |

## Before Opening an Issue

1. Confirm you are running the latest `3.0.x` release (`cargo add hyperii` / `npm install @hyperii/client`).
2. Check the [Error Reference Catalog](https://hyperii.pages.dev/05-errors/) for deterministic protocol rejection codes.
3. Search [existing issues](https://github.com/hyperii-protocol/hyperii/issues) to avoid duplicates.
