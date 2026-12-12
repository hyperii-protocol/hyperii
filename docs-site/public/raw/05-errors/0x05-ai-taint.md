---
source_url: "https://hyperii.pages.dev/05-errors/0x05-ai-taint/"
markdown_url: "https://hyperii.pages.dev/raw/05-errors/0x05-ai-taint.md"
title: "0x05 — AI Taint Provenance Violation"
section: "Error Catalog"
version: "3.0.0"
description: "Root cause and remediation for Layer 5 contract-enforced Tainted<T> provenance barrier rejection code 0x05."
---

**Layer:** Layer 5 — AI Taint Provenance Barrier  
**Error Code:** `0x05`  
**Severity:** High (Unsanitized untrusted data reached privileged sink)  
**State Mutation:** **Zero**

## 1. What Happened (Plain English)

Untrusted outside text (such as a user submission, web scrape, or external prompt) tried to enter a privileged action without first passing through an approved sanitizer. HyperII blocked it structurally — even if the text looked completely polite and contained no attack keywords.

## 2. Exact Wire / Runtime Trigger

A payload field declared `tainted<T>` in the `.hcs` contract was passed into a privileged sink via `Tainted::into_trusted_sink(None)` (or with an unauthorized sanitizer policy). Security is enforced by cryptographic provenance types rather than keyword blacklists.

## 3. How to Fix (Client & Server)

- **Client / AI Agent:** Route untrusted inputs through an approved, whitelisted sanitizer policy declared in the operation's `.hcs` contract before requesting privileged execution.
- **Server:** Never unwrap `Tainted<T>` with raw string extraction; require an explicit sanitizer (`into_trusted_sink(Some(approved_sanitizer))`) and pair destructive AI sinks with a Layer 5 Human Enclave (`0x04`) approval gate.

## 4. How to Verify the Fix

- Send benign untrusted text with sanitizer policy `none` and confirm the server still rejects it with `0x05` and zero database writes.
- Route the input through the contract-approved sanitizer (and attach a valid `0x04` Human Enclave signature for destructive sinks) and confirm execution succeeds.
