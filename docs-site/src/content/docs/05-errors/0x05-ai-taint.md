---
title: 0x05 — AI Taint Provenance Violation
description: Root cause and remediation for Layer 5 contract-enforced Tainted<T> provenance barrier rejection code 0x05.
---

**Layer:** Layer 5 — AI Taint Provenance Barrier  
**Error Code:** `0x05`  
**Severity:** High (Unsanitized untrusted data reached privileged sink)  
**State Mutation:** **Zero**

## Meaning

Error **`0x05`** indicates that a payload field declared `tainted<T>` in the HCS v3 contract attempted to enter a privileged execution sink **without passing through an authorized sanitizer policy**.

## Why Benign Text Still Triggers `0x05`

HyperII does **not** rely on fragile prompt-injection keyword blacklists. Even completely benign user-supplied text triggers `0x05` if the caller selects policy `none` or attempts to bypass sanitizer promotion. Security is enforced structurally by provenance types, not string matching.

## Common Causes

1. **Indirect Prompt Injection:** External untrusted text attempted to trigger an automated triage or database action directly.
2. **Missing Sanitizer Policy:** Application code submitted an untrusted field without routing it through an approved sanitizer (such as `clean_summary`).

## Operator Remediation

- **Security Audits:** Confirm `0x05` blocked the request with zero database side effects.
- **Application Development:** Route all `Tainted<T>` fields through an explicit, whitelisted sanitizer before calling `Tainted::into_trusted_sink(Some(sanitizer))`, and pair destructive AI actions with a Layer 5 Human Enclave (`0x04`) approval gate.
