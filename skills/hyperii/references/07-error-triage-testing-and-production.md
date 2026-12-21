# HyperII v3.0 — Wire Error Triage, Security Testing, Production Ops & CLI Parity

## 1. Complete Wire Error & Rejection Triage Matrix

### Layer-Specific Wire Rejections

| Wire Signal / Code | Layer | Root Cause | Concrete Code-Level Fix |
| :--- | :---: | :--- | :--- |
| `AEAD_TAG_FAIL` | L1 | Bit-flip tampering, truncated frame (`< 32 B`), wrong directional `c2s`/`s2c` key, or uncompleted `X-Wing` handshake | Verify `client.isHandshakeComplete === true`; confirm `completeHandshake(ct)` ran on peer; inspect transport framing for byte truncation/corruption. |
| `REPLAY_DROPPED` | L2 | Duplicate packet number or packet older than 64-packet sliding anti-replay window | Never resend raw sealed `Uint8Array` bytes on retry; re-seal a fresh frame with a new packet number while reusing the same `flipKey`. |
| `FLIP_DEDUPLICATED` | L2 | Concurrent retry (`CoalesceInFlightLease`) or already-committed mutation (`ReplayCachedResult`) | Expected safe idempotency outcome! Return cached receipt to caller; do NOT re-run DB INSERT. |
| `HES_ALIGN_ERR` | L3 | Payload slice violates 8/64-byte alignment, overlapping slice pointers, or exceeds `HesArenaVerifier` ops budget | Encode payloads via `encode_hes_slice_ptr` / `sealFrame`; never hand-slice unaligned buffers. |
| `HCAP_HOLDER_MISMATCH` | L4 | Token `audience_hgei` does not match active session's PoP-verified `caller_session_hgei` (stolen token replay) | Ensure caller presents a token issued/attenuated specifically for `client.hgei` of the active session. |
| `HCAP_REVOKED_CCBF` | L4 | Token `token_id` matched the `512 B` `CascadingBloomFilter` broadcast on `P0Control` | Re-authenticate and obtain a fresh `HCapTokenV3`; verify `P0Control` CCBF propagation across nodes. |
| `0x04` (`HumanApprovalRequired`) | L5 | Missing, invalid, expired, or parameter-mismatched Ed25519 Human Enclave approval | Prompt human via isolated enclave UI, compute `computeHitlMsgId(nonce16, opId, targetResourceId)`, and sign with `signHumanEnclaveApproval`. |
| `0x05` (`TaintPolicyViolation`) | L5 | Untrusted `Tainted<T>` payload attempted to enter a privileged sink without passing `sanitize_with(...)` | Route untrusted text through a deterministic sanitizer (`tainted.sanitize_with(policy)?`) before `into_trusted_sink()?`. |

### Full `CanonicalErrorCategory` Table (`crates/hyperii-hcs/src/lib.rs`)

| Hex | Variant | Auto-Retry Safe (`is_auto_retry_safe`) | Meaning |
| :-: | :--- | :---: | :--- |
| `0x01` | `InvalidArgument` | No | Malformed parameters or schema validation failure |
| `0x02` | `Unauthenticated` | No | Missing or invalid session handshake / PoP |
| `0x03` | `PermissionDenied` | No | Capability scope, signature, holder, target, expiry, or CCBF failure |
| `0x04` | `HumanApprovalRequired` | No | Layer 5 HITL enclave approval missing or mismatched |
| `0x05` | `TaintPolicyViolation` | No | Layer 5 untrusted `Tainted<T>` barrier violation |
| `0x06` | `NotFound` | No | Requested entity/record does not exist |
| `0x07` | `ConflictAlreadyExists` | No | Resource conflict or FLIP parameter mismatch |
| `0x08` | `PreconditionFailed` | No | Stale FLIP zombie fencing token or version precondition failed |
| `0x09` | `BudgetOrQuotaExceeded` | No | `HCapTokenV3::max_cost_budget` or rate quota exceeded |
| `0x0A` | `DeadlineBudgetExpired` | No | Operation deadline exceeded |
| `0x0B` | `Cancelled` | No | Caller cancelled operation |
| `0x0C` | `UnavailableTransient` | **Yes (only if `is_flip_protected`)** | Transient upstream/node unavailability |
| `0x0D` | `ResidencyViolation` | No | Data residency / jurisdictional policy violation |
| `0x0E` | `VersionOrProfileMismatch` | No | Incompatible protocol version or security profile |
| `0x0F` | `OutcomeUnknown` | No | Ambiguous transport drop; resolve via FLIP receipt lookup |
| `0x10` | `InternalFault` | No | Unexpected internal server fault |

---

## 2. Security & Adversarial Test Patterns

Always include these 4 deterministic tests in any HyperII service:
1. **FLIP Retry-Storm Test:** Call `FlipGatekeeper::check_and_fence` twice with identical `(key, digest, fence)` → assert `ExecuteFirstTime` then `CoalesceInFlightLease`; call again with mutated digest → assert `RejectParameterMismatch`.
2. **Stolen `HCapTokenV3` Replay Test:** Mint token for `victim_hgei`, call `verify_authenticated_invocation` with `attacker_hgei` → assert `Err(...)` (`audience_hgei mismatch`).
3. **CCBF Kill-Switch Test:** Call `ccbf.insert_revoked(token.token_id)` → assert `verify_authenticated_invocation` fails immediately while unrelated sibling tokens still pass.
4. **Layer 5 Taint + TOCTOU Test:** Pass benign-looking text in `Tainted::new_untrusted` directly to `into_trusted_sink()` → assert `Err(CanonicalErrorCategory::TaintPolicyViolation)` (`0x05`). Sign `0x04` approval for `target = 10` and verify with `msg_id` for `target = 99` → assert `Err(CanonicalErrorCategory::HumanApprovalRequired)`.

Run built-in protocol verification anytime:
```bash
hyperii verify-vectors
hyperii certify
cargo fmt --all -- --check && cargo clippy --workspace --all-targets -- -D warnings && cargo test --workspace --release --locked
```

---

## 3. Production Operations, Docker GHCR & Windows Installer

- **Hardened Distroless Container:**
  ```bash
  docker pull ghcr.io/hyperii-protocol/hyperii-server:v3.1.0
  docker run --rm ghcr.io/hyperii-protocol/hyperii-server:v3.1.0 verify-vectors
  docker run --rm ghcr.io/hyperii-protocol/hyperii-server:v3.1.0 certify
  ```
- **Official Windows Smart Installer (`.exe`):**
  - URL: `https://github.com/hyperii-protocol/hyperii/releases/download/v3.1.0/HyperII-Setup-v3.1.0-win-x64.exe`
  - Manifest: `asInvoker`, `PerMonitorV2` DPI, `longPathAware`, `SegmentHeap`, reproducible GitHub Actions build with `.sha256` and SLSA attestation (`gh attestation verify HyperII-Setup-v3.1.0-win-x64.exe --owner hyperii-protocol`).
- **Safe Upgrades:** Run `cargo update -p hyperii` and `npm update @hyperii/client` (never overwrite customized workspaces with `init --force`).

---

## 4. Complete Unified CLI Parity Reference (`hyperii` & `npx @hyperii/client`)

| Flag | Values / Default |
| :--- | :--- |
| `--name <slug>` | Letters, digits, spaces, `-`, `_`, `.` (rejects `/`, `\`, `..`, special chars) |
| `--preset <preset>` | `web-app` *(default)* \| `api-service` \| `tool-cli` \| `ai-agent` |
| `--profile <profile>` | `standard` *(default)* \| `security-demo` |
| `--components <csv>` | `backend,client,demo-meta,frontend` (or `--no-backend`, `--no-client`, `--demo-meta`) |
| `--db` / `--storage` | `none` *(default)* \| `sqlite` \| `postgres` \| `mysql` \| `mongodb` \| `redis` |
| `--frontend <stack>` | `none` *(default)* \| `react-vite` \| `nextjs` \| `vue-vite` \| `nuxt3` \| `angular` \| `svelte-vite` |
| `--style <style>` | `tailwind` *(default)* \| `css` \| `css-modules` |
| `--lang <ts\|js>` | `ts` *(default)* \| `js` (`angular` auto-enforces `ts`) |
| `--dashboard` / `--no-dashboard` | Injects Obsidian Dynamic HyperII Dashboard (default on when `--frontend != none`) |
| `--with-agent-skill <tgt>` | `auto` *(default)* \| `agents` \| `claude` \| `cursor` \| `codex` \| `agy` \| `gemini` \| `windsurf` \| `copilot` \| `openclaw` \| `all` \| `none` |
| `-y`, `--yes` / `--dry-run` / `--force` | Non-interactive (auto on `CI=true` / non-TTY), zero-write preview, explicit overwrite |
| `skill install\|check\|print` | Offline skill management (`--target <tgt>`, `--dir <path>`, `--global`, `--dry-run`, `--force`) |
