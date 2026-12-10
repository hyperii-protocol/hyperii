## Summary

<!-- Briefly explain what this PR changes and why. -->

- **Linked Issue / RFC:** Closes #
- **Affected Areas:**
  - [ ] Rust Core / Workspace (`crates/*`)
  - [ ] Browser WASM & TypeScript SDK (`packages/client`)
  - [ ] CLI & Universal Starter Template (`crates/hyperii-cli`, `packages/client/templates`)
  - [ ] Polyglot C-ABI / FFI (`crates/hyperii-ffi`, `sdks/*`)
  - [ ] Documentation Portal (`docs-site/`, `README.md`)
  - [ ] CI / Supply Chain / Governance (`.github/`, root governance docs)

## Change Type

- [ ] Bug fix (`fix:`)
- [ ] Feature / enhancement (`feat:`)
- [ ] Performance optimization (`perf:`)
- [ ] Documentation / governance (`docs:`)
- [ ] Security hardening (`security:`)
- [ ] Maintenance / dependencies (`chore:`)

## Wire & SemVer Compatibility

- [ ] No breaking changes to `3.x` wire headers (`HES-Aligned v3`, `16 B` HNX Short Header, `32 B` `HgeiV3`), error codes (`0x04`/`0x05`), or C-ABI v3
- [ ] If wire/contract semantics changed, matching ADR and Golden Conformance Test Vectors (`TV-1..TV-4`) are updated

## Mandatory Verification Checklist

- [ ] `cargo fmt --all -- --check` passes
- [ ] `cargo clippy --workspace --all-targets --all-features -- -D warnings` passes
- [ ] `cargo test --workspace --release --locked` passes (0 failed, 0 ignored)
- [ ] `RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps --all-features --locked` passes
- [ ] `#![forbid(unsafe_code)]` preserved across all protocol crates (`unsafe` confined strictly to `hyperii-ffi` / `hyperii-wasm` glue)
- [ ] `@hyperii/client` build + Vitest tests (including Rust <-> npm universal template parity) pass (if applicable)
- [ ] `docs-site` Astro Starlight `npm run build` passes with 0 broken links (if applicable)
- [ ] `CHANGELOG.md` updated under `[Unreleased]` for user-visible changes
- [ ] Commits follow Conventional Commits and include DCO 1.1 `Signed-off-by` trailer (`git commit -s`)
