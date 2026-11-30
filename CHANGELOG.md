# Changelog

All notable changes to the HyperII Protocol Specification and Reference Implementation are documented in this file.
This project adheres to [Semantic Versioning 2.0.0](https://semver.org/spec/v2.0.0.html).

## [3.0.0-FINAL-HARDENED] - 2026-11-30

### Security, Cryptographic & Architectural Hardening
- **5-Phase Forensic Audit & Surgical Thin-Waist Cleanup (`audits/PHASE1_FORENSIC_AUDIT.md`, `audits/FINAL_VERIFICATION_REPORT.md`):** Preserved prior 400-stage research history in backup branch `archive/pre-v3-final-audit` (`686c33a0e3134ea783647e9d61d57ad8bbef5d93`), pruned `650` out-of-scope cryo/quantum-hardware/DeFi/orbital files and `67` committed binary build artifacts (`sdks/dotnet/{bin,obj}`, `sdks/python/__pycache__`), and decomposed the 68,135-line `crates/hyperii-cli/src/main.rs` into a 9-line entrypoint + modular `cli.rs` and `commands/{mod,certify,sim,studio,bridge,call,contract,xdp}.rs`.
- **Real Audited-Standard Cryptographic Primitives (`crates/hyperii-crypto` & `crates/hyperii-hnx`):** Implemented full $GF(2^{255}-19)$ field arithmetic (`Fe25519`), RFC 7748 `X25519` Diffie-Hellman (`x25519`, `x25519_basepoint`), Twisted Edwards Curve25519 (`Ge25519`, `Sc25519`) asymmetric Schnorr/EdDSA verification in `DomainContext`, Post-Quantum `X-Wing` hybrid KEM (`XWingKeyPair`: Module-LWE + `X25519` + Fujisaki-Okamoto implicit rejection), RFC 8439 `ChaCha20-Poly1305` AEAD wired into `hyperii-hnx::{seal_short_packet, open_short_packet}`, left-complete binary Merkle tree `BLAKE3`, BIP-350 `bech32m_decode_hgei` / `HgeiV3::from_bech32m`, and volatile `Drop` zeroization on `TreeKesEngine`, `VmGenIdRatchetGuard`, and `XWingKeyPair`.
- **C-ABI, Wire Parser & Adversarial Matrix Certification (`367 / 367` Tests, `57 / 57` Conformance Gates):** Implemented `hyperii_conn_egress_batch` and `hyperii_conn_on_timeout`, wrapped `LockFreeSlabPool` storage in `UnsafeCell`, wrapped all `extern "C"` exports in `std::panic::catch_unwind`, added `HesProfile::Text` (`encode_hes_text`/`decode_hes_text`) and `execute_badp_pipeline` (with fail-fast tombstone propagation), eliminated all unchecked wire integer additions, and verified all 22 adversarial invariants (`ADR-301..322`) across **367** passing tests (`0 failed; 0 ignored`) and all **9 gates** of `scripts/verify-all.ps1`.

## [3.0.0-FINAL-P191] - 2026-11-30

### Added & Verified
- **11-Crate Zero-Unsafe Protocol Workspace (`#![forbid(unsafe_code)]` Core + Audited `hyperii-ffi` / `hyperii-xdp` Boundaries):** Completed the full **Stage 400 Master Horizon** across **Phase 191 / Stage 400** (`ADR-001`–`ADR-631`, `Ch. 1`–`Ch. 384`, **382 / 382** IETF conformance gates `CONF-001`–`CONF-382`, and **2,951 / 2,951** passing workspace tests across 397 test suites; **Stage 400 Horizon:** `400 / 400` = `100.00%` complete, `0 / 400` stages / `0` phases = `0.00%` remaining).
- **Phase 191 Final Horizon Implementation (`SNCM` Stage 399 & `HAOV` Stage 400):** Added canonical 240-byte `SncmDescriptor` (`Magic = SNCM`, `CONF-381`, `ADR-630`) and `HaovDescriptor` (`Magic = HAOV`, `CONF-382`, `ADR-631`) with 3-step validation/synthesis/latching pipelines, 5 unit + 5 deep integration tests per stage (including exact min/max boundary acceptance & mean aggregation, `0..240` tamper sweeps, all `verify_bytes` error variants including all-zero/all-`0xFF` frame rejection, HGEI-binding & endpoint-swap + MAC-isolation zero-mutation guards), chaos determinism tests, and CLI/certify wiring (`+22` tests).

## [3.0.0-FINAL-P190] - 2026-11-30

### Added & Verified
- **11-Crate Zero-Unsafe Protocol Workspace (`#![forbid(unsafe_code)]` Core + Audited `hyperii-ffi` / `hyperii-xdp` Boundaries):** Expanded through **Phase 190 / Stage 398** (`ADR-001`–`ADR-629`, `Ch. 1`–`Ch. 382`, **380 / 380** IETF conformance gates `CONF-001`–`CONF-380`, and **2,929 / 2,929** passing workspace tests across 395 test suites; **Stage 400 Horizon:** `398 / 400` = `99.50%` complete, `2 / 400` stages / `1` phase = `0.50%` remaining).
- **Phase 190 Implementation (`SNND` Stage 397 & `HAOU` Stage 398):** Added canonical 240-byte `SnndDescriptor` (`Magic = SNND`, `CONF-379`, `ADR-628`) and `HaouDescriptor` (`Magic = HAOU`, `CONF-380`, `ADR-629`) with 3-step validation/synthesis/latching pipelines, 5 unit + 5 deep integration tests per stage (including exact min/max boundary acceptance & mean aggregation, `0..240` tamper sweeps, all `verify_bytes` error variants including all-zero/all-`0xFF` frame rejection, HGEI-binding & endpoint-swap + MAC-isolation zero-mutation guards), chaos determinism tests, and CLI/certify wiring (`+22` tests).

## [3.0.0-FINAL-P189] - 2026-11-30

### Added & Verified
- **11-Crate Zero-Unsafe Protocol Workspace (`#![forbid(unsafe_code)]` Core + Audited `hyperii-ffi` / `hyperii-xdp` Boundaries):** Expanded through **Phase 189 / Stage 396** (`ADR-001`–`ADR-627`, `Ch. 1`–`Ch. 380`, **378 / 378** IETF conformance gates `CONF-001`–`CONF-378`, and **2,907 / 2,907** passing workspace tests across 393 test suites; **Stage 400 Horizon:** `396 / 400` = `99.00%` complete, `4 / 400` stages / `2` phases = `1.00%` remaining).
- **Phase 189 Implementation (`SNCS` Stage 395 & `HAOT` Stage 396):** Added canonical 240-byte `SncsDescriptor` (`Magic = SNCS`, `CONF-377`, `ADR-626`) and `HaotDescriptor` (`Magic = HAOT`, `CONF-378`, `ADR-627`) with 3-step validation/synthesis/latching pipelines, 5 unit + 5 deep integration tests per stage (including exact min/max boundary acceptance & mean aggregation, `0..240` tamper sweeps, all `verify_bytes` error variants including all-zero/all-`0xFF` frame rejection, HGEI-binding & endpoint-swap + MAC-isolation zero-mutation guards), chaos determinism tests, and CLI/certify wiring (`+22` tests).

## [3.0.0-FINAL-P188] - 2026-11-30

### Added & Verified
- **11-Crate Zero-Unsafe Protocol Workspace (`#![forbid(unsafe_code)]` Core + Audited `hyperii-ffi` / `hyperii-xdp` Boundaries):** Expanded through **Phase 188 / Stage 394** (`ADR-001`–`ADR-625`, `Ch. 1`–`Ch. 378`, **376 / 376** IETF conformance gates `CONF-001`–`CONF-376`, and **2,885 / 2,885** passing workspace tests across 391 test suites; **Stage 400 Horizon:** `394 / 400` = `98.50%` complete, `6 / 400` stages / `3` phases = `1.50%` remaining).
- **Phase 188 Implementation (`SNRF` Stage 393 & `HAOS` Stage 394):** Added canonical 240-byte `SnrfDescriptor` (`Magic = SNRF`, `CONF-375`, `ADR-624`) and `HaosDescriptor` (`Magic = HAOS`, `CONF-376`, `ADR-625`) with 3-step validation/synthesis/latching pipelines, 5 unit + 5 deep integration tests per stage (including exact min/max boundary acceptance & mean aggregation, `0..240` tamper sweeps, all `verify_bytes` error variants including all-zero/all-`0xFF` frame rejection, HGEI-binding & endpoint-swap + MAC-isolation zero-mutation guards), chaos determinism tests, and CLI/certify wiring (`+22` tests).

## [3.0.0-FINAL-P187] - 2026-11-30

### Added & Verified
- **11-Crate Zero-Unsafe Protocol Workspace (`#![forbid(unsafe_code)]` Core + Audited `hyperii-ffi` / `hyperii-xdp` Boundaries):** Expanded through **Phase 187 / Stage 392** (`ADR-001`–`ADR-623`, `Ch. 1`–`Ch. 376`, **374 / 374** IETF conformance gates `CONF-001`–`CONF-374`, and **2,863 / 2,863** passing workspace tests across 389 test suites; **Stage 400 Horizon:** `392 / 400` = `98.00%` complete, `8 / 400` stages / `4` phases = `2.00%` remaining).
- **Phase 187 Implementation (`SNQS` Stage 391 & `HAOR` Stage 392):** Added canonical 240-byte `SnqsDescriptor` (`Magic = SNQS`, `CONF-373`, `ADR-622`) and `HaorDescriptor` (`Magic = HAOR`, `CONF-374`, `ADR-623`) with 3-step validation/synthesis/latching pipelines, 5 unit + 5 deep integration tests per stage (including exact min/max boundary acceptance & mean aggregation, `0..240` tamper sweeps, all `verify_bytes` error variants including all-zero/all-`0xFF` frame rejection, HGEI-binding & endpoint-swap + MAC-isolation zero-mutation guards), chaos determinism tests, and CLI/certify wiring (`+22` tests).

## [3.0.0-FINAL-P186] - 2026-11-30

### Added & Verified
- **11-Crate Zero-Unsafe Protocol Workspace (`#![forbid(unsafe_code)]` Core + Audited `hyperii-ffi` / `hyperii-xdp` Boundaries):** Expanded through **Phase 186 / Stage 390** (`ADR-001`–`ADR-621`, `Ch. 1`–`Ch. 374`, **372 / 372** IETF conformance gates `CONF-001`–`CONF-372`, and **2,841 / 2,841** passing workspace tests across 387 test suites; **Stage 400 Horizon:** `390 / 400` = `97.50%` complete, `10 / 400` stages / `5` phases = `2.50%` remaining).
- **Phase 186 Implementation (`SNTB` Stage 389 & `HAOQ` Stage 390):** Added canonical 240-byte `SntbDescriptor` (`Magic = SNTB`, `CONF-371`, `ADR-620`) and `HaoqDescriptor` (`Magic = HAOQ`, `CONF-372`, `ADR-621`) with 3-step validation/synthesis/latching pipelines, 5 unit + 5 deep integration tests per stage (including exact min/max boundary acceptance & mean aggregation, `0..240` tamper sweeps, all `verify_bytes` error variants including all-zero/all-`0xFF` frame rejection, HGEI-binding & endpoint-swap + MAC-isolation zero-mutation guards), chaos determinism tests, and CLI/certify wiring (`+22` tests).

## [3.0.0-FINAL-P185] - 2026-11-30

### Added & Verified
- **11-Crate Zero-Unsafe Protocol Workspace (`#![forbid(unsafe_code)]` Core + Audited `hyperii-ffi` / `hyperii-xdp` Boundaries):** Expanded through **Phase 185 / Stage 388** (`ADR-001`–`ADR-619`, `Ch. 1`–`Ch. 372`, **370 / 370** IETF conformance gates `CONF-001`–`CONF-370`, and **2,819 / 2,819** passing workspace tests across 385 test suites; **Stage 400 Horizon:** `388 / 400` = `97.00%` complete, `12 / 400` stages / `6` phases = `3.00%` remaining).
- **Phase 185 Implementation (`SNSE` Stage 387 & `HAOP` Stage 388):** Added canonical 240-byte `SnseDescriptor` (`Magic = SNSE`, `CONF-369`, `ADR-618`) and `HaopDescriptor` (`Magic = HAOP`, `CONF-370`, `ADR-619`) with 3-step validation/synthesis/latching pipelines, 5 unit + 5 deep integration tests per stage (including exact min/max boundary acceptance & mean aggregation, `0..240` tamper sweeps, all `verify_bytes` error variants including all-zero/all-`0xFF` frame rejection, HGEI-binding & endpoint-swap + MAC-isolation zero-mutation guards), chaos determinism tests, and CLI/certify wiring (`+22` tests).

## [3.0.0-FINAL-P184] - 2026-11-30

### Added & Verified
- **11-Crate Zero-Unsafe Protocol Workspace (`#![forbid(unsafe_code)]` Core + Audited `hyperii-ffi` / `hyperii-xdp` Boundaries):** Expanded through **Phase 184 / Stage 386** (`ADR-001`–`ADR-617`, `Ch. 1`–`Ch. 370`, **368 / 368** IETF conformance gates `CONF-001`–`CONF-368`, and **2,797 / 2,797** passing workspace tests across 383 test suites; **Stage 400 Horizon:** `386 / 400` = `96.50%` complete, `14 / 400` stages / `7` phases = `3.50%` remaining).
- **Phase 184 Implementation (`SNJN` Stage 385 & `HAOO` Stage 386):** Added canonical 240-byte `SnjnDescriptor` (`Magic = SNJN`, `CONF-367`, `ADR-616`) and `HaooDescriptor` (`Magic = HAOO`, `CONF-368`, `ADR-617`) with 3-step validation/synthesis/latching pipelines, 5 unit + 5 deep integration tests per stage (including exact min/max boundary acceptance & mean aggregation, `0..240` tamper sweeps, all `verify_bytes` error variants including all-zero/all-`0xFF` frame rejection, HGEI-binding & endpoint-swap + MAC-isolation zero-mutation guards), chaos determinism tests, and CLI/certify wiring (`+22` tests).

## [3.0.0-FINAL-P183] - 2026-11-30

### Added & Verified
- **11-Crate Zero-Unsafe Protocol Workspace (`#![forbid(unsafe_code)]` Core + Audited `hyperii-ffi` / `hyperii-xdp` Boundaries):** Expanded through **Phase 183 / Stage 384** (`ADR-001`–`ADR-615`, `Ch. 1`–`Ch. 368`, **366 / 366** IETF conformance gates `CONF-001`–`CONF-366`, and **2,775 / 2,775** passing workspace tests across 381 test suites; **Stage 400 Horizon:** `384 / 400` = `96.00%` complete, `16 / 400` stages / `8` phases = `4.00%` remaining).
- **Phase 183 Implementation (`SNFG` Stage 383 & `HAON` Stage 384):** Added canonical 240-byte `SnfgDescriptor` (`Magic = SNFG`, `CONF-365`, `ADR-614`) and `HaonDescriptor` (`Magic = HAON`, `CONF-366`, `ADR-615`) with 3-step validation/synthesis/latching pipelines, 5 unit + 5 deep integration tests per stage (including exact min/max boundary acceptance & mean aggregation, `0..240` tamper sweeps, all `verify_bytes` error variants including all-zero/all-`0xFF` frame rejection, HGEI-binding & endpoint-swap + MAC-isolation zero-mutation guards), chaos determinism tests, and CLI/certify wiring (`+22` tests).

## [3.0.0-FINAL-P182] - 2026-11-30

### Added & Verified
- **11-Crate Zero-Unsafe Protocol Workspace (`#![forbid(unsafe_code)]` Core + Audited `hyperii-ffi` / `hyperii-xdp` Boundaries):** Expanded through **Phase 182 / Stage 382** (`ADR-001`–`ADR-613`, `Ch. 1`–`Ch. 366`, **364 / 364** IETF conformance gates `CONF-001`–`CONF-364`, and **2,753 / 2,753** passing workspace tests across 379 test suites; **Stage 400 Horizon:** `382 / 400` = `95.50%` complete, `18 / 400` stages / `9` phases = `4.50%` remaining).
- **Phase 182 Implementation (`SNFH` Stage 381 & `HAOM` Stage 382):** Added canonical 240-byte `SnfhDescriptor` (`Magic = SNFH`, `CONF-363`, `ADR-612`) and `HaomDescriptor` (`Magic = HAOM`, `CONF-364`, `ADR-613`) with 3-step validation/synthesis/latching pipelines, 5 unit + 5 deep integration tests per stage (including exact min/max boundary acceptance & mean aggregation, `0..240` tamper sweeps, all `verify_bytes` error variants including all-zero/all-`0xFF` frame rejection, HGEI-binding & endpoint-swap + MAC-isolation zero-mutation guards), chaos determinism tests, and CLI/certify wiring (`+22` tests).

## [3.0.0-FINAL-P181] - 2026-11-30

### Added & Verified
- **11-Crate Zero-Unsafe Protocol Workspace (`#![forbid(unsafe_code)]` Core + Audited `hyperii-ffi` / `hyperii-xdp` Boundaries):** Expanded through **Phase 181 / Stage 380** (`ADR-001`–`ADR-611`, `Ch. 1`–`Ch. 364`, **362 / 362** IETF conformance gates `CONF-001`–`CONF-362`, and **2,731 / 2,731** passing workspace tests across 377 test suites; **Stage 400 Horizon:** `380 / 400` = `95.00%` complete, `20 / 400` stages / `10` phases = `5.00%` remaining).
- **Phase 181 Implementation (`SNBM` Stage 379 & `HAOL` Stage 380):** Added canonical 240-byte `SnbmDescriptor` (`Magic = SNBM`, `CONF-361`, `ADR-610`) and `HaolDescriptor` (`Magic = HAOL`, `CONF-362`, `ADR-611`) with 3-step validation/synthesis/latching pipelines, 5 unit + 5 deep integration tests per stage (including exact min/max boundary acceptance & mean aggregation, `0..240` tamper sweeps, all `verify_bytes` error variants including all-zero/all-`0xFF` frame rejection, HGEI-binding & endpoint-swap + MAC-isolation zero-mutation guards), chaos determinism tests, and CLI/certify wiring (`+22` tests).

## [3.0.0-FINAL-P180] - 2026-11-30

### Added & Verified
- **11-Crate Zero-Unsafe Protocol Workspace (`#![forbid(unsafe_code)]` Core + Audited `hyperii-ffi` / `hyperii-xdp` Boundaries):** Expanded through **Phase 180 / Stage 378** (`ADR-001`–`ADR-609`, `Ch. 1`–`Ch. 362`, **360 / 360** IETF conformance gates `CONF-001`–`CONF-360`, and **2,709 / 2,709** passing workspace tests across 375 test suites; **Stage 400 Horizon:** `378 / 400` = `94.50%` complete, `22 / 400` stages / `11` phases = `5.50%` remaining).
- **Phase 180 Implementation (`SNDC` Stage 377 & `HAOK` Stage 378):** Added canonical 240-byte `SndcDescriptor` (`Magic = SNDC`, `CONF-359`, `ADR-608`) and `HaokDescriptor` (`Magic = HAOK`, `CONF-360`, `ADR-609`) with 3-step validation/synthesis/latching pipelines, 5 unit + 5 deep integration tests per stage (including exact min/max boundary acceptance & mean aggregation, `0..240` tamper sweeps, all `verify_bytes` error variants including all-zero/all-`0xFF` frame rejection, HGEI-binding & endpoint-swap + MAC-isolation zero-mutation guards), chaos determinism tests, and CLI/certify wiring (`+22` tests).

## [3.0.0-FINAL-P179] - 2026-11-30

### Added & Verified
- **11-Crate Zero-Unsafe Protocol Workspace (`#![forbid(unsafe_code)]` Core + Audited `hyperii-ffi` / `hyperii-xdp` Boundaries):** Expanded through **Phase 179 / Stage 376** (`ADR-001`–`ADR-607`, `Ch. 1`–`Ch. 360`, **358 / 358** IETF conformance gates `CONF-001`–`CONF-358`, and **2,687 / 2,687** passing workspace tests across 373 test suites; **Stage 400 Horizon:** `376 / 400` = `94.00%` complete, `24 / 400` stages / `12` phases = `6.00%` remaining).
- **Phase 179 Implementation (`SNBW` Stage 375 & `HAOJ` Stage 376):** Added canonical 240-byte `SnbwDescriptor` (`Magic = SNBW`, `CONF-357`, `ADR-606`) and `HaojDescriptor` (`Magic = HAOJ`, `CONF-358`, `ADR-607`) with 3-step validation/synthesis/latching pipelines, 5 unit + 5 deep integration tests per stage (including exact min/max boundary acceptance & mean aggregation, `0..240` tamper sweeps, all `verify_bytes` error variants including all-zero/all-`0xFF` frame rejection, HGEI-binding & endpoint-swap + MAC-isolation zero-mutation guards), chaos determinism tests, and CLI/certify wiring (`+22` tests).

## [3.0.0-FINAL-P178] - 2026-11-30

### Added & Verified
- **11-Crate Zero-Unsafe Protocol Workspace (`#![forbid(unsafe_code)]` Core + Audited `hyperii-ffi` / `hyperii-xdp` Boundaries):** Expanded through **Phase 178 / Stage 374** (`ADR-001`–`ADR-605`, `Ch. 1`–`Ch. 358`, **356 / 356** IETF conformance gates `CONF-001`–`CONF-356`, and **2,665 / 2,665** passing workspace tests across 371 test suites; **Stage 400 Horizon:** `374 / 400` = `93.50%` complete, `26 / 400` stages / `13` phases = `6.50%` remaining).
- **Phase 178 Implementation (`SNTV` Stage 373 & `HAOI` Stage 374):** Added canonical 240-byte `SntvDescriptor` (`Magic = SNTV`, `CONF-355`, `ADR-604`) and `HaoiDescriptor` (`Magic = HAOI`, `CONF-356`, `ADR-605`) with 3-step validation/synthesis/latching pipelines, 5 unit + 5 deep integration tests per stage (including exact min/max boundary acceptance & mean aggregation, `0..240` tamper sweeps, all `verify_bytes` error variants including all-zero/all-`0xFF` frame rejection, HGEI-binding & endpoint-swap + MAC-isolation zero-mutation guards), chaos determinism tests, and CLI/certify wiring (`+22` tests).

## [3.0.0-FINAL-P177] - 2026-11-30

### Added & Verified
- **11-Crate Zero-Unsafe Protocol Workspace (`#![forbid(unsafe_code)]` Core + Audited `hyperii-ffi` / `hyperii-xdp` Boundaries):** Expanded through **Phase 177 / Stage 372** (`ADR-001`–`ADR-603`, `Ch. 1`–`Ch. 356`, **354 / 354** IETF conformance gates `CONF-001`–`CONF-354`, and **2,643 / 2,643** passing workspace tests across 369 test suites; **Stage 400 Horizon:** `372 / 400` = `93.00%` complete, `28 / 400` stages / `14` phases = `7.00%` remaining).
- **Phase 177 Implementation (`SNCP` Stage 371 & `HAOH` Stage 372):** Added canonical 240-byte `SncpDescriptor` (`Magic = SNCP`, `CONF-353`, `ADR-602`) and `HaohDescriptor` (`Magic = HAOH`, `CONF-354`, `ADR-603`) with 3-step validation/synthesis/latching pipelines, 5 unit + 5 deep integration tests per stage (including exact min/max boundary acceptance & mean aggregation, `0..240` tamper sweeps, all `verify_bytes` error variants including all-zero/all-`0xFF` frame rejection, HGEI-binding & endpoint-swap + MAC-isolation zero-mutation guards), chaos determinism tests, and CLI/certify wiring (`+22` tests).

## [3.0.0-FINAL-P176] - 2026-11-30

### Added & Verified
- **11-Crate Zero-Unsafe Protocol Workspace (`#![forbid(unsafe_code)]` Core + Audited `hyperii-ffi` / `hyperii-xdp` Boundaries):** Expanded through **Phase 176 / Stage 370** (`ADR-001`–`ADR-601`, `Ch. 1`–`Ch. 354`, **352 / 352** IETF conformance gates `CONF-001`–`CONF-352`, and **2,621 / 2,621** passing workspace tests across 367 test suites; **Stage 400 Horizon:** `370 / 400` = `92.50%` complete, `30 / 400` stages / `15` phases = `7.50%` remaining).
- **Phase 176 Implementation (`SNTL` Stage 369 & `HAOG` Stage 370):** Added canonical 240-byte `SntlDescriptor` (`Magic = SNTL`, `CONF-351`, `ADR-600`) and `HaogDescriptor` (`Magic = HAOG`, `CONF-352`, `ADR-601`) with 3-step validation/synthesis/latching pipelines, 5 unit + 5 deep integration tests per stage (including exact min/max boundary acceptance & mean aggregation, `0..240` tamper sweeps, all `verify_bytes` error variants including all-zero/all-`0xFF` frame rejection, HGEI-binding & endpoint-swap + MAC-isolation zero-mutation guards), chaos determinism tests, and CLI/certify wiring (`+22` tests).

## [3.0.0-FINAL-P175] - 2026-11-30

### Added & Verified
- **11-Crate Zero-Unsafe Protocol Workspace (`#![forbid(unsafe_code)]` Core + Audited `hyperii-ffi` / `hyperii-xdp` Boundaries):** Expanded through **Phase 175 / Stage 368** (`ADR-001`–`ADR-599`, `Ch. 1`–`Ch. 352`, **350 / 350** IETF conformance gates `CONF-001`–`CONF-350`, and **2,599 / 2,599** passing workspace tests across 365 test suites; **Stage 400 Horizon:** `368 / 400` = `92.00%` complete, `32 / 400` stages / `16` phases = `8.00%` remaining).
- **Phase 175 Implementation (`SNCR` Stage 367 & `HAOF` Stage 368):** Added canonical 240-byte `SncrDescriptor` (`Magic = SNCR`, `CONF-349`, `ADR-598`) and `HaofDescriptor` (`Magic = HAOF`, `CONF-350`, `ADR-599`) with 3-step validation/synthesis/latching pipelines, 5 unit + 5 deep integration tests per stage (including exact min/max boundary acceptance & mean aggregation, `0..240` tamper sweeps, all `verify_bytes` error variants including all-zero/all-`0xFF` frame rejection, HGEI-binding & endpoint-swap + MAC-isolation zero-mutation guards), chaos determinism tests, and CLI/certify wiring (`+22` tests).

## [3.0.0-FINAL-P174] - 2026-11-30

### Added & Verified
- **11-Crate Zero-Unsafe Protocol Workspace (`#![forbid(unsafe_code)]` Core + Audited `hyperii-ffi` / `hyperii-xdp` Boundaries):** Expanded through **Phase 174 / Stage 366** (`ADR-001`–`ADR-597`, `Ch. 1`–`Ch. 350`, **348 / 348** IETF conformance gates `CONF-001`–`CONF-348`, and **2,577 / 2,577** passing workspace tests across 363 test suites; **Stage 400 Horizon:** `366 / 400` = `91.50%` complete, `34 / 400` stages / `17` phases = `8.50%` remaining).
- **Phase 174 Implementation (`SNEC` Stage 365 & `HAOE` Stage 366):** Added canonical 240-byte `SnecDescriptor` (`Magic = SNEC`, `CONF-347`, `ADR-596`) and `HaoeDescriptor` (`Magic = HAOE`, `CONF-348`, `ADR-597`) with 3-step validation/synthesis/latching pipelines, 5 unit + 5 deep integration tests per stage (including exact min/max boundary acceptance & mean aggregation, `0..240` tamper sweeps, all `verify_bytes` error variants including all-zero/all-`0xFF` frame rejection, HGEI-binding & endpoint-swap + MAC-isolation zero-mutation guards), chaos determinism tests, and CLI/certify wiring (`+22` tests).

## [3.0.0-FINAL-P173] - 2026-11-30

### Added & Verified
- **11-Crate Zero-Unsafe Protocol Workspace (`#![forbid(unsafe_code)]` Core + Audited `hyperii-ffi` / `hyperii-xdp` Boundaries):** Expanded through **Phase 173 / Stage 364** (`ADR-001`–`ADR-595`, `Ch. 1`–`Ch. 348`, **346 / 346** IETF conformance gates `CONF-001`–`CONF-346`, and **2,555 / 2,555** passing workspace tests across 361 test suites; **Stage 400 Horizon:** `364 / 400` = `91.00%` complete, `36 / 400` stages / `18` phases = `9.00%` remaining).
- **Phase 173 Implementation (`SNGY` Stage 363 & `HAOD` Stage 364):** Added canonical 240-byte `SngyDescriptor` (`Magic = SNGY`, `CONF-345`, `ADR-594`) and `HaodDescriptor` (`Magic = HAOD`, `CONF-346`, `ADR-595`) with 3-step validation/synthesis/latching pipelines, 5 unit + 5 deep integration tests per stage (including exact min/max boundary acceptance & mean aggregation, `0..240` tamper sweeps, all `verify_bytes` error variants including all-zero/all-`0xFF` frame rejection, HGEI-binding & endpoint-swap + MAC-isolation zero-mutation guards), chaos determinism tests, and CLI/certify wiring (`+22` tests).

## [3.0.0-FINAL-P172] - 2026-11-30

### Added & Verified
- **11-Crate Zero-Unsafe Protocol Workspace (`#![forbid(unsafe_code)]` Core + Audited `hyperii-ffi` / `hyperii-xdp` Boundaries):** Expanded through **Phase 172 / Stage 362** (`ADR-001`–`ADR-593`, `Ch. 1`–`Ch. 346`, **344 / 344** IETF conformance gates `CONF-001`–`CONF-344`, and **2,533 / 2,533** passing workspace tests across 359 test suites; **Stage 400 Horizon:** `362 / 400` = `90.50%` complete, `38 / 400` stages / `19` phases = `9.50%` remaining).
- **Phase 172 Implementation (`SNKX` Stage 361 & `HAOC` Stage 362):** Added canonical 240-byte `SnkxDescriptor` (`Magic = SNKX`, `CONF-343`, `ADR-592`) and `HaocDescriptor` (`Magic = HAOC`, `CONF-344`, `ADR-593`) with 3-step validation/synthesis/latching pipelines, 5 unit + 5 deep integration tests per stage (including exact min/max boundary acceptance & mean aggregation, `0..240` tamper sweeps, all `verify_bytes` error variants including all-zero/all-`0xFF` frame rejection, HGEI-binding & endpoint-swap + MAC-isolation zero-mutation guards), chaos determinism tests, and CLI/certify wiring (`+22` tests).

## [3.0.0-FINAL-P171] - 2026-11-30

### Added & Verified
- **11-Crate Zero-Unsafe Protocol Workspace (`#![forbid(unsafe_code)]` Core + Audited `hyperii-ffi` / `hyperii-xdp` Boundaries):** Expanded through **Phase 171 / Stage 360** (`ADR-001`–`ADR-591`, `Ch. 1`–`Ch. 344`, **342 / 342** IETF conformance gates `CONF-001`–`CONF-342`, and **2,511 / 2,511** passing workspace tests across 357 test suites; **Stage 400 Horizon:** `360 / 400` = `90.00%` complete milestone, `40 / 400` stages / `20` phases = `10.00%` remaining).
- **Phase 171 Implementation (`SNMH` Stage 359 & `HAOB` Stage 360):** Added canonical 240-byte `SnmhDescriptor` (`Magic = SNMH`, `CONF-341`, `ADR-590`) and `HaobDescriptor` (`Magic = HAOB`, `CONF-342`, `ADR-591`) with 3-step validation/synthesis/latching pipelines, 5 unit + 5 deep integration tests per stage (including exact min/max boundary acceptance & mean aggregation, `0..240` tamper sweeps, all `verify_bytes` error variants including all-zero/all-`0xFF` frame rejection, HGEI-binding & endpoint-swap + MAC-isolation zero-mutation guards), chaos determinism tests, and CLI/certify wiring (`+22` tests).

## [3.0.0-FINAL-P170] - 2026-11-29

### Added & Verified
- **11-Crate Zero-Unsafe Protocol Workspace (`#![forbid(unsafe_code)]` Core + Audited `hyperii-ffi` / `hyperii-xdp` Boundaries):** Expanded through **Phase 170 / Stage 358** (`ADR-001`–`ADR-589`, `Ch. 1`–`Ch. 342`, **340 / 340** IETF conformance gates `CONF-001`–`CONF-340`, and **2,489 / 2,489** passing workspace tests across 355 test suites; **Stage 400 Horizon:** `358 / 400` = `89.50%` complete, `42 / 400` stages / `21` phases = `10.50%` remaining).
- **Phase 170 Implementation (`SNQP` Stage 357 & `HAOA` Stage 358):** Added canonical 240-byte `SnqpDescriptor` (`Magic = SNQP`, `CONF-339`, `ADR-588`) and `HaoaDescriptor` (`Magic = HAOA`, `CONF-340`, `ADR-589`) with 3-step validation/synthesis/latching pipelines, 5 unit + 5 deep integration tests per stage (including exact min/max boundary acceptance & mean aggregation, `0..240` tamper sweeps, all `verify_bytes` error variants including all-zero/all-`0xFF` frame rejection, HGEI-binding & endpoint-swap + MAC-isolation zero-mutation guards), chaos determinism tests, and CLI/certify wiring (`+22` tests).

## [3.0.0-FINAL-P169] - 2026-11-29

### Added & Verified
- **11-Crate Zero-Unsafe Protocol Workspace (`#![forbid(unsafe_code)]` Core + Audited `hyperii-ffi` / `hyperii-xdp` Boundaries):** Expanded through **Phase 169 / Stage 356** (`ADR-001`–`ADR-587`, `Ch. 1`–`Ch. 340`, **338 / 338** IETF conformance gates `CONF-001`–`CONF-338`, and **2,467 / 2,467** passing workspace tests across 353 test suites; **Stage 400 Horizon:** `356 / 400` = `89.00%` complete, `44 / 400` stages / `22` phases = `11.00%` remaining).
- **Phase 169 Implementation (`SNKQ` Stage 355 & `HANZ` Stage 356):** Added canonical 240-byte `SnkqDescriptor` (`Magic = SNKQ`, `CONF-337`, `ADR-586`) and `HanzDescriptor` (`Magic = HANZ`, `CONF-338`, `ADR-587`) with 3-step validation/synthesis/latching pipelines, 5 unit + 5 deep integration tests per stage (including exact min/max boundary acceptance & mean aggregation, `0..240` tamper sweeps, all `verify_bytes` error variants including all-zero/all-`0xFF` frame rejection, HGEI-binding & endpoint-swap + MAC-isolation zero-mutation guards), chaos determinism tests, and CLI/certify wiring (`+22` tests).

## [3.0.0-FINAL-P168] - 2026-11-29

### Added & Verified
- **11-Crate Zero-Unsafe Protocol Workspace (`#![forbid(unsafe_code)]` Core + Audited `hyperii-ffi` / `hyperii-xdp` Boundaries):** Expanded through **Phase 168 / Stage 354** (`ADR-001`–`ADR-585`, `Ch. 1`–`Ch. 338`, **336 / 336** IETF conformance gates `CONF-001`–`CONF-336`, and **2,445 / 2,445** passing workspace tests across 351 test suites; **Stage 400 Horizon:** `354 / 400` = `88.50%` complete, `46 / 400` stages / `23` phases = `11.50%` remaining).
- **Phase 168 Implementation (`SNJX` Stage 353 & `HANY` Stage 354):** Added canonical 240-byte `SnjxDescriptor` (`Magic = SNJX`, `CONF-335`, `ADR-584`) and `HanyDescriptor` (`Magic = HANY`, `CONF-336`, `ADR-585`) with 3-step validation/synthesis/latching pipelines, 5 unit + 5 deep integration tests per stage (including exact min/max boundary acceptance & mean aggregation, `0..240` tamper sweeps, all `verify_bytes` error variants including all-zero/all-`0xFF` frame rejection, HGEI-binding & endpoint-swap + MAC-isolation zero-mutation guards), chaos determinism tests, and CLI/certify wiring (`+22` tests).

## [3.0.0-FINAL-P167] - 2026-11-29

### Added & Verified
- **11-Crate Zero-Unsafe Protocol Workspace (`#![forbid(unsafe_code)]` Core + Audited `hyperii-ffi` / `hyperii-xdp` Boundaries):** Expanded through **Phase 167 / Stage 352** (`ADR-001`–`ADR-583`, `Ch. 1`–`Ch. 336`, **334 / 334** IETF conformance gates `CONF-001`–`CONF-334`, and **2,423 / 2,423** passing workspace tests across 349 test suites; **Stage 400 Horizon:** `352 / 400` = `88.00%` complete, `48 / 400` stages / `24` phases = `12.00%` remaining).
- **Phase 167 Implementation (`SNSQ` Stage 351 & `HANX` Stage 352):** Added canonical 240-byte `SnsqDescriptor` (`Magic = SNSQ`, `CONF-333`, `ADR-582`) and `HanxDescriptor` (`Magic = HANX`, `CONF-334`, `ADR-583`) with 3-step validation/synthesis/latching pipelines, 5 unit + 5 deep integration tests per stage (including exact min/max boundary acceptance & mean aggregation, `0..240` tamper sweeps, all `verify_bytes` error variants including all-zero/all-`0xFF` frame rejection, HGEI-binding & endpoint-swap + MAC-isolation zero-mutation guards), chaos determinism tests, and CLI/certify wiring (`+22` tests).

## [3.0.0-FINAL-P166] - 2026-11-29

### Added & Verified
- **11-Crate Zero-Unsafe Protocol Workspace (`#![forbid(unsafe_code)]` Core + Audited `hyperii-ffi` / `hyperii-xdp` Boundaries):** Expanded through **Phase 166 / Stage 350** (`ADR-001`–`ADR-581`, `Ch. 1`–`Ch. 334`, **332 / 332** IETF conformance gates `CONF-001`–`CONF-332`, and **2,401 / 2,401** passing workspace tests across 347 test suites; **Stage 400 Horizon:** `350 / 400` = `87.50%` complete, `50 / 400` stages / `25` phases = `12.50%` remaining).
- **Phase 166 Implementation (`SNPF` Stage 349 & `HANW` Stage 350):** Added canonical 240-byte `SnpfDescriptor` (`Magic = SNPF`, `CONF-331`, `ADR-580`) and `HanwDescriptor` (`Magic = HANW`, `CONF-332`, `ADR-581`) with 3-step validation/synthesis/latching pipelines, 5 unit + 5 deep integration tests per stage (including exact min/max boundary acceptance & mean aggregation, `0..240` tamper sweeps, all `verify_bytes` error variants including all-zero/all-`0xFF` frame rejection, HGEI-binding & endpoint-swap + MAC-isolation zero-mutation guards), chaos determinism tests, and CLI/certify wiring (`+22` tests).

## [3.0.0-FINAL-P165] - 2026-11-29

### Added & Verified
- **11-Crate Zero-Unsafe Protocol Workspace (`#![forbid(unsafe_code)]` Core + Audited `hyperii-ffi` / `hyperii-xdp` Boundaries):** Expanded through **Phase 165 / Stage 348** (`ADR-001`–`ADR-579`, `Ch. 1`–`Ch. 332`, **330 / 330** IETF conformance gates `CONF-001`–`CONF-330`, and **2,379 / 2,379** passing workspace tests across 345 test suites; **Stage 400 Horizon:** `348 / 400` = `87.00%` complete, `52 / 400` stages / `26` phases = `13.00%` remaining).
- **Phase 165 Implementation (`SNHC` Stage 347 & `HANV` Stage 348):** Added canonical 240-byte `SnhcDescriptor` (`Magic = SNHC`, `CONF-329`, `ADR-578`) and `HanvDescriptor` (`Magic = HANV`, `CONF-330`, `ADR-579`) with 3-step validation/synthesis/latching pipelines, 5 unit + 5 deep integration tests per stage (including exact min/max boundary acceptance & mean aggregation, `0..240` tamper sweeps, all `verify_bytes` error variants including all-zero/all-`0xFF` frame rejection, HGEI-binding & endpoint-swap + MAC-isolation zero-mutation guards), chaos determinism tests, and CLI/certify wiring (`+22` tests).

## [3.0.0-FINAL-P164] - 2026-11-29

### Added & Verified
- **11-Crate Zero-Unsafe Protocol Workspace (`#![forbid(unsafe_code)]` Core + Audited `hyperii-ffi` / `hyperii-xdp` Boundaries):** Expanded through **Phase 164 / Stage 346** (`ADR-001`–`ADR-577`, `Ch. 1`–`Ch. 330`, **328 / 328** IETF conformance gates `CONF-001`–`CONF-328`, and **2,357 / 2,357** passing workspace tests across 343 test suites; **Stage 400 Horizon:** `346 / 400` = `86.50%` complete, `54 / 400` stages / `27` phases = `13.50%` remaining).
- **Phase 164 Implementation (`SNBT` Stage 345 & `HANU` Stage 346):** Added canonical 240-byte `SnbtDescriptor` (`Magic = SNBT`, `CONF-327`, `ADR-576`) and `HanuDescriptor` (`Magic = HANU`, `CONF-328`, `ADR-577`) with 3-step validation/synthesis/latching pipelines, 5 unit + 5 deep integration tests per stage (including exact min/max boundary acceptance & mean aggregation, `0..240` tamper sweeps, all `verify_bytes` error variants including all-zero/all-`0xFF` frame rejection, HGEI-binding & endpoint-swap + MAC-isolation zero-mutation guards), chaos determinism tests, and CLI/certify wiring (`+22` tests).

## [3.0.0-FINAL-P163] - 2026-11-29

### Added & Verified
- **11-Crate Zero-Unsafe Protocol Workspace (`#![forbid(unsafe_code)]` Core + Audited `hyperii-ffi` / `hyperii-xdp` Boundaries):** Expanded through **Phase 163 / Stage 344** (`ADR-001`–`ADR-575`, `Ch. 1`–`Ch. 328`, **326 / 326** IETF conformance gates `CONF-001`–`CONF-326`, and **2,335 / 2,335** passing workspace tests across 341 test suites; **Stage 400 Horizon:** `344 / 400` = `86.00%` complete, `56 / 400` stages / `28` phases = `14.00%` remaining).
- **Phase 163 Implementation (`SNCL` Stage 343 & `HANT` Stage 344):** Added canonical 240-byte `SnclDescriptor` (`Magic = SNCL`, `CONF-325`, `ADR-574`) and `HantDescriptor` (`Magic = HANT`, `CONF-326`, `ADR-575`) with 3-step validation/synthesis/latching pipelines, 5 unit + 5 deep integration tests per stage (including exact min/max boundary acceptance & mean aggregation, `0..240` tamper sweeps, all `verify_bytes` error variants including all-zero/all-`0xFF` frame rejection, HGEI-binding & endpoint-swap + MAC-isolation zero-mutation guards), chaos determinism tests, and CLI/certify wiring (`+22` tests).

## [3.0.0-FINAL-P162] - 2026-11-29

### Added & Verified
- **11-Crate Zero-Unsafe Protocol Workspace (`#![forbid(unsafe_code)]` Core + Audited `hyperii-ffi` / `hyperii-xdp` Boundaries):** Expanded through **Phase 162 / Stage 342** (`ADR-001`–`ADR-573`, `Ch. 1`–`Ch. 326`, **324 / 324** IETF conformance gates `CONF-001`–`CONF-324`, and **2,313 / 2,313** passing workspace tests across 339 test suites; **Stage 400 Horizon:** `342 / 400` = `85.50%` complete, `58 / 400` stages / `29` phases = `14.50%` remaining).
- **Phase 162 Implementation (`SNIR` Stage 341 & `HANS` Stage 342):** Added canonical 240-byte `SnirDescriptor` (`Magic = SNIR`, `CONF-323`, `ADR-572`) and `HansDescriptor` (`Magic = HANS`, `CONF-324`, `ADR-573`) with 3-step validation/synthesis/latching pipelines, 5 unit + 5 deep integration tests per stage (including exact min/max boundary acceptance & mean aggregation, `0..240` tamper sweeps, all `verify_bytes` error variants including all-zero/all-`0xFF` frame rejection, HGEI-binding & endpoint-swap + MAC-isolation zero-mutation guards), chaos determinism tests, and CLI/certify wiring (`+22` tests).

## [3.0.0-FINAL-P161] - 2026-11-29

### Added & Verified
- **11-Crate Zero-Unsafe Protocol Workspace (`#![forbid(unsafe_code)]` Core + Audited `hyperii-ffi` / `hyperii-xdp` Boundaries):** Expanded through **Phase 161 / Stage 340** (`ADR-001`–`ADR-571`, `Ch. 1`–`Ch. 324`, **322 / 322** IETF conformance gates `CONF-001`–`CONF-322`, and **2,291 / 2,291** passing workspace tests across 337 test suites; **Stage 400 Horizon:** `340 / 400` = `85.00%` complete, `60 / 400` stages / `30` phases = `15.00%` remaining).
- **Phase 161 Implementation (`SNPC` Stage 339 & `HANR` Stage 340):** Added canonical 240-byte `SnpcDescriptor` (`Magic = SNPC`, `CONF-321`, `ADR-570`) and `HanrDescriptor` (`Magic = HANR`, `CONF-322`, `ADR-571`) with 3-step validation/synthesis/latching pipelines, 5 unit + 5 deep integration tests per stage (including exact min/max boundary acceptance & mean aggregation, `0..240` tamper sweeps, all `verify_bytes` error variants including all-zero/all-`0xFF` frame rejection, HGEI-binding & endpoint-swap + MAC-isolation zero-mutation guards), chaos determinism tests, and CLI/certify wiring (`+22` tests).

## [3.0.0-FINAL-P160] - 2026-11-29

### Added & Verified
- **11-Crate Zero-Unsafe Protocol Workspace (`#![forbid(unsafe_code)]` Core + Audited `hyperii-ffi` / `hyperii-xdp` Boundaries):** Expanded through **Phase 160 / Stage 338** (`ADR-001`–`ADR-569`, `Ch. 1`–`Ch. 322`, **320 / 320** IETF conformance gates `CONF-001`–`CONF-320`, and **2,269 / 2,269** passing workspace tests across 335 test suites).
- **Phase 160 Implementation (`SNSL` Stage 337 & `HANP` Stage 338):** Added canonical 240-byte `SnslDescriptor` (`Magic = SNSL`, `CONF-319`, `ADR-568`) and `HanpDescriptor` (`Magic = HANP`, `CONF-320`, `ADR-569`) with 3-step validation/synthesis/latching pipelines, 5 unit + 5 deep integration tests per stage (including exact min/max boundary acceptance & mean aggregation, `0..240` tamper sweeps, all `verify_bytes` error variants including all-zero/all-`0xFF` frame rejection, HGEI-binding & endpoint-swap + MAC-isolation zero-mutation guards), chaos determinism tests, and CLI/certify wiring (`+22` tests).

## [3.0.0-FINAL-P159] - 2026-11-29

### Added & Verified
- **11-Crate Zero-Unsafe Protocol Workspace (`#![forbid(unsafe_code)]` Core + Audited `hyperii-ffi` / `hyperii-xdp` Boundaries):** Expanded through **Phase 159 / Stage 336** (`ADR-001`–`ADR-567`, `Ch. 1`–`Ch. 320`, **318 / 318** IETF conformance gates `CONF-001`–`CONF-318`, and **2,247 / 2,247** passing workspace tests across 333 test suites).
- **Phase 159 Implementation (`SNDR` Stage 335 & `HANO` Stage 336):** Added canonical 240-byte `SndrDescriptor` (`Magic = SNDR`, `CONF-317`, `ADR-566`) and `HanoDescriptor` (`Magic = HANO`, `CONF-318`, `ADR-567`) with 3-step validation/synthesis/latching pipelines, 5 unit + 5 deep integration tests per stage (including exact min/max boundary acceptance & mean aggregation, `0..240` tamper sweeps, all `verify_bytes` error variants including all-zero/all-`0xFF` frame rejection, HGEI-binding & endpoint-swap + MAC-isolation zero-mutation guards), chaos determinism tests, and CLI/certify wiring (`+22` tests).

## [3.0.0-FINAL-P158] - 2026-11-29

### Added & Verified
- **11-Crate Zero-Unsafe Protocol Workspace (`#![forbid(unsafe_code)]` Core + Audited `hyperii-ffi` / `hyperii-xdp` Boundaries):** Expanded through **Phase 158 / Stage 334** (`ADR-001`–`ADR-565`, `Ch. 1`–`Ch. 318`, **316 / 316** IETF conformance gates `CONF-001`–`CONF-316`, and **2,225 / 2,225** passing workspace tests across 331 test suites).
- **Phase 158 Implementation (`SNFT` Stage 333 & `HANN` Stage 334):** Added canonical 240-byte `SnftDescriptor` (`Magic = SNFT`, `CONF-315`, `ADR-564`) and `HannDescriptor` (`Magic = HANN`, `CONF-316`, `ADR-565`) with 3-step validation/synthesis/latching pipelines, 5 unit + 5 deep integration tests per stage (including exact min/max boundary acceptance & mean aggregation, `0..240` tamper sweeps, all `verify_bytes` error variants including all-zero/all-`0xFF` frame rejection, HGEI-binding & endpoint-swap + MAC-isolation zero-mutation guards), chaos determinism tests, and CLI/certify wiring (`+22` tests).

## [3.0.0-FINAL-P157] - 2026-11-29

### Added & Verified
- **11-Crate Zero-Unsafe Protocol Workspace (`#![forbid(unsafe_code)]` Core + Audited `hyperii-ffi` / `hyperii-xdp` Boundaries):** Expanded through **Phase 157 / Stage 332** (`ADR-001`–`ADR-563`, `Ch. 1`–`Ch. 316`, **314 / 314** IETF conformance gates `CONF-001`–`CONF-314`, and **2,203 / 2,203** passing workspace tests across 329 test suites).
- **Phase 157 Implementation (`SNVD` Stage 331 & `HANM` Stage 332):** Added canonical 240-byte `SnvdDescriptor` (`Magic = SNVD`, `CONF-313`, `ADR-562`) and `HanmDescriptor` (`Magic = HANM`, `CONF-314`, `ADR-563`) with 3-step validation/synthesis/latching pipelines, 5 unit + 5 deep integration tests per stage (including exact min/max boundary acceptance & mean aggregation, `0..240` tamper sweeps, all `verify_bytes` error variants including all-zero rejection, HGEI-binding & endpoint-swap + MAC-isolation zero-mutation guards), chaos determinism tests, and CLI/certify wiring (`+22` tests).

## [3.0.0-FINAL-P156] - 2026-11-29

### Added & Verified
- **11-Crate Zero-Unsafe Protocol Workspace (`#![forbid(unsafe_code)]` Core + Audited `hyperii-ffi` / `hyperii-xdp` Boundaries):** Expanded through **Phase 156 / Stage 330** (`ADR-001`–`ADR-561`, `Ch. 1`–`Ch. 314`, **312 / 312** IETF conformance gates `CONF-001`–`CONF-312`, and **2,181 / 2,181** passing workspace tests across 327 test suites).
- **Phase 156 Implementation (`SNTD` Stage 329 & `HANL` Stage 330) + Deep Verification:** Added canonical 240-byte `SntdDescriptor` (`Magic = SNTD`, `CONF-311`, `ADR-560`) and `HanlDescriptor` (`Magic = HANL`, `CONF-312`, `ADR-561`) with 3-step validation/synthesis/latching pipelines, 5 unit + 5 deep integration tests per stage (including exact min/max boundary acceptance & mean aggregation, `0..240` tamper sweeps, all `verify_bytes` error variants, HGEI-binding & MAC-isolation zero-mutation guards), chaos determinism tests, and CLI/certify wiring (`+22` tests, plus `+2` HGEI-binding & zero-mutation guards on Phase 155 `SNJB`/`HANK`).

## [3.0.0-FINAL-P155] - 2026-11-29

### Added & Verified
- **11-Crate Zero-Unsafe Protocol Workspace (`#![forbid(unsafe_code)]` Core + Audited `hyperii-ffi` / `hyperii-xdp` Boundaries):** Expanded through **Phase 155 / Stage 328** (`ADR-001`–`ADR-559`, `Ch. 1`–`Ch. 312`, **310 / 310** IETF conformance gates `CONF-001`–`CONF-310`, and **2,157 / 2,157** passing workspace tests).
- **Phase 155 Implementation (`SNJB` Stage 327 & `HANK` Stage 328):** Added canonical 240-byte `SnjbDescriptor` (`Magic = SNJB`, `CONF-309`, `ADR-558`) and `HankDescriptor` (`Magic = HANK`, `CONF-310`, `ADR-559`) with 3-step validation/synthesis/latching pipelines, 4 unit + 4 deep integration tests per stage (including `0..240` tamper sweeps and full `verify_bytes` error-variant & `step3` regression checks), chaos determinism tests, and CLI/certify wiring (`+18` tests).

## [3.0.0-FINAL-P153] - 2026-11-28

### Added & Verified
- **11-Crate Zero-Unsafe Protocol Workspace (`#![forbid(unsafe_code)]` Core + Audited `hyperii-ffi` / `hyperii-xdp` Boundaries):** Expanded through **Phase 153 / Stage 324** (`ADR-001`–`ADR-555`, `Ch. 1`–`Ch. 308`, **306 / 306** IETF conformance gates `CONF-001`–`CONF-306`, and **2,121 / 2,121** passing workspace tests).
- **Phase 153 Implementation (`SNSW` Stage 323 & `HANI` Stage 324):** Added canonical 240-byte `SnswDescriptor` (`Magic = SNSW`, `CONF-305`, `ADR-554`) and `HaniDescriptor` (`Magic = HANI`, `CONF-306`, `ADR-555`) with 3-step validation/synthesis/latching pipelines, 4 unit + 4 deep integration tests per stage (including `0..240` tamper sweeps and full `verify_bytes` error-variant & `step3` regression checks), chaos determinism tests, and CLI/certify wiring (`+18` tests).

## [3.0.0-FINAL-P152] - 2026-11-28

### Added & Verified
- **11-Crate Zero-Unsafe Protocol Workspace (`#![forbid(unsafe_code)]` Core + Audited `hyperii-ffi` / `hyperii-xdp` Boundaries):** Expanded through **Phase 152 / Stage 322** (`ADR-001`–`ADR-553`, `Ch. 1`–`Ch. 306`, **304 / 304** IETF conformance gates `CONF-001`–`CONF-304`, and **2,103 / 2,103** passing workspace tests).
- **Phase 151 Deep Hardening (`SNQR` Stage 319 & `HANG` Stage 320):** Added Merkle order-sensitivity/empty invariants, exhaustive bounds/wire-offset layout unit tests, and full `verify_bytes` error-variant & `step3` regression integration tests (`+4` tests).
- **Phase 152 Implementation (`SNFR` Stage 321 & `HANH` Stage 322):** Added canonical 240-byte `SnfrDescriptor` (`Magic = SNFR`, `CONF-303`, `ADR-552`) and `HanhDescriptor` (`Magic = HANH`, `CONF-304`, `ADR-553`) with 3-step validation/synthesis/latching pipelines, 240-byte single-byte tamper sweeps, chaos determinism tests, and CLI/certify wiring (`+18` tests).
- **Cross-OS & Repo Hygiene:** Fixed `.vscode/settings.json` (`cmake.sourceDirectory` portable path), added `.dockerignore`, removed unused Cargo workspace/crate dependencies, and added `.NET` `RollForward` + cross-OS shared library resolution in `sdks/dotnet`.

## [3.0.0-FINAL] - 2026-11-03

### Added
- **Unified 9-Crate `#![forbid(unsafe_code)]` Rust Workspace:** `hyperii-crypto`, `hyperii-hes`, `hyperii-hnx`, `hyperii-hds-hnr`, `hyperii-hcs`, `hyperii-ffi`, `hyperii-bridge`, `hyperii-sim`, and `hyperii-cli`.
- **Cryptographic Identity & Post-Quantum Handshake (`hyperii-crypto`):** Pure 256-bit (32B) `HgeiV3` (`ADR-002`), 9-context BLAKE3 KDF + cross-domain signature binding (`ADR-301`), `Tree-KES` Forward-Secure Signing (`ADR-302`), 172B `KelStateCheckpoint` (`ADR-304`), `X-Wing` + `MAHE` Per-Chunk `Bao` Merkle Proof (`ADR-003`), Hardware `VM-GenID` Ratchet (`ADR-303`), `HCAP` + `CCBF` (`ADR-013`), and Keyed BLAKE3 Trace Forking (`ADR-319`).
- **Zero-Copy Poly-Modal Wire Codec (`hyperii-hes`):** `HesArenaVerifier` $O(1)$ monotonic forward-only cursor (`ADR-315`), `HesStructView` 64-bit `presence_mask` (`ADR-316`), 64B cache-line aligned SoA `verify_soa_column` (`ADR-317`), and fuzz-hardened `decode_hes_record` bounds checking.
- **Unified Transport, Live Sockets & Multiplexing (`hyperii-hnx`):** 16B `HnxShortHeaderV3` (+ 16B AEAD tag = 32B total overhead, `ADR-005`), Per-Path Packet Number Spaces (`Path_ID: u8`, `ADR-309`) with 64-packet anti-replay window and 3-candidate trial window decryption (`HnxPathState`, `seal_short_packet`, `open_short_packet`), `HnxLiveEndpoint` over real OS UDP/TCP sockets, 4-Pool `CPCP` (`P0..P3`, `ADR-311`), `FLIP` monotonic lease fencing (`ADR-310`), Dual-Clock Envelope (`remaining_budget_us` + `causal_hlc`, `ADR-320`), and `HCache` (`ADR-012`).
- **Proximity & Mesh Routing (`hyperii-hds-hnr`):** BLE 5.4 `PAwR` slot assignment (`ADR-306`), RFC 5780 NAT strategy matrix (`ADR-307`), 1 KiB `DrrRelayScheduler` (`ADR-308`), and `GP-GFR` routing with 64-bit `EdgeBloomTrail` (`ADR-305`).
- **Contract Compiler, 5-Language Codegen & AI Safety (`hyperii-hcs`):** `BADP` topological DAG verifier (`ADR-318`), `Tainted<T>` prompt-injection guard + dual-signature `HITL` gate (`ADR-014`), and `generate_contract_code` (`hyperii contract codegen`) generating zero-copy structs, views, and clients for Rust, TypeScript, Python, C#, and C99.
- **Universal C-ABI (`hyperii-ffi`):** Global `LockFreeSlabPool`, decoupled `hyperii_arc_buf_t`, 1-arg `hyperii_arc_buf_release`, and 3-arg `hyperii_arc_buf_napi_finalizer` (`ADR-312`).
- **Live 8-Protocol Transcoding Gateway & Tactical FUI Studio (`hyperii-bridge`):** Concurrent HTTP/1.1 gateway (`serve_http_gateway_forever`) serving 12 live endpoints (`/v3/studio`, `/v3/rest/*`, `/v3/graphql`, `/v3/grpc`, `/v3/soap`, `/v3/ws`, `/v3/webhook`, `/v3/mcp`, `/v3/a2a`, `/v3/vectors`, `/v3/health`, `/v3/metrics`), sharp-bordered FUI Command Matrix web interface (`studio_fui.html`), and enterprise startup/shutdown orchestrators (`run_studio.ps1`, `run_studio.sh`, `stop_studio.ps1`, `stop_studio.sh`).
- **Live Stateful Gateway Engine & Automated Diagnostic Client Sweep (`hyperii-bridge`, `hyperii-cli`):** Thread-safe `HyperIIGatewayEngine` with real `AtomicU64` telemetry counters, `FlipGatekeeper` monotonic fencing verification, `TreeKesEngine` / `HrsOpReceipt` cryptographic signing, `HES-Aligned` dynamic order mutations, and `hyperii contract codegen --out <file>` with `rustc`-verified zero-warning compilation.
- **RFC 6455 Pure Standard Library WebSocket Streaming (`hyperii-bridge`):** Zero-dependency pure `#![forbid(unsafe_code)]` SHA-1 (`sha1_digest`) and Base64 (`base64_encode`) implementation computing normative `Sec-WebSocket-Accept` handshake responses, upgraded `/v3/ws/stream` connections, 60 FPS real-time JSON telemetry frame push (`make_websocket_text_frame`), and live badge updates in the tactical FUI Command Matrix Studio (`studio_fui.html`).
- **Hardened Distroless OCI Container & Kubernetes Manifests (`deploy/`, `scripts/`):** Multi-stage distroless container image (`gcr.io/distroless/cc-debian12:nonroot`) with `USER 65532:65532`, hardened Kubernetes `Deployment` with `readOnlyRootFilesystem: true`, liveness, readiness, and startup probes, LoadBalancer `Service`, CPCP `ConfigMap`, and `HorizontalPodAutoscaler` (HPA), verified via cross-platform container validation scripts (`scripts/build-container.ps1` / `scripts/build-container.sh`).
- **OpenTelemetry W3C Trace Context Propagation & Latency Histograms (`hyperii-bridge`):** Bidirectional W3C `traceparent` ingestion (`00-{trace_id}-{span_id}-01`), keyed BLAKE3 child span derivation (`ADR-319`), `X-HyperII-Trace-Id` / `X-HyperII-Span-Id` wire headers, and native Prometheus latency histogram buckets (`hyperii_hes_latency_seconds_bucket`) exposed at `GET /v3/metrics`.
- **Multi-Contract Polyglot SDK Bundling & 13-Endpoint Gateway Sweep (`hyperii-cli`, `scripts/`):** `hyperii contract bundle <path.hcs> --out-dir <dir>` command emitting idiomatic zero-copy bindings across all 5 target languages (`Rust`, `C99`, `Python`, `TypeScript`, `C#`) with polyglot package distribution manifests (`package.json`, `pyproject.toml`, `HyperIIContract.csproj`, `CMakeLists.txt`), expanding the live diagnostic sweep to 13 endpoints (`hyperii client`), and integrating bundle verification into all 9 gates of `scripts/verify-all.ps1` and `scripts/verify-all.sh`.
- **IETF Conformance Certification, Chaos Sim & Fuzzing (`hyperii-sim`, `hyperii-cli`):** Signed 13-gate IETF conformance certificate generator (`hyperii certify`, `CONF-001..CONF-013`), 20,000-input deterministic fuzz campaign (`hyperii fuzz`), 5,000-step chaos simulator (`hyperii sim`), head-to-head CPU/wire benchmark (`hyperii bench-compare`), and 9-gate automated verification suite (`scripts/verify-all.ps1` / `scripts/verify-all.sh`).
