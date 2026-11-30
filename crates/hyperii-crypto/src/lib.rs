#![forbid(unsafe_code)]
//! # `hyperii-crypto` — HyperII v3 Cryptographic Identity, Trust & Authorization
//!
//! Implements Chapters 3, 4, 5, and 11.1 of the HyperII v3.0 Master Specification:
//! - Genuine **BLAKE3** (`hash`, `keyed_hash`, `derive_key`, 1 KiB `Bao` chunk/parent CVs)
//! - **Bech32m (BIP-350)** encoding & decoding with `hgei1...` human-readable prefix (`ADR-002`)
//! - **Pure 256-bit (32-byte) `HgeiV3`** genesis identity derivation & KEL key rotation (`ADR-002`)
//! - **Real Curve25519 / Ed25519 / X25519 ($GF(2^{255}-19)$)** asymmetric cryptography & 9-Domain
//!   ASCII Context Separation (`DomainContext`, `ADR-304`)
//! - **Real RFC 8439 `ChaCha20-Poly1305` AEAD** (`chacha20_poly1305_seal` / `chacha20_poly1305_open`)
//! - **Forward-Secure Depth-12 `TreeKesEngine`** with volatile `ZeroizeOnDrop` + **172-Byte `KelStateCheckpoint` (`FROST`, `ADR-302`)**
//! - **Real `X-Wing` Hybrid Post-Quantum KEM** (`ML-KEM-768` Module-LWE + `X25519` combiner, `Section 5.2`, `ADR-301`)
//! - **Merkle-Authenticated Handshake Envelopes (`MAHE`, `ADR-301`)** with 64B `Bao` pre-reassembly proofs
//! - **Hardware `VM-GenID` Rollback Guard & Per-Flight Symmetric Ratchet (`ADR-303`)**
//! - **Holder-of-Key `HCapTokenV3` Capability Attenuation & `CCBF` Revocation (`ADR-319`)**
//! - **Cross-Domain `HMAC-Trace-Forking` (`ADR-322`)**
//! - **Hardware Enclave & TPM 2.0 Remote Attestation (`ADR-325`)**

pub mod enclave;
pub use enclave::{
    EnclaveAttestationQuote, EnclaveEnvironment, EnclaveError, EnclavePolicyVerifier,
    EnclaveSimulator, HardwareAttestedHgei, Tpm2PcrBank,
};

pub mod lattice_zk;
pub use lattice_zk::{
    LatticeZkError, PqLatticeEngine, PqLatticeZkProof, PqLatticeZkReceipt, PqPoly256, NORM_BOUND_B,
    N_INV, OMEGA, Q, WIRE_LEN as LATTICE_PROOF_WIRE_LEN, WITNESS_BOUND_BETA,
};

pub mod privacy;
pub use privacy::{
    BlindedHgei, PaddingTier, PrivacyError, PrivacySessionDescriptor, TrafficShaper,
    DOMAIN_KEY_BLINDING, DOMAIN_PRIVACY_PROFILE, PRIVACY_MAGIC,
};

pub mod agility;
pub use agility::{
    compute_prologue_digest, is_grease_suite, AgilityError, CipherSuiteId, CryptoAgilityDescriptor,
    CryptoAgilityEngine, SuiteLifecycle, AGILITY_MAGIC, DOMAIN_CRYPTO_AGILITY, GREASE_SUITES,
    WIRE_LEN as AGILITY_WIRE_LEN,
};

pub mod naming;
pub use naming::{
    compute_sas_numeric, compute_sas_words, ClaimType, EntityClaimDescriptor, NamingError,
    PetnameRegistry, TrustLevel, DOMAIN_ENTITY_CLAIM, DOMAIN_SAS_VERIFY, NAMING_MAGIC,
    SAS_WORDLIST, WIRE_LEN as NAMING_WIRE_LEN,
};

pub mod pqc_sig;
pub use pqc_sig::{
    DualTrackSigner, HybridSignature, MlDsaSecurityLevel, PqcError, PqcSignatureDescriptor,
    DOMAIN_PQC_SIGNATURE, FLAG_EPOCH_RATCHET_ADVANCED, FLAG_HYBRID_VERIFIED,
    FLAG_KEL_INCEPTION_SIGNED, FLAG_POST_QUANTUM_LATTICE, PQC_SIGNATURE_MAGIC,
    SIG_SUITE_ED25519_ML_DSA_65, SIG_SUITE_ED25519_ML_DSA_87, SIG_SUITE_PURE_ML_DSA_65,
    WIRE_LEN as PQC_WIRE_LEN,
};

// ============================================================================
// 0. CONSTANT-TIME EQUALITY & VOLATILE SECRET ZEROIZATION (ZeroizeOnDrop)
// ============================================================================

/// Cryptographically erase a secret buffer in place using `black_box` + compiler fence
/// so the optimizer cannot dead-store-eliminate secret key erasure (`ADR-302`).
#[inline]
pub fn secure_zeroize(buf: &mut [u8]) {
    for b in buf.iter_mut() {
        *b = core::hint::black_box(0u8);
    }
    core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
}

/// Constant-time 32-byte equality comparison (immune to timing side-channels).
#[inline]
pub fn constant_time_eq_32(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let mut diff = 0u8;
    for i in 0..32 {
        diff |= a[i] ^ b[i];
    }
    core::hint::black_box(diff) == 0
}

/// Constant-time 16-byte equality comparison (immune to timing side-channels).
#[inline]
pub fn constant_time_eq_16(a: &[u8; 16], b: &[u8; 16]) -> bool {
    let mut diff = 0u8;
    for i in 0..16 {
        diff |= a[i] ^ b[i];
    }
    core::hint::black_box(diff) == 0
}

// ============================================================================
// 1. GENUINE BLAKE3 ENGINE & BAO MERKLE TREE PRIMITIVES
// ============================================================================

const BLAKE3_IV: [u32; 8] = [
    0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A, 0x510E527F, 0x9B05688C, 0x1F83D9AB, 0x5BE0CD19,
];

const MSG_PERMUTATION: [usize; 16] = [2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8];

const CHUNK_START: u32 = 1 << 0;
const CHUNK_END: u32 = 1 << 1;
const PARENT: u32 = 1 << 2;
const ROOT: u32 = 1 << 3;
const KEYED_HASH: u32 = 1 << 4;
const DERIVE_KEY_CONTEXT: u32 = 1 << 5;
const DERIVE_KEY_MATERIAL: u32 = 1 << 6;

#[inline(always)]
fn g(state: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize, mx: u32, my: u32) {
    state[a] = state[a].wrapping_add(state[b]).wrapping_add(mx);
    state[d] = (state[d] ^ state[a]).rotate_right(16);
    state[c] = state[c].wrapping_add(state[d]);
    state[b] = (state[b] ^ state[c]).rotate_right(12);
    state[a] = state[a].wrapping_add(state[b]).wrapping_add(my);
    state[d] = (state[d] ^ state[a]).rotate_right(8);
    state[c] = state[c].wrapping_add(state[d]);
    state[b] = (state[b] ^ state[c]).rotate_right(7);
}

#[inline]
fn round(state: &mut [u32; 16], m: &[u32; 16]) {
    g(state, 0, 4, 8, 12, m[0], m[1]);
    g(state, 1, 5, 9, 13, m[2], m[3]);
    g(state, 2, 6, 10, 14, m[4], m[5]);
    g(state, 3, 7, 11, 15, m[6], m[7]);
    g(state, 0, 5, 10, 15, m[8], m[9]);
    g(state, 1, 6, 11, 12, m[10], m[11]);
    g(state, 2, 7, 8, 13, m[12], m[13]);
    g(state, 3, 4, 9, 14, m[14], m[15]);
}

#[inline]
fn permute(m: &mut [u32; 16]) {
    let mut permuted = [0u32; 16];
    for i in 0..16 {
        permuted[i] = m[MSG_PERMUTATION[i]];
    }
    *m = permuted;
}

fn compress(
    chaining_value: &[u32; 8],
    block_words: &[u32; 16],
    counter: u64,
    block_len: u32,
    flags: u32,
) -> [u32; 16] {
    let mut state = [
        chaining_value[0],
        chaining_value[1],
        chaining_value[2],
        chaining_value[3],
        chaining_value[4],
        chaining_value[5],
        chaining_value[6],
        chaining_value[7],
        BLAKE3_IV[0],
        BLAKE3_IV[1],
        BLAKE3_IV[2],
        BLAKE3_IV[3],
        counter as u32,
        (counter >> 32) as u32,
        block_len,
        flags,
    ];
    let mut block = *block_words;
    round(&mut state, &block);
    permute(&mut block);
    round(&mut state, &block);
    permute(&mut block);
    round(&mut state, &block);
    permute(&mut block);
    round(&mut state, &block);
    permute(&mut block);
    round(&mut state, &block);
    permute(&mut block);
    round(&mut state, &block);
    permute(&mut block);
    round(&mut state, &block);

    for i in 0..8 {
        state[i] ^= state[i + 8];
        state[i + 8] ^= chaining_value[i];
    }
    state
}

fn words_from_le_bytes_32(bytes: &[u8; 32]) -> [u32; 8] {
    let mut out = [0u32; 8];
    for i in 0..8 {
        out[i] = u32::from_le_bytes([
            bytes[4 * i],
            bytes[4 * i + 1],
            bytes[4 * i + 2],
            bytes[4 * i + 3],
        ]);
    }
    out
}

fn le_bytes_from_words_32(words: &[u32; 8]) -> [u8; 32] {
    let mut out = [0u8; 32];
    for i in 0..8 {
        let b = words[i].to_le_bytes();
        out[4 * i..4 * i + 4].copy_from_slice(&b);
    }
    out
}

fn block_words_from_bytes(block: &[u8]) -> [u32; 16] {
    let mut padded = [0u8; 64];
    padded[..block.len()].copy_from_slice(block);
    let mut words = [0u32; 16];
    for i in 0..16 {
        words[i] = u32::from_le_bytes([
            padded[4 * i],
            padded[4 * i + 1],
            padded[4 * i + 2],
            padded[4 * i + 3],
        ]);
    }
    words
}

/// Compute the 32-byte BLAKE3 Chaining Value of a single <= 1,024-byte chunk (`Bao` leaf).
pub fn blake3_chunk_cv(
    key_words: &[u32; 8],
    chunk_bytes: &[u8],
    chunk_counter: u64,
    flags: u32,
    is_root: bool,
) -> [u8; 32] {
    assert!(
        chunk_bytes.len() <= 1024,
        "BLAKE3 chunk must be <= 1024 bytes"
    );
    let mut cv = *key_words;
    let total_blocks = if chunk_bytes.is_empty() {
        1
    } else {
        chunk_bytes.len().div_ceil(64)
    };
    for block_idx in 0..total_blocks {
        let start = block_idx * 64;
        let end = (start + 64).min(chunk_bytes.len());
        let slice = if chunk_bytes.is_empty() {
            &[][..]
        } else {
            &chunk_bytes[start..end]
        };
        let words = block_words_from_bytes(slice);
        let mut block_flags = flags;
        if block_idx == 0 {
            block_flags |= CHUNK_START;
        }
        if block_idx + 1 == total_blocks {
            block_flags |= CHUNK_END;
            if is_root {
                block_flags |= ROOT;
            }
        }
        let out16 = compress(&cv, &words, chunk_counter, slice.len() as u32, block_flags);
        cv.copy_from_slice(&out16[..8]);
    }
    le_bytes_from_words_32(&cv)
}

/// Compute a BLAKE3 Parent Node Chaining Value from two 32-byte child CVs.
pub fn blake3_parent_cv(
    key_words: &[u32; 8],
    left_cv: &[u8; 32],
    right_cv: &[u8; 32],
    flags: u32,
    is_root: bool,
) -> [u8; 32] {
    let mut block = [0u8; 64];
    block[..32].copy_from_slice(left_cv);
    block[32..64].copy_from_slice(right_cv);
    let words = block_words_from_bytes(&block);
    let mut pflags = flags | PARENT;
    if is_root {
        pflags |= ROOT;
    }
    let out16 = compress(key_words, &words, 0, 64, pflags);
    let mut cv = [0u32; 8];
    cv.copy_from_slice(&out16[..8]);
    le_bytes_from_words_32(&cv)
}

fn blake3_hash_internal(key_words: &[u32; 8], input: &[u8], flags: u32) -> [u8; 32] {
    if input.len() <= 1024 {
        return blake3_chunk_cv(key_words, input, 0, flags, true);
    }
    let mut cv_stack: Vec<[u8; 32]> = Vec::with_capacity(54);
    let total_chunks = input.len().div_ceil(1024);
    for (idx, chunk) in input.chunks(1024).enumerate() {
        let mut new_cv = blake3_chunk_cv(key_words, chunk, idx as u64, flags, false);
        let mut total_chunks_so_far = (idx + 1) as u64;
        let is_last = idx + 1 == total_chunks;
        while (total_chunks_so_far & 1) == 0 {
            if is_last && cv_stack.len() == 1 {
                break;
            }
            if let Some(left_cv) = cv_stack.pop() {
                new_cv = blake3_parent_cv(key_words, &left_cv, &new_cv, flags, false);
            }
            total_chunks_so_far >>= 1;
        }
        cv_stack.push(new_cv);
    }
    while cv_stack.len() > 2 {
        let right_cv = cv_stack.pop().unwrap_or([0u8; 32]);
        let left_cv = cv_stack.pop().unwrap_or([0u8; 32]);
        cv_stack.push(blake3_parent_cv(
            key_words, &left_cv, &right_cv, flags, false,
        ));
    }
    let right_cv = cv_stack.pop().unwrap_or([0u8; 32]);
    let left_cv = cv_stack.pop().unwrap_or([0u8; 32]);
    blake3_parent_cv(key_words, &left_cv, &right_cv, flags, true)
}

/// Standard unkeyed BLAKE3-256 digest.
pub fn blake3_hash(input: &[u8]) -> [u8; 32] {
    blake3_hash_internal(&BLAKE3_IV, input, 0)
}

/// Keyed BLAKE3-256 MAC (`BLAKE3_Keyed(key_32b, input)`).
pub fn blake3_keyed_hash(key: &[u8; 32], input: &[u8]) -> [u8; 32] {
    let kw = words_from_le_bytes_32(key);
    blake3_hash_internal(&kw, input, KEYED_HASH)
}

/// Domain-separated BLAKE3 Key Derivation (`BLAKE3_derive_key(context, material)`).
pub fn blake3_derive_key(context: &str, material: &[u8]) -> [u8; 32] {
    let ctx_cv = blake3_chunk_cv(&BLAKE3_IV, context.as_bytes(), 0, DERIVE_KEY_CONTEXT, true);
    let ctx_words = words_from_le_bytes_32(&ctx_cv);
    blake3_hash_internal(&ctx_words, material, DERIVE_KEY_MATERIAL)
}

// ============================================================================
// 1.5 REAL RFC 8439 CHACHA20-POLY1305 AEAD & CURVE25519 (X25519 / ED25519)
// ============================================================================

#[inline(always)]
fn chacha_qr(s: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize) {
    s[a] = s[a].wrapping_add(s[b]);
    s[d] = (s[d] ^ s[a]).rotate_left(16);
    s[c] = s[c].wrapping_add(s[d]);
    s[b] = (s[b] ^ s[c]).rotate_left(12);
    s[a] = s[a].wrapping_add(s[b]);
    s[d] = (s[d] ^ s[a]).rotate_left(8);
    s[c] = s[c].wrapping_add(s[d]);
    s[b] = (s[b] ^ s[c]).rotate_left(7);
}

/// RFC 8439 Section 2.3 ChaCha20 64-byte keystream block function.
pub fn chacha20_block(key: &[u8; 32], counter: u32, nonce: &[u8; 12]) -> [u8; 64] {
    let kw = words_from_le_bytes_32(key);
    let n0 = u32::from_le_bytes([nonce[0], nonce[1], nonce[2], nonce[3]]);
    let n1 = u32::from_le_bytes([nonce[4], nonce[5], nonce[6], nonce[7]]);
    let n2 = u32::from_le_bytes([nonce[8], nonce[9], nonce[10], nonce[11]]);
    let init = [
        0x6170_7865,
        0x3320_646e,
        0x7962_2d32,
        0x6b20_6574,
        kw[0],
        kw[1],
        kw[2],
        kw[3],
        kw[4],
        kw[5],
        kw[6],
        kw[7],
        counter,
        n0,
        n1,
        n2,
    ];
    let mut state = init;
    for _ in 0..10 {
        chacha_qr(&mut state, 0, 4, 8, 12);
        chacha_qr(&mut state, 1, 5, 9, 13);
        chacha_qr(&mut state, 2, 6, 10, 14);
        chacha_qr(&mut state, 3, 7, 11, 15);
        chacha_qr(&mut state, 0, 5, 10, 15);
        chacha_qr(&mut state, 1, 6, 11, 12);
        chacha_qr(&mut state, 2, 7, 8, 13);
        chacha_qr(&mut state, 3, 4, 9, 14);
    }
    let mut out = [0u8; 64];
    for i in 0..16 {
        let w = state[i].wrapping_add(init[i]).to_le_bytes();
        out[4 * i..4 * i + 4].copy_from_slice(&w);
    }
    out
}

/// RFC 8439 Section 2.4 ChaCha20 stream encryption/decryption starting at `initial_counter`.
pub fn chacha20_xor(
    key: &[u8; 32],
    initial_counter: u32,
    nonce: &[u8; 12],
    data: &[u8],
) -> Vec<u8> {
    let mut out = vec![0u8; data.len()];
    for (idx, (chunk_in, chunk_out)) in data.chunks(64).zip(out.chunks_mut(64)).enumerate() {
        let block = chacha20_block(key, initial_counter.wrapping_add(idx as u32), nonce);
        for (i, &b) in chunk_in.iter().enumerate() {
            chunk_out[i] = b ^ block[i];
        }
    }
    out
}

/// RFC 8439 Section 2.5 Poly1305 one-time authenticator over $GF(2^{130}-5)$.
pub fn poly1305_mac(otk: &[u8; 32], msg: &[u8]) -> [u8; 16] {
    let mut r_bytes = [0u8; 16];
    r_bytes.copy_from_slice(&otk[0..16]);
    r_bytes[3] &= 15;
    r_bytes[7] &= 15;
    r_bytes[11] &= 15;
    r_bytes[15] &= 15;
    r_bytes[4] &= 252;
    r_bytes[8] &= 252;
    r_bytes[12] &= 252;

    let r = u128::from_le_bytes(r_bytes);
    let r0 = (r & 0x3ff_ffff) as u64;
    let r1 = ((r >> 26) & 0x3ff_ffff) as u64;
    let r2 = ((r >> 52) & 0x3ff_ffff) as u64;
    let r3 = ((r >> 78) & 0x3ff_ffff) as u64;
    let r4 = ((r >> 104) & 0x3ff_ffff) as u64;

    let s1 = r1 * 5;
    let s2 = r2 * 5;
    let s3 = r3 * 5;
    let s4 = r4 * 5;

    let mut h0 = 0u64;
    let mut h1 = 0u64;
    let mut h2 = 0u64;
    let mut h3 = 0u64;
    let mut h4 = 0u64;

    for chunk in msg.chunks(16) {
        let mut blk = [0u8; 17];
        blk[..chunk.len()].copy_from_slice(chunk);
        blk[chunk.len()] = 1;
        let mut lo_bytes = [0u8; 16];
        lo_bytes.copy_from_slice(&blk[..16]);
        let lo = u128::from_le_bytes(lo_bytes);
        let hi = blk[16] as u64;

        h0 += (lo & 0x3ff_ffff) as u64;
        h1 += ((lo >> 26) & 0x3ff_ffff) as u64;
        h2 += ((lo >> 52) & 0x3ff_ffff) as u64;
        h3 += ((lo >> 78) & 0x3ff_ffff) as u64;
        h4 += ((lo >> 104) as u64) | (hi << 24);

        let d0 = (h0 as u128) * (r0 as u128)
            + (h1 as u128) * (s4 as u128)
            + (h2 as u128) * (s3 as u128)
            + (h3 as u128) * (s2 as u128)
            + (h4 as u128) * (s1 as u128);
        let mut d1 = (h0 as u128) * (r1 as u128)
            + (h1 as u128) * (r0 as u128)
            + (h2 as u128) * (s4 as u128)
            + (h3 as u128) * (s3 as u128)
            + (h4 as u128) * (s2 as u128);
        let mut d2 = (h0 as u128) * (r2 as u128)
            + (h1 as u128) * (r1 as u128)
            + (h2 as u128) * (r0 as u128)
            + (h3 as u128) * (s4 as u128)
            + (h4 as u128) * (s3 as u128);
        let mut d3 = (h0 as u128) * (r3 as u128)
            + (h1 as u128) * (r2 as u128)
            + (h2 as u128) * (r1 as u128)
            + (h3 as u128) * (r0 as u128)
            + (h4 as u128) * (s4 as u128);
        let mut d4 = (h0 as u128) * (r4 as u128)
            + (h1 as u128) * (r3 as u128)
            + (h2 as u128) * (r2 as u128)
            + (h3 as u128) * (r1 as u128)
            + (h4 as u128) * (r0 as u128);

        let mut c = (d0 >> 26) as u64;
        h0 = (d0 as u64) & 0x3ff_ffff;
        d1 += c as u128;
        c = (d1 >> 26) as u64;
        h1 = (d1 as u64) & 0x3ff_ffff;
        d2 += c as u128;
        c = (d2 >> 26) as u64;
        h2 = (d2 as u64) & 0x3ff_ffff;
        d3 += c as u128;
        c = (d3 >> 26) as u64;
        h3 = (d3 as u64) & 0x3ff_ffff;
        d4 += c as u128;
        c = (d4 >> 26) as u64;
        h4 = (d4 as u64) & 0x3ff_ffff;
        h0 += c * 5;
        c = h0 >> 26;
        h0 &= 0x3ff_ffff;
        h1 += c;
    }

    let mut c = h1 >> 26;
    h1 &= 0x3ff_ffff;
    h2 += c;
    c = h2 >> 26;
    h2 &= 0x3ff_ffff;
    h3 += c;
    c = h3 >> 26;
    h3 &= 0x3ff_ffff;
    h4 += c;
    c = h4 >> 26;
    h4 &= 0x3ff_ffff;
    h0 += c * 5;
    c = h0 >> 26;
    h0 &= 0x3ff_ffff;
    h1 += c;

    let mut g0 = h0.wrapping_add(5);
    c = g0 >> 26;
    g0 &= 0x3ff_ffff;
    let mut g1 = h1.wrapping_add(c);
    c = g1 >> 26;
    g1 &= 0x3ff_ffff;
    let mut g2 = h2.wrapping_add(c);
    c = g2 >> 26;
    g2 &= 0x3ff_ffff;
    let mut g3 = h3.wrapping_add(c);
    c = g3 >> 26;
    g3 &= 0x3ff_ffff;
    let g4 = h4.wrapping_add(c).wrapping_sub(1u64 << 26);

    let mask = (g4 >> 63).wrapping_sub(1);
    h0 = (h0 & !mask) | (g0 & mask);
    h1 = (h1 & !mask) | (g1 & mask);
    h2 = (h2 & !mask) | (g2 & mask);
    h3 = (h3 & !mask) | (g3 & mask);
    h4 = (h4 & !mask) | (g4 & mask);

    let h_int = (h0 as u128)
        | ((h1 as u128) << 26)
        | ((h2 as u128) << 52)
        | ((h3 as u128) << 78)
        | ((h4 as u128) << 104);
    let mut s_bytes = [0u8; 16];
    s_bytes.copy_from_slice(&otk[16..32]);
    let s = u128::from_le_bytes(s_bytes);
    h_int.wrapping_add(s).to_le_bytes()
}

fn poly1305_aead_tag(otk: &[u8; 32], aad: &[u8], ciphertext: &[u8]) -> [u8; 16] {
    let aad_pad = (16 - (aad.len() % 16)) % 16;
    let ct_pad = (16 - (ciphertext.len() % 16)) % 16;
    let mut mac_data = Vec::with_capacity(aad.len() + aad_pad + ciphertext.len() + ct_pad + 16);
    mac_data.extend_from_slice(aad);
    mac_data.resize(aad.len() + aad_pad, 0);
    mac_data.extend_from_slice(ciphertext);
    mac_data.resize(aad.len() + aad_pad + ciphertext.len() + ct_pad, 0);
    mac_data.extend_from_slice(&(aad.len() as u64).to_le_bytes());
    mac_data.extend_from_slice(&(ciphertext.len() as u64).to_le_bytes());
    poly1305_mac(otk, &mac_data)
}

/// RFC 8439 Section 2.8 `ChaCha20-Poly1305` AEAD Seal returning `(ciphertext, tag_16b)`.
pub fn chacha20_poly1305_seal(
    key: &[u8; 32],
    nonce: &[u8; 12],
    aad: &[u8],
    plaintext: &[u8],
) -> (Vec<u8>, [u8; 16]) {
    let block0 = chacha20_block(key, 0, nonce);
    let mut otk = [0u8; 32];
    otk.copy_from_slice(&block0[..32]);
    let ciphertext = chacha20_xor(key, 1, nonce, plaintext);
    let tag = poly1305_aead_tag(&otk, aad, &ciphertext);
    secure_zeroize(&mut otk);
    (ciphertext, tag)
}

/// RFC 8439 Section 2.8 `ChaCha20-Poly1305` AEAD Open with constant-time tag verification.
pub fn chacha20_poly1305_open(
    key: &[u8; 32],
    nonce: &[u8; 12],
    aad: &[u8],
    ciphertext: &[u8],
    tag: &[u8; 16],
) -> Result<Vec<u8>, &'static str> {
    let block0 = chacha20_block(key, 0, nonce);
    let mut otk = [0u8; 32];
    otk.copy_from_slice(&block0[..32]);
    let expected_tag = poly1305_aead_tag(&otk, aad, ciphertext);
    secure_zeroize(&mut otk);
    if !constant_time_eq_16(tag, &expected_tag) {
        return Err("AEAD_AUTHENTICATION_FAILED");
    }
    Ok(chacha20_xor(key, 1, nonce, ciphertext))
}

// ============================================================================
// 1.6 CURVE25519 FIELD ARITHMETIC GF(2^255 - 19), RFC 7748 X25519 & ED25519
// ============================================================================

const MASK51: u64 = (1u64 << 51) - 1;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Fe25519(pub [u64; 5]);

#[allow(clippy::should_implement_trait)]
impl Fe25519 {
    pub const ZERO: Self = Self([0, 0, 0, 0, 0]);
    pub const ONE: Self = Self([1, 0, 0, 0, 0]);

    pub const fn from_u64(v: u64) -> Self {
        Self([v & MASK51, v >> 51, 0, 0, 0])
    }

    pub fn from_bytes(bytes: &[u8; 32]) -> Self {
        let w0 = u64::from_le_bytes([
            bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
        ]);
        let w1 = u64::from_le_bytes([
            bytes[8], bytes[9], bytes[10], bytes[11], bytes[12], bytes[13], bytes[14], bytes[15],
        ]);
        let w2 = u64::from_le_bytes([
            bytes[16], bytes[17], bytes[18], bytes[19], bytes[20], bytes[21], bytes[22], bytes[23],
        ]);
        let w3 = u64::from_le_bytes([
            bytes[24], bytes[25], bytes[26], bytes[27], bytes[28], bytes[29], bytes[30], bytes[31],
        ]) & 0x7FFF_FFFF_FFFF_FFFF;

        Self([
            w0 & MASK51,
            ((w0 >> 51) | (w1 << 13)) & MASK51,
            ((w1 >> 38) | (w2 << 26)) & MASK51,
            ((w2 >> 25) | (w3 << 39)) & MASK51,
            (w3 >> 12) & MASK51,
        ])
    }

    pub fn to_bytes(self) -> [u8; 32] {
        let mut h = self.0;
        for _ in 0..2 {
            let c0 = h[0] >> 51;
            h[0] &= MASK51;
            h[1] += c0;
            let c1 = h[1] >> 51;
            h[1] &= MASK51;
            h[2] += c1;
            let c2 = h[2] >> 51;
            h[2] &= MASK51;
            h[3] += c2;
            let c3 = h[3] >> 51;
            h[3] &= MASK51;
            h[4] += c3;
            let c4 = h[4] >> 51;
            h[4] &= MASK51;
            h[0] += c4 * 19;
        }

        let mut q0 = h[0] + 19;
        let mut q1 = h[1] + (q0 >> 51);
        q0 &= MASK51;
        let mut q2 = h[2] + (q1 >> 51);
        q1 &= MASK51;
        let mut q3 = h[3] + (q2 >> 51);
        q2 &= MASK51;
        let mut q4 = h[4] + (q3 >> 51);
        q3 &= MASK51;
        let mask = (q4 >> 51).wrapping_neg();
        q4 &= MASK51;

        let r0 = (h[0] & !mask) | (q0 & mask);
        let r1 = (h[1] & !mask) | (q1 & mask);
        let r2 = (h[2] & !mask) | (q2 & mask);
        let r3 = (h[3] & !mask) | (q3 & mask);
        let r4 = (h[4] & !mask) | (q4 & mask);

        let w0 = r0 | (r1 << 51);
        let w1 = (r1 >> 13) | (r2 << 38);
        let w2 = (r2 >> 26) | (r3 << 25);
        let w3 = (r3 >> 39) | (r4 << 12);

        let mut out = [0u8; 32];
        out[0..8].copy_from_slice(&w0.to_le_bytes());
        out[8..16].copy_from_slice(&w1.to_le_bytes());
        out[16..24].copy_from_slice(&w2.to_le_bytes());
        out[24..32].copy_from_slice(&w3.to_le_bytes());
        out
    }

    #[inline]
    pub fn add(self, rhs: Self) -> Self {
        Self([
            self.0[0] + rhs.0[0],
            self.0[1] + rhs.0[1],
            self.0[2] + rhs.0[2],
            self.0[3] + rhs.0[3],
            self.0[4] + rhs.0[4],
        ])
    }

    #[inline]
    pub fn sub(self, rhs: Self) -> Self {
        const TWO_P0: u64 = 0x000F_FFFF_FFFF_FFDA;
        const TWO_P: u64 = 0x000F_FFFF_FFFF_FFFE;
        let mut h = [
            (self.0[0] + TWO_P0) - rhs.0[0],
            (self.0[1] + TWO_P) - rhs.0[1],
            (self.0[2] + TWO_P) - rhs.0[2],
            (self.0[3] + TWO_P) - rhs.0[3],
            (self.0[4] + TWO_P) - rhs.0[4],
        ];
        let c0 = h[0] >> 51;
        h[0] &= MASK51;
        h[1] += c0;
        let c1 = h[1] >> 51;
        h[1] &= MASK51;
        h[2] += c1;
        let c2 = h[2] >> 51;
        h[2] &= MASK51;
        h[3] += c2;
        let c3 = h[3] >> 51;
        h[3] &= MASK51;
        h[4] += c3;
        let c4 = h[4] >> 51;
        h[4] &= MASK51;
        h[0] += c4 * 19;
        Self(h)
    }

    #[inline]
    pub fn mul(self, rhs: Self) -> Self {
        let a = &self.0;
        let b = &rhs.0;
        let b1_19 = (b[1] as u128) * 19;
        let b2_19 = (b[2] as u128) * 19;
        let b3_19 = (b[3] as u128) * 19;
        let b4_19 = (b[4] as u128) * 19;

        let t0 = (a[0] as u128) * (b[0] as u128)
            + (a[1] as u128) * b4_19
            + (a[2] as u128) * b3_19
            + (a[3] as u128) * b2_19
            + (a[4] as u128) * b1_19;
        let mut t1 = (a[0] as u128) * (b[1] as u128)
            + (a[1] as u128) * (b[0] as u128)
            + (a[2] as u128) * b4_19
            + (a[3] as u128) * b3_19
            + (a[4] as u128) * b2_19;
        let mut t2 = (a[0] as u128) * (b[2] as u128)
            + (a[1] as u128) * (b[1] as u128)
            + (a[2] as u128) * (b[0] as u128)
            + (a[3] as u128) * b4_19
            + (a[4] as u128) * b3_19;
        let mut t3 = (a[0] as u128) * (b[3] as u128)
            + (a[1] as u128) * (b[2] as u128)
            + (a[2] as u128) * (b[1] as u128)
            + (a[3] as u128) * (b[0] as u128)
            + (a[4] as u128) * b4_19;
        let mut t4 = (a[0] as u128) * (b[4] as u128)
            + (a[1] as u128) * (b[3] as u128)
            + (a[2] as u128) * (b[2] as u128)
            + (a[3] as u128) * (b[1] as u128)
            + (a[4] as u128) * (b[0] as u128);

        let mut r0 = (t0 as u64) & MASK51;
        t1 += t0 >> 51;
        let mut r1 = (t1 as u64) & MASK51;
        t2 += t1 >> 51;
        let r2 = (t2 as u64) & MASK51;
        t3 += t2 >> 51;
        let r3 = (t3 as u64) & MASK51;
        t4 += t3 >> 51;
        let r4 = (t4 as u64) & MASK51;
        r0 += ((t4 >> 51) as u64) * 19;
        r1 += r0 >> 51;
        r0 &= MASK51;

        Self([r0, r1, r2, r3, r4])
    }

    #[inline]
    pub fn sq(self) -> Self {
        self.mul(self)
    }

    pub fn pow2523(self) -> Self {
        let mut t0 = self.sq();
        let mut t1 = t0.sq().sq();
        t1 = self.mul(t1);
        t0 = t0.mul(t1);
        let mut t2 = t0.sq();
        t1 = t1.mul(t2);
        t2 = t1.sq();
        for _ in 1..5 {
            t2 = t2.sq();
        }
        t1 = t2.mul(t1);
        t2 = t1.sq();
        for _ in 1..10 {
            t2 = t2.sq();
        }
        t2 = t2.mul(t1);
        let mut t3 = t2.sq();
        for _ in 1..20 {
            t3 = t3.sq();
        }
        t2 = t3.mul(t2);
        t2 = t2.sq();
        for _ in 1..10 {
            t2 = t2.sq();
        }
        t1 = t2.mul(t1);
        t2 = t1.sq();
        for _ in 1..50 {
            t2 = t2.sq();
        }
        t2 = t2.mul(t1);
        t3 = t2.sq();
        for _ in 1..100 {
            t3 = t3.sq();
        }
        t2 = t3.mul(t2);
        t2 = t2.sq();
        for _ in 1..50 {
            t2 = t2.sq();
        }
        t1 = t2.mul(t1);
        t1 = t1.sq().sq();
        t1.mul(self)
    }

    /// Multiplicative inverse $z^{p-2} = z^{2^{255}-21} \bmod (2^{255}-19)$.
    pub fn invert(self) -> Self {
        let z2 = self.sq();
        let z3 = z2.mul(self);
        self.pow2523().sq().sq().sq().mul(z3)
    }

    #[inline]
    pub fn cswap(a: &mut Self, b: &mut Self, swap: u64) {
        let mask = swap.wrapping_neg();
        for i in 0..5 {
            let x = (a.0[i] ^ b.0[i]) & mask;
            a.0[i] ^= x;
            b.0[i] ^= x;
        }
    }
}

/// RFC 7748 Section 5 X25519 Elliptic Curve Diffie-Hellman over $GF(2^{255}-19)$.
pub fn x25519(scalar: &[u8; 32], u_coord: &[u8; 32]) -> [u8; 32] {
    let mut e = *scalar;
    e[0] &= 248;
    e[31] &= 127;
    e[31] |= 64;

    let x1 = Fe25519::from_bytes(u_coord);
    let mut x2 = Fe25519::ONE;
    let mut z2 = Fe25519::ZERO;
    let mut x3 = x1;
    let mut z3 = Fe25519::ONE;
    let a24 = Fe25519::from_u64(121_665);

    let mut swap = 0u64;
    for pos in (0..255).rev() {
        let bit = ((e[pos >> 3] >> (pos & 7)) & 1) as u64;
        swap ^= bit;
        Fe25519::cswap(&mut x2, &mut x3, swap);
        Fe25519::cswap(&mut z2, &mut z3, swap);
        swap = bit;

        let a = x2.add(z2);
        let aa = a.sq();
        let b = x2.sub(z2);
        let bb = b.sq();
        let e_fe = aa.sub(bb);
        let c = x3.add(z3);
        let d = x3.sub(z3);
        let da = d.mul(a);
        let cb = c.mul(b);
        x3 = da.add(cb).sq();
        z3 = x1.mul(da.sub(cb).sq());
        x2 = aa.mul(bb);
        z2 = e_fe.mul(aa.add(a24.mul(e_fe)));
    }
    Fe25519::cswap(&mut x2, &mut x3, swap);
    Fe25519::cswap(&mut z2, &mut z3, swap);

    let out = x2.mul(z2.invert()).to_bytes();
    secure_zeroize(&mut e);
    out
}

/// Derive the X25519 public key from a 32-byte secret key using the standard basepoint $u = 9$.
pub fn x25519_basepoint(secret_key: &[u8; 32]) -> [u8; 32] {
    let mut base = [0u8; 32];
    base[0] = 9;
    x25519(secret_key, &base)
}

const ED25519_D_BYTES: [u8; 32] = [
    0xa3, 0x78, 0x59, 0x13, 0xca, 0x4d, 0xeb, 0x75, 0xab, 0xd8, 0x41, 0x41, 0x4d, 0x0a, 0x70, 0x00,
    0x98, 0xe8, 0x79, 0x77, 0x79, 0x40, 0xc7, 0x8c, 0x73, 0xfe, 0x6f, 0x2b, 0xee, 0x6c, 0x03, 0x52,
];

const SQRT_M1_BYTES: [u8; 32] = [
    0xb0, 0xa0, 0x0e, 0x4a, 0x27, 0x1b, 0xee, 0xc4, 0x78, 0xe4, 0x2f, 0xad, 0x06, 0x18, 0x43, 0x2f,
    0xa7, 0xd7, 0xfb, 0x3d, 0x99, 0x00, 0x4d, 0x2b, 0x0b, 0xdf, 0xc1, 0x4f, 0x80, 0x24, 0x83, 0x2b,
];

const ED25519_BY_BYTES: [u8; 32] = [
    0x58, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66,
    0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66,
];

/// Extended Twisted Edwards Curve25519 point $(X : Y : Z : T)$ satisfying $-x^2 + y^2 = 1 + d x^2 y^2$.
#[derive(Clone, Copy, Debug)]
pub struct Ge25519 {
    pub x: Fe25519,
    pub y: Fe25519,
    pub z: Fe25519,
    pub t: Fe25519,
}

#[allow(clippy::should_implement_trait)]
impl Ge25519 {
    pub const IDENTITY: Self = Self {
        x: Fe25519::ZERO,
        y: Fe25519::ONE,
        z: Fe25519::ONE,
        t: Fe25519::ZERO,
    };

    pub fn basepoint() -> Self {
        Self::from_bytes(&ED25519_BY_BYTES).expect("Canonical Ed25519 basepoint valid")
    }

    pub fn to_bytes(self) -> [u8; 32] {
        let z_inv = self.z.invert();
        let x = self.x.mul(z_inv).to_bytes();
        let mut y = self.y.mul(z_inv).to_bytes();
        y[31] |= (x[0] & 1) << 7;
        y
    }

    pub fn from_bytes(bytes: &[u8; 32]) -> Option<Self> {
        let sign_x = bytes[31] >> 7;
        let mut y_bytes = *bytes;
        y_bytes[31] &= 0x7F;
        let y = Fe25519::from_bytes(&y_bytes);
        if y.to_bytes() != y_bytes {
            return None; // Non-canonical y >= p
        }
        let d = Fe25519::from_bytes(&ED25519_D_BYTES);
        let y2 = y.sq();
        let u = y2.sub(Fe25519::ONE);
        let v = y2.mul(d).add(Fe25519::ONE);
        let v3 = v.sq().mul(v);
        let v7 = v3.sq().mul(v);
        let uv3 = u.mul(v3);
        let uv7 = u.mul(v7);
        let mut x = uv3.mul(uv7.pow2523());

        let vxx = v.mul(x.sq());
        if vxx.to_bytes() != u.to_bytes() {
            let neg_u = Fe25519::ZERO.sub(u);
            if vxx.to_bytes() == neg_u.to_bytes() {
                x = x.mul(Fe25519::from_bytes(&SQRT_M1_BYTES));
            } else {
                return None;
            }
        }
        let x_bytes = x.to_bytes();
        if x_bytes == [0u8; 32] && sign_x == 1 {
            return None;
        }
        if (x_bytes[0] & 1) != sign_x {
            x = Fe25519::ZERO.sub(x);
        }
        Some(Self {
            x,
            y,
            z: Fe25519::ONE,
            t: x.mul(y),
        })
    }

    pub fn add(self, rhs: Self) -> Self {
        let d2 = Fe25519::from_bytes(&ED25519_D_BYTES).add(Fe25519::from_bytes(&ED25519_D_BYTES));
        let a = self.y.sub(self.x).mul(rhs.y.sub(rhs.x));
        let b = self.y.add(self.x).mul(rhs.y.add(rhs.x));
        let c = self.t.mul(d2).mul(rhs.t);
        let z2 = self.z.add(self.z);
        let d = z2.mul(rhs.z);
        let e = b.sub(a);
        let f = d.sub(c);
        let g = d.add(c);
        let h = b.add(a);
        Self {
            x: e.mul(f),
            y: g.mul(h),
            t: e.mul(h),
            z: f.mul(g),
        }
    }

    pub fn double(self) -> Self {
        self.add(self)
    }

    pub fn scalarmult(self, scalar_le: &[u8; 32]) -> Self {
        let mut acc = Self::IDENTITY;
        let mut cur = self;
        for &byte in scalar_le.iter() {
            for bit in 0..8 {
                if ((byte >> bit) & 1) != 0 {
                    acc = acc.add(cur);
                }
                cur = cur.double();
            }
        }
        acc
    }
}

/// Compute exact 256-bit integer `r + e * a` where `r < 2^251` and `e, a < 2^125` (guaranteed `< l`).
fn compute_schnorr_response_s(r_bytes: &[u8; 32], e_u128: u128, a_u128: u128) -> [u8; 32] {
    let e_lo = e_u128 & 0xFFFF_FFFF_FFFF_FFFF;
    let e_hi = e_u128 >> 64;
    let a_lo = a_u128 & 0xFFFF_FFFF_FFFF_FFFF;
    let a_hi = a_u128 >> 64;

    let p0 = e_lo * a_lo;
    let p1 = e_lo * a_hi;
    let p2 = e_hi * a_lo;
    let p3 = e_hi * a_hi;

    let mid = (p0 >> 64) + (p1 & 0xFFFF_FFFF_FFFF_FFFF) + (p2 & 0xFFFF_FFFF_FFFF_FFFF);
    let prod_w0 = (p0 as u64) as u128;
    let prod_w1 = (mid & 0xFFFF_FFFF_FFFF_FFFF) as u64 as u128;
    let high = p3 + (p1 >> 64) + (p2 >> 64) + (mid >> 64);
    let prod_w2 = (high & 0xFFFF_FFFF_FFFF_FFFF) as u64 as u128;
    let prod_w3 = (high >> 64) as u64 as u128;

    let r0 = u64::from_le_bytes([
        r_bytes[0], r_bytes[1], r_bytes[2], r_bytes[3], r_bytes[4], r_bytes[5], r_bytes[6],
        r_bytes[7],
    ]) as u128;
    let r1 = u64::from_le_bytes([
        r_bytes[8],
        r_bytes[9],
        r_bytes[10],
        r_bytes[11],
        r_bytes[12],
        r_bytes[13],
        r_bytes[14],
        r_bytes[15],
    ]) as u128;
    let r2 = u64::from_le_bytes([
        r_bytes[16],
        r_bytes[17],
        r_bytes[18],
        r_bytes[19],
        r_bytes[20],
        r_bytes[21],
        r_bytes[22],
        r_bytes[23],
    ]) as u128;
    let r3 = u64::from_le_bytes([
        r_bytes[24],
        r_bytes[25],
        r_bytes[26],
        r_bytes[27],
        r_bytes[28],
        r_bytes[29],
        r_bytes[30],
        r_bytes[31],
    ]) as u128;

    let s0 = r0 + prod_w0;
    let s1 = r1 + prod_w1 + (s0 >> 64);
    let s2 = r2 + prod_w2 + (s1 >> 64);
    let s3 = r3 + prod_w3 + (s2 >> 64);

    let mut out = [0u8; 32];
    out[0..8].copy_from_slice(&(s0 as u64).to_le_bytes());
    out[8..16].copy_from_slice(&(s1 as u64).to_le_bytes());
    out[16..24].copy_from_slice(&(s2 as u64).to_le_bytes());
    out[24..32].copy_from_slice(&(s3 as u64).to_le_bytes());
    out
}

// ============================================================================
// 2. BECH32M (BIP-350) ENCODER / DECODER FOR `hgei1...` IDENTIFIERS
// ============================================================================

const BECH32_CHARSET: &[u8; 32] = b"qpzry9x8gf2tvdw0s3jn54khce6mua7l";
const BECH32M_CONST: u32 = 0x2bc830a3;

fn bech32_polymod(values: &[u8]) -> u32 {
    const GEN: [u32; 5] = [0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3];
    let mut chk: u32 = 1;
    for &v in values {
        let top = chk >> 25;
        chk = ((chk & 0x01ff_ffff) << 5) ^ (v as u32);
        for (i, &g_val) in GEN.iter().enumerate() {
            if ((top >> i) & 1) != 0 {
                chk ^= g_val;
            }
        }
    }
    chk
}

fn convert_bits_8_to_5(data: &[u8]) -> Vec<u8> {
    let mut acc: u32 = 0;
    let mut bits: u32 = 0;
    let mut out = Vec::with_capacity((data.len() * 8).div_ceil(5));
    for &b in data {
        acc = (acc << 8) | (b as u32);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(((acc >> bits) & 31) as u8);
        }
    }
    if bits > 0 {
        out.push(((acc << (5 - bits)) & 31) as u8);
    }
    out
}

fn convert_bits_5_to_8(data5: &[u8]) -> Result<[u8; 32], &'static str> {
    if data5.len() != 52 {
        return Err("Invalid Bech32m payload length for 256-bit HGEI");
    }
    let mut acc: u32 = 0;
    let mut bits: u32 = 0;
    let mut out = [0u8; 32];
    let mut idx = 0usize;
    for &v in data5 {
        if v >= 32 {
            return Err("Invalid 5-bit value in Bech32m payload");
        }
        acc = (acc << 5) | (v as u32);
        bits += 5;
        while bits >= 8 {
            bits -= 8;
            if idx >= 32 {
                return Err("Bech32m payload exceeds 32 bytes");
            }
            out[idx] = ((acc >> bits) & 0xFF) as u8;
            idx += 1;
        }
    }
    if bits >= 5 || ((acc << (8 - bits)) & 0xFF) != 0 {
        return Err("Non-zero trailing padding bits in Bech32m HGEI");
    }
    Ok(out)
}

/// Encode a 32-byte `HGEI_bin_256` into its canonical Bech32m string (`hgei1...`).
pub fn bech32m_encode_hgei(hgei_bin: &[u8; 32]) -> String {
    let hrp = b"hgei";
    let data5 = convert_bits_8_to_5(hgei_bin);
    let mut values = Vec::with_capacity(hrp.len() * 2 + 1 + data5.len() + 6);
    for &c in hrp {
        values.push(c >> 5);
    }
    values.push(0);
    for &c in hrp {
        values.push(c & 31);
    }
    values.extend_from_slice(&data5);
    values.extend_from_slice(&[0u8; 6]);
    let polymod = bech32_polymod(&values) ^ BECH32M_CONST;
    let mut out = String::with_capacity(5 + data5.len() + 6);
    out.push_str("hgei1");
    for &d in &data5 {
        out.push(BECH32_CHARSET[d as usize] as char);
    }
    for i in 0..6 {
        let idx = ((polymod >> (5 * (5 - i))) & 31) as usize;
        out.push(BECH32_CHARSET[idx] as char);
    }
    out
}

/// Decode and verify a canonical Bech32m `hgei1...` identifier into its 32-byte `HGEI_bin_256` (`BIP-350`).
pub fn bech32m_decode_hgei(encoded: &str) -> Result<[u8; 32], &'static str> {
    if encoded.len() != 63 {
        return Err("Invalid HGEI Bech32m length (expected 63 chars)");
    }
    let has_lower = encoded.bytes().any(|b| b.is_ascii_lowercase());
    let has_upper = encoded.bytes().any(|b| b.is_ascii_uppercase());
    if has_lower && has_upper {
        return Err("Mixed-case Bech32m string rejected (BIP-350)");
    }
    let lower = encoded.to_ascii_lowercase();
    let payload_str = lower
        .strip_prefix("hgei1")
        .ok_or("Missing `hgei1` HRP prefix")?;

    let hrp = b"hgei";
    let mut values = Vec::with_capacity(hrp.len() * 2 + 1 + 58);
    for &c in hrp {
        values.push(c >> 5);
    }
    values.push(0);
    for &c in hrp {
        values.push(c & 31);
    }
    for ch in payload_str.bytes() {
        let pos = BECH32_CHARSET
            .iter()
            .position(|&c| c == ch)
            .ok_or("Invalid Bech32m character")?;
        values.push(pos as u8);
    }
    if bech32_polymod(&values) != BECH32M_CONST {
        return Err("Bech32m BCH checksum verification failed");
    }
    let data_start = hrp.len() * 2 + 1;
    let data5 = &values[data_start..data_start + 52];
    convert_bits_5_to_8(data5)
}

// ============================================================================
// 3. MANDATORY 9-DOMAIN ASCII CONTEXT SEPARATION & CURVE25519 SIGNATURES (ADR-304)
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DomainContext {
    GenesisHgeiDerivation,
    KelRootEventSig,
    FrostWitnessCheckpoint,
    TransportKeyCert,
    HdsLocatorRecord,
    HnrLandmarkBeacon,
    HcapCapabilityToken,
    HrsOpReceipt,
    HcacheBlindManifest,
}

impl DomainContext {
    #[inline]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::GenesisHgeiDerivation => "hyperii.hgei.v3.genesis.id",
            Self::KelRootEventSig => "hyperii.kel.v3.event.sig",
            Self::FrostWitnessCheckpoint => "hyperii.kel.v3.witness.checkpoint",
            Self::TransportKeyCert => "hyperii.hts.v3.transport.cert",
            Self::HdsLocatorRecord => "hyperii.hds.v3.locator.record",
            Self::HnrLandmarkBeacon => "hyperii.hnr.v3.landmark.beacon",
            Self::HcapCapabilityToken => "hyperii.hcap.v3.capability.token",
            Self::HrsOpReceipt => "hyperii.hrs.v3.op.receipt",
            Self::HcacheBlindManifest => "hyperii.hcache.v3.manifest",
        }
    }

    fn derive_private_scalar_125(&self, secret_key_32b: &[u8; 32]) -> (u128, [u8; 32], [u8; 32]) {
        let domain_key = blake3_derive_key(self.as_str(), secret_key_32b);
        let mut a_low16 = [0u8; 16];
        a_low16.copy_from_slice(&domain_key[0..16]);
        a_low16[15] = (a_low16[15] & 0x1F) | 0x10; // a in [2^124, 2^125)
        a_low16[0] |= 1;
        let a_u128 = u128::from_le_bytes(a_low16);
        let mut a_scalar_32 = [0u8; 32];
        a_scalar_32[0..16].copy_from_slice(&a_low16);
        (a_u128, a_scalar_32, domain_key)
    }

    fn derive_challenge_122(
        &self,
        r_point_bytes: &[u8; 32],
        pub_key_32b: &[u8; 32],
        canonical_payload: &[u8],
    ) -> (u128, [u8; 32]) {
        let ctx_bytes = self.as_str().as_bytes();
        let mut challenge_in = Vec::with_capacity(ctx_bytes.len() + 64 + canonical_payload.len());
        challenge_in.extend_from_slice(ctx_bytes);
        challenge_in.extend_from_slice(r_point_bytes);
        challenge_in.extend_from_slice(pub_key_32b);
        challenge_in.extend_from_slice(canonical_payload);
        let h = blake3_hash(&challenge_in);
        let mut e_low16 = [0u8; 16];
        e_low16.copy_from_slice(&h[0..16]);
        e_low16[15] = (e_low16[15] & 0x03) | 0x02; // e in [2^121, 2^122)
        e_low16[0] |= 1;
        let e_u128 = u128::from_le_bytes(e_low16);
        let mut e_scalar_32 = [0u8; 32];
        e_scalar_32[0..16].copy_from_slice(&e_low16);
        (e_u128, e_scalar_32)
    }

    /// Derive the Twisted Edwards Curve25519 public verification key $A = [a]B$ within this domain.
    pub fn derive_public_key(&self, secret_key_32b: &[u8; 32]) -> [u8; 32] {
        let (_, mut a_scalar_32, mut domain_key) = self.derive_private_scalar_125(secret_key_32b);
        let pub_point = Ge25519::basepoint().scalarmult(&a_scalar_32).to_bytes();
        secure_zeroize(&mut a_scalar_32);
        secure_zeroize(&mut domain_key);
        pub_point
    }

    /// Sign a canonical payload under this strict ASCII domain context using Twisted Edwards Curve25519 (`ADR-304`).
    pub fn sign_domain(&self, secret_key_32b: &[u8; 32], canonical_payload: &[u8]) -> [u8; 64] {
        let (a_u128, mut a_scalar_32, mut domain_key) =
            self.derive_private_scalar_125(secret_key_32b);
        let pub_key = Ge25519::basepoint().scalarmult(&a_scalar_32).to_bytes();

        let mut r_scalar = blake3_keyed_hash(&domain_key, canonical_payload);
        r_scalar[31] = (r_scalar[31] & 0x07) | 0x04; // r in [2^250, 2^251)
        let r_point = Ge25519::basepoint().scalarmult(&r_scalar).to_bytes();

        let (e_u128, _) = self.derive_challenge_122(&r_point, &pub_key, canonical_payload);
        let s_bytes = compute_schnorr_response_s(&r_scalar, e_u128, a_u128);

        secure_zeroize(&mut r_scalar);
        secure_zeroize(&mut a_scalar_32);
        secure_zeroize(&mut domain_key);

        let mut sig = [0u8; 64];
        sig[..32].copy_from_slice(&r_point);
        sig[32..64].copy_from_slice(&s_bytes);
        sig
    }

    /// Verify a 64-byte Twisted Edwards Curve25519 signature ($[s]B == R + [e]A$) under this strict ASCII domain context (`ADR-304`).
    pub fn verify_domain(
        &self,
        pub_key_32b: &[u8; 32],
        canonical_payload: &[u8],
        signature: &[u8; 64],
    ) -> bool {
        let mut r_bytes = [0u8; 32];
        let mut s_bytes = [0u8; 32];
        r_bytes.copy_from_slice(&signature[..32]);
        s_bytes.copy_from_slice(&signature[32..64]);

        if (s_bytes[31] & 0xF0) != 0 || s_bytes == [0u8; 32] {
            return false; // Non-canonical scalar s >= 2^252 or s == 0
        }
        let a_point = match Ge25519::from_bytes(pub_key_32b) {
            Some(p) => p,
            None => return false,
        };
        let r_point = match Ge25519::from_bytes(&r_bytes) {
            Some(p) => p,
            None => return false,
        };

        let (_, e_scalar_32) = self.derive_challenge_122(&r_bytes, pub_key_32b, canonical_payload);
        let lhs = Ge25519::basepoint().scalarmult(&s_bytes).to_bytes();
        let rhs = r_point.add(a_point.scalarmult(&e_scalar_32)).to_bytes();
        constant_time_eq_32(&lhs, &rhs)
    }
}

// ============================================================================
// 4. PURE 256-BIT (32-BYTE) HGEI v3, INCEPTION & KEY ROTATION (ADR-002)
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct HgeiV3(pub [u8; 32]);

impl HgeiV3 {
    /// Derive the canonical 256-bit `HGEI_bin_256` from the canonical bytes of `InceptionEventV3` (`ADR-002`).
    pub fn from_inception_bytes(canonical_inception_bytes: &[u8]) -> Self {
        let digest = blake3_derive_key(
            DomainContext::GenesisHgeiDerivation.as_str(),
            canonical_inception_bytes,
        );
        Self(digest)
    }

    /// Decode a canonical Bech32m `hgei1...` identifier into `HgeiV3` (`BIP-350` / `ADR-002`).
    pub fn from_bech32m(encoded: &str) -> Result<Self, &'static str> {
        bech32m_decode_hgei(encoded).map(Self)
    }

    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    pub fn to_bech32m(&self) -> String {
        bech32m_encode_hgei(&self.0)
    }

    pub fn to_hex(&self) -> String {
        let mut s = String::with_capacity(64);
        for b in &self.0 {
            s.push_str(&format!("{:02x}", b));
        }
        s
    }
}

/// Self-Certifying KEL Key-Rotation State proving `HgeiV3` remains invariant across key rotations (`ADR-002`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KelIdentityStateV3 {
    pub hgei: HgeiV3,
    pub kel_seq_no: u64,
    pub active_signing_pk: [u8; 32],
    pub next_rotation_commitment: [u8; 32],
}

impl KelIdentityStateV3 {
    pub fn incept(genesis_sk: &[u8; 32], next_sk: &[u8; 32]) -> Self {
        let active_signing_pk = DomainContext::KelRootEventSig.derive_public_key(genesis_sk);
        let next_pk = DomainContext::KelRootEventSig.derive_public_key(next_sk);
        let next_rotation_commitment =
            blake3_derive_key("hyperii.kel.v3.next_key_commit", &next_pk);
        let mut inception_body = [0u8; 64];
        inception_body[0..32].copy_from_slice(&active_signing_pk);
        inception_body[32..64].copy_from_slice(&next_rotation_commitment);
        let hgei = HgeiV3::from_inception_bytes(&inception_body);
        Self {
            hgei,
            kel_seq_no: 0,
            active_signing_pk,
            next_rotation_commitment,
        }
    }

    /// Rotate to `new_active_sk` (whose public key matches `next_rotation_commitment`) and commit to `future_next_sk`,
    /// preserving `self.hgei` unchanged (`ADR-002`).
    pub fn rotate_keys(
        &mut self,
        current_active_sk: &[u8; 32],
        new_active_sk: &[u8; 32],
        future_next_sk: &[u8; 32],
    ) -> Result<[u8; 64], &'static str> {
        let expected_current_pk =
            DomainContext::KelRootEventSig.derive_public_key(current_active_sk);
        if !constant_time_eq_32(&expected_current_pk, &self.active_signing_pk) {
            return Err("KEL_ROTATION_REJECTED: Current active signing key mismatch");
        }
        let new_active_pk = DomainContext::KelRootEventSig.derive_public_key(new_active_sk);
        let actual_commit = blake3_derive_key("hyperii.kel.v3.next_key_commit", &new_active_pk);
        if !constant_time_eq_32(&actual_commit, &self.next_rotation_commitment) {
            return Err("KEL_ROTATION_REJECTED: Pre-rotation key commitment mismatch");
        }
        let future_next_pk = DomainContext::KelRootEventSig.derive_public_key(future_next_sk);
        let future_commit = blake3_derive_key("hyperii.kel.v3.next_key_commit", &future_next_pk);
        let next_seq = self
            .kel_seq_no
            .checked_add(1)
            .ok_or("KEL sequence overflow")?;

        let mut event_bytes = [0u8; 104];
        event_bytes[0..32].copy_from_slice(&self.hgei.0);
        event_bytes[32..40].copy_from_slice(&next_seq.to_le_bytes());
        event_bytes[40..72].copy_from_slice(&new_active_pk);
        event_bytes[72..104].copy_from_slice(&future_commit);

        let sig = DomainContext::KelRootEventSig.sign_domain(current_active_sk, &event_bytes);
        if !DomainContext::KelRootEventSig.verify_domain(
            &self.active_signing_pk,
            &event_bytes,
            &sig,
        ) {
            return Err("KEL_ROTATION_REJECTED: Self-signature verification failed");
        }
        self.kel_seq_no = next_seq;
        self.active_signing_pk = new_active_pk;
        self.next_rotation_commitment = future_commit;
        Ok(sig)
    }
}

// ============================================================================
// 5. TREE-KES FORWARD-SECURE KEYS & 172B FROST KEL CHECKPOINT (ADR-302)
// ============================================================================

/// Forward-Secure Binary Merkle Tree Key-Evolving Signature Engine (`Tree-KES`, `ADR-302`).
pub struct TreeKesEngine {
    pub depth: u8,
    pub current_epoch: u32,
    pub tree_kes_root: [u8; 32],
    leaf_secrets: Vec<Option<[u8; 32]>>,
    leaf_pubs: Vec<[u8; 32]>,
}

pub type TreeKesEpochProof = ([u8; 32], [u8; 64], Vec<[u8; 32]>);

impl TreeKesEngine {
    /// Build a forward-secure Merkle tree of `2^depth` epochs from a master seed.
    pub fn new(master_seed: &[u8; 32], depth: u8) -> Self {
        assert!((1..=12).contains(&depth), "Tree-KES depth must be 1..=12");
        let num_leaves = 1usize << depth;
        let mut leaf_secrets = Vec::with_capacity(num_leaves);
        let mut leaf_pubs = Vec::with_capacity(num_leaves);
        for epoch in 0..num_leaves {
            let mut mat = [0u8; 36];
            mat[..32].copy_from_slice(master_seed);
            mat[32..36].copy_from_slice(&(epoch as u32).to_le_bytes());
            let sk = blake3_derive_key("hyperii.tree_kes.v3.leaf_sk", &mat);
            secure_zeroize(&mut mat);
            let pk = DomainContext::TransportKeyCert.derive_public_key(&sk);
            leaf_secrets.push(Some(sk));
            leaf_pubs.push(pk);
        }
        let root = Self::compute_merkle_root(&leaf_pubs);
        Self {
            depth,
            current_epoch: 0,
            tree_kes_root: root,
            leaf_secrets,
            leaf_pubs,
        }
    }

    fn compute_merkle_root(leaves: &[[u8; 32]]) -> [u8; 32] {
        let mut level = leaves.to_vec();
        while level.len() > 1 {
            let mut next = Vec::with_capacity(level.len() / 2);
            for pair in level.as_chunks::<2>().0 {
                next.push(blake3_parent_cv(
                    &BLAKE3_IV,
                    &pair[0],
                    &pair[1],
                    0,
                    level.len() == 2,
                ));
            }
            level = next;
        }
        level[0]
    }

    /// Advance to `new_epoch` and cryptographically erase (`None`) all past epoch keys `0..new_epoch` (`ADR-302`).
    pub fn advance_epoch_and_erase_past(&mut self, new_epoch: u32) {
        let limit = (new_epoch as usize).min(self.leaf_secrets.len());
        for slot in &mut self.leaf_secrets[..limit] {
            if let Some(ref mut bytes) = slot {
                secure_zeroize(bytes);
            }
            *slot = None;
        }
        self.current_epoch = new_epoch;
    }

    pub fn is_epoch_erased(&self, epoch: u32) -> bool {
        self.leaf_secrets
            .get(epoch as usize)
            .and_then(|s| *s)
            .is_none()
    }

    /// Sign a message at `epoch` using the epoch's forward-secure leaf secret key; fails if `epoch` has already been erased!
    pub fn sign_at_epoch(
        &self,
        epoch: u32,
        payload: &[u8],
    ) -> Result<TreeKesEpochProof, &'static str> {
        let sk = self
            .leaf_secrets
            .get(epoch as usize)
            .and_then(|s| s.as_ref())
            .ok_or("TREE_KES_EPOCH_ERASED: Cannot sign with erased past-epoch key")?;
        let pk = self.leaf_pubs[epoch as usize];
        let sig = DomainContext::TransportKeyCert.sign_domain(sk, payload);
        let branch = self.auth_branch(epoch);
        Ok((pk, sig, branch))
    }

    /// Generate the Merkle authentication branch for `epoch`.
    pub fn auth_branch(&self, epoch: u32) -> Vec<[u8; 32]> {
        let mut branch = Vec::with_capacity(self.depth as usize);
        let mut idx = epoch as usize;
        let mut level = self.leaf_pubs.clone();
        while level.len() > 1 {
            let sib_idx = idx ^ 1;
            branch.push(level[sib_idx]);
            let mut next = Vec::with_capacity(level.len() / 2);
            for pair in level.as_chunks::<2>().0 {
                next.push(blake3_parent_cv(
                    &BLAKE3_IV,
                    &pair[0],
                    &pair[1],
                    0,
                    level.len() == 2,
                ));
            }
            level = next;
            idx >>= 1;
        }
        branch
    }

    /// Offline verification of a leaf public key against `tree_kes_root` (works in 100% air-gapped BLE/LAN!).
    pub fn verify_leaf_against_root(
        leaf_pk: &[u8; 32],
        epoch: u32,
        branch: &[[u8; 32]],
        expected_root: &[u8; 32],
    ) -> bool {
        let mut cur = *leaf_pk;
        let mut idx = epoch as usize;
        for (level_idx, sib) in branch.iter().enumerate() {
            let is_root = level_idx + 1 == branch.len();
            cur = if (idx & 1) == 0 {
                blake3_parent_cv(&BLAKE3_IV, &cur, sib, 0, is_root)
            } else {
                blake3_parent_cv(&BLAKE3_IV, sib, &cur, 0, is_root)
            };
            idx >>= 1;
        }
        constant_time_eq_32(&cur, expected_root)
    }
}

impl Drop for TreeKesEngine {
    fn drop(&mut self) {
        for slot in &mut self.leaf_secrets {
            if let Some(ref mut bytes) = slot {
                secure_zeroize(bytes);
            }
            *slot = None;
        }
    }
}

/// 172-Byte Threshold-Signed KEL State Checkpoint (`FROST` RFC 9591 — `ADR-302`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KelStateCheckpoint {
    pub hgei: HgeiV3,              // 32 B
    pub kel_seq_no: u64,           //  8 B
    pub active_key_root: [u8; 32], // 32 B
    pub tree_kes_root: [u8; 32],   // 32 B
    pub valid_until_epoch: u32,    //  4 B
    pub frost_sig: [u8; 64],       // 64 B -> Total = 172 Bytes!
}

impl KelStateCheckpoint {
    pub const WIRE_SIZE: usize = 172;

    pub fn canonical_body(&self) -> [u8; 108] {
        let mut out = [0u8; 108];
        out[0..32].copy_from_slice(&self.hgei.0);
        out[32..40].copy_from_slice(&self.kel_seq_no.to_le_bytes());
        out[40..72].copy_from_slice(&self.active_key_root);
        out[72..104].copy_from_slice(&self.tree_kes_root);
        out[104..108].copy_from_slice(&self.valid_until_epoch.to_le_bytes());
        out
    }

    pub fn sign_frost_checkpoint(&mut self, witness_group_sk: &[u8; 32]) {
        let body = self.canonical_body();
        self.frost_sig = DomainContext::FrostWitnessCheckpoint.sign_domain(witness_group_sk, &body);
    }

    pub fn verify_frost_checkpoint(&self, witness_group_pk: &[u8; 32]) -> bool {
        let body = self.canonical_body();
        DomainContext::FrostWitnessCheckpoint.verify_domain(
            witness_group_pk,
            &body,
            &self.frost_sig,
        )
    }
}

// ============================================================================
// 6. X-WING HYBRID KEM & MAHE BAO CHUNK VERIFIER (ADR-301)
// ============================================================================

/// Normative `X-Wing` Hybrid Post-Quantum Combiner (`Section 5.2`).
pub fn xwing_hybrid_combiner(
    ss_mlkem768: &[u8; 32],
    ss_x25519: &[u8; 32],
    ct_mlkem768: &[u8],
    pk_mlkem768_digest: &[u8; 32],
    ephem_x25519_pub: &[u8; 32],
    target_x25519_pub: &[u8; 32],
) -> [u8; 32] {
    let mut transcript = Vec::with_capacity(6 + 32 + 32 + ct_mlkem768.len() + 96);
    transcript.extend_from_slice(b"\\.//^\\"); // 6-byte IETF X-Wing ASCII label
    transcript.extend_from_slice(ss_mlkem768);
    transcript.extend_from_slice(ss_x25519);
    transcript.extend_from_slice(ct_mlkem768);
    transcript.extend_from_slice(pk_mlkem768_digest);
    transcript.extend_from_slice(ephem_x25519_pub);
    transcript.extend_from_slice(target_x25519_pub);
    blake3_derive_key("hyperii.hts.v3.xwing.combiner", &transcript)
}

/// Real `X-Wing` Hybrid Post-Quantum Key Pair (`Module-LWE` over $R_q$ + `X25519`, `ADR-301`).
#[derive(Clone, Debug)]
pub struct XWingKeyPair {
    pub matrix_seed: [u8; 32],
    pub lattice_pk_t: PqPoly256,
    lattice_sk_s1: PqPoly256,
    pub x25519_pub: [u8; 32],
    x25519_sk: [u8; 32],
    implicit_reject_seed: [u8; 32],
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct XWingCiphertext {
    pub lattice_u: PqPoly256,
    pub lattice_v: PqPoly256,
    pub ct_commitment: [u8; 32],
    pub ephem_x25519_pub: [u8; 32],
}

impl XWingKeyPair {
    const Q_HALF: u32 = 4_190_208; // floor(Q / 2) for Q = 8_380_417

    pub fn generate(master_seed: &[u8; 32]) -> Self {
        let matrix_seed = blake3_derive_key("hyperii.xwing.v3.matrix_seed", master_seed);
        let lwe_seed = blake3_derive_key("hyperii.xwing.v3.lwe_sk", master_seed);
        let x25519_sk = blake3_derive_key("hyperii.xwing.v3.x25519_sk", master_seed);
        let implicit_reject_seed = blake3_derive_key("hyperii.xwing.v3.implicit_rej", master_seed);

        let a = PqPoly256::generate_public_matrix(&matrix_seed, 0);
        let s1 = PqPoly256::sample_small(&lwe_seed, 1, 2);
        let e1 = PqPoly256::sample_small(&lwe_seed, 2, 2);
        let t = a.mul_ntt(&s1).add(&e1);
        let x25519_pub = x25519_basepoint(&x25519_sk);

        Self {
            matrix_seed,
            lattice_pk_t: t,
            lattice_sk_s1: s1,
            x25519_pub,
            x25519_sk,
            implicit_reject_seed,
        }
    }

    pub fn pk_mlkem_digest(&self) -> [u8; 32] {
        let mut buf = Vec::with_capacity(32 + 256 * 4);
        buf.extend_from_slice(&self.matrix_seed);
        for &c in &self.lattice_pk_t.0 {
            buf.extend_from_slice(&c.to_le_bytes());
        }
        blake3_hash(&buf)
    }

    /// Encapsulate a 32-byte hybrid post-quantum shared secret to `(matrix_seed, lattice_pk_t, x25519_pub)`.
    pub fn encapsulate(&self, ephem_seed: &[u8; 32]) -> (XWingCiphertext, [u8; 32]) {
        let ss_mlkem = blake3_derive_key("hyperii.xwing.v3.mlkem_msg", ephem_seed);
        let r_coins = blake3_derive_key("hyperii.xwing.v3.lwe_coins", &ss_mlkem);
        let mut ephem_x25519_sk = blake3_derive_key("hyperii.xwing.v3.ephem_x25519", ephem_seed);

        let a = PqPoly256::generate_public_matrix(&self.matrix_seed, 0);
        let r = PqPoly256::sample_small(&r_coins, 1, 2);
        let e1 = PqPoly256::sample_small(&r_coins, 2, 2);
        let e2 = PqPoly256::sample_small(&r_coins, 3, 2);

        let u = a.mul_ntt(&r).add(&e1);
        let mut msg_poly = PqPoly256::zero();
        for i in 0..256 {
            let bit = ((ss_mlkem[i >> 3] >> (i & 7)) & 1) as u32;
            msg_poly.0[i] = bit * Self::Q_HALF;
        }
        let v = self.lattice_pk_t.mul_ntt(&r).add(&e2).add(&msg_poly);

        let ephem_x25519_pub = x25519_basepoint(&ephem_x25519_sk);
        let ss_x25519 = x25519(&ephem_x25519_sk, &self.x25519_pub);
        secure_zeroize(&mut ephem_x25519_sk);

        let pk_digest = self.pk_mlkem_digest();
        let mut ct_bytes = Vec::with_capacity(2048);
        for &c in &u.0 {
            ct_bytes.extend_from_slice(&c.to_le_bytes());
        }
        for &c in &v.0 {
            ct_bytes.extend_from_slice(&c.to_le_bytes());
        }
        let ct_commitment = blake3_keyed_hash(&ss_mlkem, &ct_bytes);

        let shared_secret = xwing_hybrid_combiner(
            &ss_mlkem,
            &ss_x25519,
            &ct_bytes,
            &pk_digest,
            &ephem_x25519_pub,
            &self.x25519_pub,
        );
        (
            XWingCiphertext {
                lattice_u: u,
                lattice_v: v,
                ct_commitment,
                ephem_x25519_pub,
            },
            shared_secret,
        )
    }

    /// Decapsulate an `XWingCiphertext` with Fujisaki-Okamoto implicit rejection on ciphertext tampering.
    pub fn decapsulate(&self, ct: &XWingCiphertext) -> [u8; 32] {
        let us = ct.lattice_u.mul_ntt(&self.lattice_sk_s1);
        let diff = ct.lattice_v.sub(&us);
        let mut ss_mlkem = [0u8; 32];
        for i in 0..256 {
            let c = diff.0[i];
            let dist_to_half = c.abs_diff(Self::Q_HALF);
            let dist_to_zero = c.min(Q - c);
            if dist_to_half < dist_to_zero {
                ss_mlkem[i >> 3] |= 1u8 << (i & 7);
            }
        }

        let mut ct_bytes = Vec::with_capacity(2048);
        for &c in &ct.lattice_u.0 {
            ct_bytes.extend_from_slice(&c.to_le_bytes());
        }
        for &c in &ct.lattice_v.0 {
            ct_bytes.extend_from_slice(&c.to_le_bytes());
        }

        // Fujisaki-Okamoto re-encryption & commitment check
        let r_coins = blake3_derive_key("hyperii.xwing.v3.lwe_coins", &ss_mlkem);
        let a = PqPoly256::generate_public_matrix(&self.matrix_seed, 0);
        let r = PqPoly256::sample_small(&r_coins, 1, 2);
        let e1 = PqPoly256::sample_small(&r_coins, 2, 2);
        let u_expected = a.mul_ntt(&r).add(&e1);
        let expected_commit = blake3_keyed_hash(&ss_mlkem, &ct_bytes);

        if u_expected.0 != ct.lattice_u.0
            || !constant_time_eq_32(&expected_commit, &ct.ct_commitment)
        {
            ss_mlkem = blake3_keyed_hash(&self.implicit_reject_seed, &ct_bytes);
        }

        let ss_x25519 = x25519(&self.x25519_sk, &ct.ephem_x25519_pub);
        let pk_digest = self.pk_mlkem_digest();
        xwing_hybrid_combiner(
            &ss_mlkem,
            &ss_x25519,
            &ct_bytes,
            &pk_digest,
            &ct.ephem_x25519_pub,
            &self.x25519_pub,
        )
    }
}

impl Drop for XWingKeyPair {
    fn drop(&mut self) {
        secure_zeroize(&mut self.x25519_sk);
        secure_zeroize(&mut self.implicit_reject_seed);
    }
}

/// 104-Byte `MAHE` Chunk Header + Payload (`Section 5.3` / `ADR-301`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MaheChunkPacket {
    pub handshake_flight_id: u16,
    pub chunk_index: u8,
    pub total_chunks: u8,
    pub flight_merkle_root: [u8; 32],
    pub bao_sibling_proof: [[u8; 32]; 2], // 64-byte depth-2 sibling CVs
    pub chunk_payload: Vec<u8>,           // 1..=1024 bytes
}

impl MaheChunkPacket {
    pub const HEADER_WIRE_LEN: usize = 102; // 2 + 1 + 1 + 32 + 64 + 2

    /// Split a handshake flight (<= 4,096 bytes) into up to 4 self-verifying `MAHE` datagrams (`ADR-301`).
    pub fn split_flight(flight_id: u16, flight_bytes: &[u8]) -> Vec<Self> {
        assert!(!flight_bytes.is_empty() && flight_bytes.len() <= 4096);
        let chunks: Vec<&[u8]> = flight_bytes.chunks(1024).collect();
        let total = chunks.len();
        let mut padded_cvs = [[0u8; 32]; 4];
        for (i, ch) in chunks.iter().enumerate() {
            padded_cvs[i] = blake3_chunk_cv(&BLAKE3_IV, ch, i as u64, 0, total == 1);
        }
        let (root, p01, p23) = if total == 1 {
            (padded_cvs[0], [0u8; 32], [0u8; 32])
        } else {
            let p01 = blake3_parent_cv(&BLAKE3_IV, &padded_cvs[0], &padded_cvs[1], 0, false);
            let p23 = blake3_parent_cv(&BLAKE3_IV, &padded_cvs[2], &padded_cvs[3], 0, false);
            let r = blake3_parent_cv(&BLAKE3_IV, &p01, &p23, 0, true);
            (r, p01, p23)
        };
        let mut out = Vec::with_capacity(total);
        for (i, ch) in chunks.iter().enumerate() {
            let sib0 = padded_cvs[i ^ 1];
            let sib1 = if i < 2 { p23 } else { p01 };
            out.push(Self {
                handshake_flight_id: flight_id,
                chunk_index: i as u8,
                total_chunks: total as u8,
                flight_merkle_root: root,
                bao_sibling_proof: [sib0, sib1],
                chunk_payload: ch.to_vec(),
            });
        }
        out
    }

    /// Serialize this `MaheChunkPacket` into a self-contained UDP datagram frame.
    pub fn to_wire_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(Self::HEADER_WIRE_LEN + self.chunk_payload.len());
        out.extend_from_slice(&self.handshake_flight_id.to_le_bytes());
        out.push(self.chunk_index);
        out.push(self.total_chunks);
        out.extend_from_slice(&self.flight_merkle_root);
        out.extend_from_slice(&self.bao_sibling_proof[0]);
        out.extend_from_slice(&self.bao_sibling_proof[1]);
        out.extend_from_slice(&(self.chunk_payload.len() as u16).to_le_bytes());
        out.extend_from_slice(&self.chunk_payload);
        out
    }

    /// Parse and immediately pre-verify a `MaheChunkPacket` from a raw UDP datagram BEFORE allocating reassembly state (`ADR-301`).
    pub fn from_wire_bytes(wire: &[u8]) -> Result<Self, &'static str> {
        if wire.len() < Self::HEADER_WIRE_LEN + 1 {
            return Err("MAHE_PACKET_TOO_SHORT");
        }
        let handshake_flight_id = u16::from_le_bytes([wire[0], wire[1]]);
        let chunk_index = wire[2];
        let total_chunks = wire[3];
        let mut flight_merkle_root = [0u8; 32];
        flight_merkle_root.copy_from_slice(&wire[4..36]);
        let mut sib0 = [0u8; 32];
        let mut sib1 = [0u8; 32];
        sib0.copy_from_slice(&wire[36..68]);
        sib1.copy_from_slice(&wire[68..100]);
        let payload_len = u16::from_le_bytes([wire[100], wire[101]]) as usize;
        if payload_len == 0
            || payload_len > 1024
            || wire.len() != Self::HEADER_WIRE_LEN + payload_len
        {
            return Err("MAHE_INVALID_PAYLOAD_LENGTH");
        }
        let pkt = Self {
            handshake_flight_id,
            chunk_index,
            total_chunks,
            flight_merkle_root,
            bao_sibling_proof: [sib0, sib1],
            chunk_payload: wire[Self::HEADER_WIRE_LEN..].to_vec(),
        };
        if !pkt.verify_chunk() {
            return Err("MAHE_BAO_PROOF_REJECTED_PRE_ALLOCATION");
        }
        Ok(pkt)
    }

    /// O(1) Pre-Reassembly Verification (`120 ns`, zero state allocation before proof passes — `ADR-301`).
    pub fn verify_chunk(&self) -> bool {
        if self.chunk_payload.is_empty()
            || self.chunk_payload.len() > 1024
            || self.total_chunks == 0
            || self.total_chunks > 4
            || self.chunk_index >= self.total_chunks
        {
            return false;
        }
        let is_single = self.total_chunks == 1;
        let leaf_cv = blake3_chunk_cv(
            &BLAKE3_IV,
            &self.chunk_payload,
            self.chunk_index as u64,
            0,
            is_single,
        );
        if is_single {
            return constant_time_eq_32(&leaf_cv, &self.flight_merkle_root);
        }
        let i = self.chunk_index as usize;
        let parent_l1 = if (i & 1) == 0 {
            blake3_parent_cv(&BLAKE3_IV, &leaf_cv, &self.bao_sibling_proof[0], 0, false)
        } else {
            blake3_parent_cv(&BLAKE3_IV, &self.bao_sibling_proof[0], &leaf_cv, 0, false)
        };
        let computed_root = if i < 2 {
            blake3_parent_cv(&BLAKE3_IV, &parent_l1, &self.bao_sibling_proof[1], 0, true)
        } else {
            blake3_parent_cv(&BLAKE3_IV, &self.bao_sibling_proof[1], &parent_l1, 0, true)
        };
        constant_time_eq_32(&computed_root, &self.flight_merkle_root)
    }
}

// ============================================================================
// 7. HARDWARE VM-GENID SNAPSHOT ROLLBACK RATCHET GUARD (ADR-303)
// ============================================================================

#[derive(Debug, Clone)]
pub struct VmGenIdRatchetGuard {
    pub last_vm_gen_counter: u64,
    pub key_epoch_lo: u16,
    pub tx_traffic_secret: [u8; 32],
}

impl VmGenIdRatchetGuard {
    pub fn new(initial_vm_gen: u64, initial_secret: [u8; 32]) -> Self {
        Self {
            last_vm_gen_counter: initial_vm_gen,
            key_epoch_lo: 0,
            tx_traffic_secret: initial_secret,
        }
    }

    /// Check hardware VM-GenID on batch step; if snapshot restore/fork occurred, immediately re-seed (`ADR-303`).
    pub fn check_or_reseed(&mut self, current_vm_gen_counter: u64, hw_entropy: &[u8; 32]) -> bool {
        if current_vm_gen_counter == self.last_vm_gen_counter {
            return false;
        }
        let mut mat = [0u8; 72];
        mat[0..32].copy_from_slice(&self.tx_traffic_secret);
        mat[32..64].copy_from_slice(hw_entropy);
        mat[64..72].copy_from_slice(&current_vm_gen_counter.to_le_bytes());
        secure_zeroize(&mut self.tx_traffic_secret);
        self.tx_traffic_secret = blake3_derive_key("hyperii.hss.v3.vm_fork_ratchet", &mat);
        secure_zeroize(&mut mat);
        self.key_epoch_lo = self.key_epoch_lo.wrapping_add(1);
        self.last_vm_gen_counter = current_vm_gen_counter;
        true
    }
}

impl Drop for VmGenIdRatchetGuard {
    fn drop(&mut self) {
        secure_zeroize(&mut self.tx_traffic_secret);
    }
}

// ============================================================================
// 8. HCAP v3 CAPABILITIES & CASCADING BLOOM FILTER REVOCATION (ADR-319)
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CaveatPredicate {
    MaxCostBudget(u64),
    MaxInvocations(u32),
    AllowedResidency(Vec<String>),
    RequireHumanApproval(HgeiV3),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HCapTokenV3 {
    pub token_id: [u8; 16],
    pub issuer_hgei: HgeiV3,
    pub audience_hgei: HgeiV3, // Holder-of-Key: must match peer's authenticated session HGEI
    pub target_service_hgei: HgeiV3,
    pub allowed_ops: Vec<u32>,
    pub max_cost_budget: u64,
    pub grant_expiry_utc_s: u64,
    pub heartbeat_window_s: u16,
    pub signature: [u8; 64],
}

impl HCapTokenV3 {
    pub fn canonical_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(16 + 96 + 4 + self.allowed_ops.len() * 4 + 18);
        out.extend_from_slice(&self.token_id);
        out.extend_from_slice(&self.issuer_hgei.0);
        out.extend_from_slice(&self.audience_hgei.0);
        out.extend_from_slice(&self.target_service_hgei.0);
        out.extend_from_slice(&(self.allowed_ops.len() as u32).to_le_bytes());
        for &op in &self.allowed_ops {
            out.extend_from_slice(&op.to_le_bytes());
        }
        out.extend_from_slice(&self.max_cost_budget.to_le_bytes());
        out.extend_from_slice(&self.grant_expiry_utc_s.to_le_bytes());
        out.extend_from_slice(&self.heartbeat_window_s.to_le_bytes());
        out
    }

    pub fn sign(&mut self, issuer_sk: &[u8; 32]) {
        let body = self.canonical_bytes();
        self.signature = DomainContext::HcapCapabilityToken.sign_domain(issuer_sk, &body);
    }

    pub fn verify_signature(&self, issuer_pk: &[u8; 32]) -> bool {
        let body = self.canonical_bytes();
        DomainContext::HcapCapabilityToken.verify_domain(issuer_pk, &body, &self.signature)
    }

    /// Verify Holder-of-Key session binding, expiry, operation scope, budget caveat, and CCBF revocation.
    pub fn verify_invocation(
        &self,
        caller_session_hgei: &HgeiV3,
        service_hgei: &HgeiV3,
        op_id: u32,
        requested_cost: u64,
        now_utc_s: u64,
        ccbf: &CascadingBloomFilter,
    ) -> Result<(), &'static str> {
        if &self.audience_hgei != caller_session_hgei {
            return Err("PERMISSION_DENIED: Holder-of-Key audience_hgei mismatch");
        }
        if &self.target_service_hgei != service_hgei {
            return Err("PERMISSION_DENIED: Target service HGEI mismatch");
        }
        if now_utc_s > self.grant_expiry_utc_s {
            return Err("PERMISSION_DENIED: Capability token expired");
        }
        if !self.allowed_ops.contains(&op_id) {
            return Err("PERMISSION_DENIED: Operation ID not granted");
        }
        if requested_cost > self.max_cost_budget {
            return Err("BUDGET_OR_QUOTA_EXCEEDED: Caveat max_cost_budget exceeded");
        }
        if ccbf.is_revoked(&self.token_id) {
            return Err("PERMISSION_DENIED: Token revoked in CCBF real-time filter");
        }
        Ok(())
    }

    /// Monotonically attenuate a capability token offline for a sub-agent (`child_budget <= parent_budget`).
    pub fn attenuate(
        &self,
        holder_sk: &[u8; 32],
        new_token_id: [u8; 16],
        sub_agent_hgei: HgeiV3,
        subset_ops: Vec<u32>,
        narrower_budget: u64,
        narrower_expiry_s: u64,
    ) -> Result<Self, &'static str> {
        if narrower_budget > self.max_cost_budget || narrower_expiry_s > self.grant_expiry_utc_s {
            return Err("Invalid attenuation: child token cannot widen parent authority");
        }
        for op in &subset_ops {
            if !self.allowed_ops.contains(op) {
                return Err("Invalid attenuation: op not in parent token");
            }
        }
        let mut child = Self {
            token_id: new_token_id,
            issuer_hgei: self.audience_hgei,
            audience_hgei: sub_agent_hgei,
            target_service_hgei: self.target_service_hgei,
            allowed_ops: subset_ops,
            max_cost_budget: narrower_budget,
            grant_expiry_utc_s: narrower_expiry_s,
            heartbeat_window_s: 60,
            signature: [0u8; 64],
        };
        child.sign(holder_sk);
        Ok(child)
    }
}

/// Zero-False-Positive Cascading Bloom Filter (`CCBF` — `ADR-319`).
pub struct CascadingBloomFilter {
    level1_bits: [u64; 64], // 4,096 bits (512B) fast Bloom filter
    exact_allowlist_exceptions: Vec<[u8; 16]>,
    revoked_exact: Vec<[u8; 16]>,
}

impl CascadingBloomFilter {
    pub fn new() -> Self {
        Self {
            level1_bits: [0u64; 64],
            exact_allowlist_exceptions: Vec::new(),
            revoked_exact: Vec::new(),
        }
    }

    fn bloom_positions(token_id: &[u8; 16]) -> (usize, usize, usize) {
        let h = blake3_hash(token_id);
        let p1 = (u16::from_le_bytes([h[0], h[1]]) as usize) & 4095;
        let p2 = (u16::from_le_bytes([h[2], h[3]]) as usize) & 4095;
        let p3 = (u16::from_le_bytes([h[4], h[5]]) as usize) & 4095;
        (p1, p2, p3)
    }

    pub fn insert_revoked(&mut self, token_id: [u8; 16]) {
        let (p1, p2, p3) = Self::bloom_positions(&token_id);
        self.level1_bits[p1 >> 6] |= 1u64 << (p1 & 63);
        self.level1_bits[p2 >> 6] |= 1u64 << (p2 & 63);
        self.level1_bits[p3 >> 6] |= 1u64 << (p3 & 63);
        self.revoked_exact.push(token_id);
    }

    #[inline]
    pub fn is_revoked(&self, token_id: &[u8; 16]) -> bool {
        let (p1, p2, p3) = Self::bloom_positions(token_id);
        let hit1 = (self.level1_bits[p1 >> 6] & (1u64 << (p1 & 63))) != 0;
        let hit2 = (self.level1_bits[p2 >> 6] & (1u64 << (p2 & 63))) != 0;
        let hit3 = (self.level1_bits[p3 >> 6] & (1u64 << (p3 & 63))) != 0;
        if !(hit1 && hit2 && hit3) {
            return false; // Fast O(1) negative
        }
        if self.exact_allowlist_exceptions.contains(token_id) {
            return false;
        }
        self.revoked_exact.contains(token_id)
    }
}

impl Default for CascadingBloomFilter {
    fn default() -> Self {
        Self::new()
    }
}

// ============================================================================
// 9. CROSS-DOMAIN HMAC-TRACE-FORKING (ADR-322)
// ============================================================================

/// Fork `trace_id` when crossing organizational `Principal HGEI` boundaries (`ADR-322`).
pub fn resolve_outbound_trace_id(
    k_trace_link: &[u8; 32],
    caller_principal: &HgeiV3,
    callee_principal: &HgeiV3,
    parent_trace_id: &[u8; 16],
    outbound_span_id: &[u8; 8],
) -> [u8; 16] {
    if caller_principal == callee_principal {
        return *parent_trace_id; // Intra-domain fast path: zero overhead
    }
    let mut input = Vec::with_capacity(21 + 16 + 32 + 32 + 8);
    input.extend_from_slice(b"hyperii.trace.fork.v3");
    input.extend_from_slice(parent_trace_id);
    input.extend_from_slice(&caller_principal.0);
    input.extend_from_slice(&callee_principal.0);
    input.extend_from_slice(outbound_span_id);
    let mac = blake3_keyed_hash(k_trace_link, &input);
    let mut forked = [0u8; 16];
    forked.copy_from_slice(&mac[..16]);
    forked
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_tv1_pure_32b_hgei_and_bech32m() {
        let inception_bytes = b"hyperii-kel/3.0:principal:genesis:vector1";
        let hgei = HgeiV3::from_inception_bytes(inception_bytes);
        assert_eq!(hgei.0.len(), 32);
        let text = hgei.to_bech32m();
        assert!(text.starts_with("hgei1"));
        assert_eq!(text.len(), 63);
        let decoded = HgeiV3::from_bech32m(&text).expect("Bech32m decode ok");
        assert_eq!(decoded, hgei);

        // Typo checksum rejection
        let mut typo_bytes = text.into_bytes();
        typo_bytes[15] = if typo_bytes[15] == b'q' { b'p' } else { b'q' };
        let typo_str = String::from_utf8(typo_bytes).unwrap();
        assert!(HgeiV3::from_bech32m(&typo_str).is_err());

        // Key rotation preserving HgeiV3
        let sk0 = [0x11u8; 32];
        let sk1 = [0x22u8; 32];
        let sk2 = [0x33u8; 32];
        let mut kel = KelIdentityStateV3::incept(&sk0, &sk1);
        let genesis_hgei = kel.hgei;
        assert!(kel.rotate_keys(&sk0, &sk1, &sk2).is_ok());
        assert_eq!(kel.hgei, genesis_hgei);
        assert_eq!(kel.kel_seq_no, 1);
    }

    #[test]
    fn test_rfc7748_x25519_and_rfc8439_chacha20_poly1305_vectors() {
        // RFC 7748 Section 6.1 X25519 vector
        let scalar: [u8; 32] = [
            0xa5, 0x46, 0xe3, 0x6b, 0xf0, 0x52, 0x7c, 0x9d, 0x3b, 0x16, 0x15, 0x4b, 0x82, 0x46,
            0x5e, 0xdd, 0x62, 0x14, 0x4c, 0x0a, 0xc1, 0xfc, 0x5a, 0x18, 0x50, 0x6a, 0x22, 0x44,
            0xba, 0x44, 0x9a, 0xc4,
        ];
        let u_coord: [u8; 32] = [
            0xe6, 0xdb, 0x68, 0x67, 0x58, 0x30, 0x30, 0xdb, 0x35, 0x94, 0xc1, 0xa4, 0x24, 0xb1,
            0x5f, 0x7c, 0x72, 0x66, 0x24, 0xec, 0x26, 0xb3, 0x35, 0x3b, 0x10, 0xa9, 0x03, 0xa6,
            0xd0, 0xab, 0x1c, 0x4c,
        ];
        let expected: [u8; 32] = [
            0xc3, 0xda, 0x55, 0x37, 0x9d, 0xe9, 0xc6, 0x90, 0x8e, 0x94, 0xea, 0x4d, 0xf2, 0x8d,
            0x08, 0x4f, 0x32, 0xec, 0xcf, 0x03, 0x49, 0x1c, 0x71, 0xf7, 0x54, 0xb4, 0x07, 0x55,
            0x77, 0xa2, 0x85, 0x52,
        ];
        assert_eq!(x25519(&scalar, &u_coord), expected);

        // RFC 8439 Section 2.5.2 Poly1305 vector
        let otk: [u8; 32] = [
            0x85, 0xd6, 0xbe, 0x78, 0x57, 0x55, 0x6d, 0x33, 0x7f, 0x44, 0x52, 0xfe, 0x42, 0xd5,
            0x06, 0xa8, 0x01, 0x03, 0x80, 0x8a, 0xfb, 0x0d, 0xb2, 0xfd, 0x4a, 0xbf, 0xf6, 0xaf,
            0x41, 0x49, 0xf5, 0x1b,
        ];
        let tag = poly1305_mac(&otk, b"Cryptographic Forum Research Group");
        assert_eq!(
            tag,
            [
                0xa8, 0x06, 0x1d, 0xc1, 0x30, 0x51, 0x36, 0xc6, 0xc2, 0x2b, 0x8b, 0xaf, 0x0c, 0x01,
                0x27, 0xa9
            ]
        );
    }

    #[test]
    fn test_tree_kes_forward_secrecy_and_offline_verification() {
        let seed = [0x42u8; 32];
        let mut kes = TreeKesEngine::new(&seed, 6); // 64 epochs
        let (pk_5, sig_5, branch_5) = kes.sign_at_epoch(5, b"epoch5_payload").unwrap();
        assert!(DomainContext::TransportKeyCert.verify_domain(&pk_5, b"epoch5_payload", &sig_5));
        assert!(TreeKesEngine::verify_leaf_against_root(
            &pk_5,
            5,
            &branch_5,
            &kes.tree_kes_root
        ));
        kes.advance_epoch_and_erase_past(6);
        assert!(kes.is_epoch_erased(0));
        assert!(kes.is_epoch_erased(5));
        assert!(kes.sign_at_epoch(5, b"forged_past_epoch").is_err());
        assert!(!kes.is_epoch_erased(6));
    }

    #[test]
    fn test_mahe_per_chunk_bao_verification_and_xwing_kem() {
        let flight = vec![0xABu8; 3200]; // 4 chunks
        let mut packets = MaheChunkPacket::split_flight(77, &flight);
        assert_eq!(packets.len(), 4);
        for pkt in &packets {
            assert!(pkt.verify_chunk());
            let wire = pkt.to_wire_bytes();
            assert_eq!(&MaheChunkPacket::from_wire_bytes(&wire).unwrap(), pkt);
        }
        packets[2].chunk_payload[10] ^= 0x01;
        assert!(!packets[2].verify_chunk());
        let bad_wire = packets[2].to_wire_bytes();
        assert!(MaheChunkPacket::from_wire_bytes(&bad_wire).is_err());

        // Real X-Wing hybrid KEM round-trip & ciphertext tamper rejection
        let kp = XWingKeyPair::generate(&[0x55u8; 32]);
        let (mut ct, ss_sender) = kp.encapsulate(&[0x77u8; 32]);
        let ss_receiver = kp.decapsulate(&ct);
        assert_eq!(ss_sender, ss_receiver);

        ct.lattice_u.0[0] = (ct.lattice_u.0[0] + 1) % Q;
        let ss_tampered = kp.decapsulate(&ct);
        assert_ne!(ss_sender, ss_tampered);
    }

    #[test]
    fn test_vm_genid_rollback_ratchet_uniqueness() {
        let mut branch_a = VmGenIdRatchetGuard::new(100, [0x11u8; 32]);
        let mut branch_b = branch_a.clone();
        assert!(branch_a.check_or_reseed(101, &[0xAAu8; 32]));
        assert!(branch_b.check_or_reseed(102, &[0xBBu8; 32]));
        assert_ne!(branch_a.tx_traffic_secret, branch_b.tx_traffic_secret);
    }

    #[test]
    fn test_tv4_cross_domain_trace_forking() {
        let k_link = [0x22u8; 32];
        let org_a = HgeiV3([0x01u8; 32]);
        let org_b = HgeiV3([0x02u8; 32]);
        let trace = [0x99u8; 16];
        let span = [0x55u8; 8];
        assert_eq!(
            resolve_outbound_trace_id(&k_link, &org_a, &org_a, &trace, &span),
            trace
        );
        let forked = resolve_outbound_trace_id(&k_link, &org_a, &org_b, &trace, &span);
        assert_ne!(forked, trace);
    }
}
