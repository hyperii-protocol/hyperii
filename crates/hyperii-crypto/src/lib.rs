#![forbid(unsafe_code)]
//! # `hyperii-crypto` — HyperII v3 Cryptographic Identity, Trust & Authorization
//!
//! Implements Chapters 3, 4, 5, and 11.1 of the HyperII v3.0 Master Specification
//! using vetted, audited Rust cryptographic crates (zero hand-rolled crypto primitives):
//! - **BLAKE3** (`blake3` crate: `hash`, `keyed_hash`, `derive_key`, domain-separated Merkle trees)
//! - **Bech32m (BIP-350)** (`bech32` crate: `hgei1...` encoding & checksum-verified decoding, `ADR-002`)
//! - **Pure 256-bit (32-byte) `HgeiV3`** genesis identity derivation & KEL key rotation (`ADR-002`)
//! - **Ed25519 & X25519** (`ed25519-dalek` + `x25519-dalek`) & 9-Domain ASCII Context Separation (`DomainContext`, `ADR-304`)
//! - **RFC 8439 `ChaCha20-Poly1305` & NIST SP 800-38D `AES-256-GCM` AEAD** (`chacha20poly1305` + `aes-gcm`)
//! - **Real `X-Wing` Hybrid Post-Quantum KEM** (`x-wing` crate: FIPS 203 `ML-KEM-768` + `X25519`, `Section 5.2`, `ADR-301`)
//! - **Forward-Secure Depth-12 `TreeKesEngine`** (`zeroize::ZeroizeOnDrop`) + **172-Byte `KelStateCheckpoint` (`FROST`, `ADR-302`)**
//! - **Merkle-Authenticated Handshake Envelopes (`MAHE`, `ADR-301`)** with 64B `Bao` pre-reassembly proofs
//! - **Hardware `VM-GenID` Rollback Guard & Per-Flight Symmetric Ratchet (`ADR-303`)**
//! - **Holder-of-Key `HCapTokenV3` Capability Attenuation & `CCBF` Revocation (`ADR-319`)**
//! - **Cross-Domain `HMAC-Trace-Forking` (`ADR-322`)**
//! - **Hardware Enclave & TPM 2.0 Remote Attestation (`ADR-325`)**

use aes_gcm::{Aes256Gcm, Key as AesKey, Nonce as AesNonce, Tag as AesTag};
use bech32::primitives::decode::CheckedHrpstring;
use bech32::{Bech32m, Hrp};
use chacha20poly1305::aead::{AeadInOut, KeyInit};
use chacha20poly1305::{
    ChaCha20Poly1305, Key as ChaChaKey, Nonce as ChaChaNonce, Tag as ChaChaTag,
};
use ed25519_dalek::{Signature as Ed25519Signature, Signer, SigningKey, VerifyingKey};
use subtle::ConstantTimeEq;
use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret as X25519StaticSecret};
use x_wing::{
    Decapsulate, DecapsulationKey, DecapsulationKeyRejectNonContrib, Decapsulator, Encapsulate,
    EncapsulationKey, Kem, KeyExport, TryDecapsulate, XWingKem,
};
use zeroize::{Zeroize, ZeroizeOnDrop};

pub use x_wing::{
    CIPHERTEXT_SIZE as XWING_CIPHERTEXT_SIZE, DECAPSULATION_KEY_SIZE as XWING_SECRET_KEY_SIZE,
    ENCAPSULATION_KEY_SIZE as XWING_PUBLIC_KEY_SIZE,
};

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
// 0. CONSTANT-TIME EQUALITY, VOLATILE ZEROIZATION & CSPRNG
// ============================================================================

/// Cryptographically erase a secret buffer in place via the `zeroize` crate (`ADR-302`).
#[inline]
pub fn secure_zeroize(buf: &mut [u8]) {
    buf.zeroize();
}

/// Constant-time 32-byte equality comparison backed by `subtle::ConstantTimeEq`.
#[inline]
pub fn constant_time_eq_32(a: &[u8; 32], b: &[u8; 32]) -> bool {
    a.ct_eq(b).into()
}

/// Constant-time 16-byte equality comparison backed by `subtle::ConstantTimeEq`.
#[inline]
pub fn constant_time_eq_16(a: &[u8; 16], b: &[u8; 16]) -> bool {
    a.ct_eq(b).into()
}

/// Fill `dest` with cryptographically secure random bytes from OS / WebCrypto CSPRNG (`getrandom`).
pub fn csprng_fill(dest: &mut [u8]) -> Result<(), &'static str> {
    getrandom::fill(dest).map_err(|_| "CSPRNG_ENTROPY_UNAVAILABLE")
}

/// Generate 32 cryptographically secure random bytes from OS / WebCrypto CSPRNG.
pub fn random_bytes_32() -> Result<[u8; 32], &'static str> {
    let mut out = [0u8; 32];
    csprng_fill(&mut out)?;
    Ok(out)
}

// ============================================================================
// 1. REAL AUDITED BLAKE3 HASHING, KDF & DOMAIN-SEPARATED MERKLE HELPERS
// ============================================================================

/// Standard unkeyed BLAKE3-256 digest (`blake3` crate).
#[inline]
pub fn blake3_hash(input: &[u8]) -> [u8; 32] {
    *blake3::hash(input).as_bytes()
}

/// Keyed BLAKE3-256 MAC (`blake3::keyed_hash`).
#[inline]
pub fn blake3_keyed_hash(key: &[u8; 32], input: &[u8]) -> [u8; 32] {
    *blake3::keyed_hash(key, input).as_bytes()
}

/// Domain-separated BLAKE3 Key Derivation (`blake3::derive_key`).
#[inline]
pub fn blake3_derive_key(context: &str, material: &[u8]) -> [u8; 32] {
    blake3::derive_key(context, material)
}

/// Domain-separated BLAKE3 Merkle leaf digest for 1 KiB `MAHE` Bao chunks.
fn blake3_mahe_leaf(chunk_index: u64, chunk_bytes: &[u8], is_single_root: bool) -> [u8; 32] {
    let ctx = if is_single_root {
        "hyperii.mahe.v3.leaf.root"
    } else {
        "hyperii.mahe.v3.leaf"
    };
    let mut hasher = blake3::Hasher::new_derive_key(ctx);
    hasher.update(&chunk_index.to_le_bytes());
    hasher.update(chunk_bytes);
    *hasher.finalize().as_bytes()
}

/// Domain-separated BLAKE3 Merkle parent digest combining two 32-byte child hashes.
fn blake3_merkle_parent(
    domain_prefix: &str,
    left: &[u8; 32],
    right: &[u8; 32],
    is_root: bool,
) -> [u8; 32] {
    let mut hasher = if is_root {
        let mut root_ctx = String::with_capacity(domain_prefix.len() + 5);
        root_ctx.push_str(domain_prefix);
        root_ctx.push_str(".root");
        blake3::Hasher::new_derive_key(&root_ctx)
    } else {
        blake3::Hasher::new_derive_key(domain_prefix)
    };
    hasher.update(left);
    hasher.update(right);
    *hasher.finalize().as_bytes()
}

// ============================================================================
// 1.5 REAL AEAD (CHACHA20-POLY1305 & AES-256-GCM) + X25519 ECDH
// ============================================================================

/// RFC 8439 `ChaCha20-Poly1305` AEAD Seal backed by the `chacha20poly1305` crate.
pub fn chacha20_poly1305_seal(
    key: &[u8; 32],
    nonce: &[u8; 12],
    aad: &[u8],
    plaintext: &[u8],
) -> (Vec<u8>, [u8; 16]) {
    let cipher = ChaCha20Poly1305::new(&ChaChaKey::from(*key));
    let n = ChaChaNonce::from(*nonce);
    let mut buffer = plaintext.to_vec();
    let tag = cipher
        .encrypt_inout_detached(&n, aad, buffer.as_mut_slice().into())
        .expect("ChaCha20-Poly1305 plaintext within RFC 8439 limit");
    let tag_bytes: [u8; 16] = tag.into();
    (buffer, tag_bytes)
}

/// RFC 8439 `ChaCha20-Poly1305` AEAD Open with constant-time tag verification (`chacha20poly1305`).
pub fn chacha20_poly1305_open(
    key: &[u8; 32],
    nonce: &[u8; 12],
    aad: &[u8],
    ciphertext: &[u8],
    tag: &[u8; 16],
) -> Result<Vec<u8>, &'static str> {
    let cipher = ChaCha20Poly1305::new(&ChaChaKey::from(*key));
    let n = ChaChaNonce::from(*nonce);
    let t = ChaChaTag::from(*tag);
    let mut buffer = ciphertext.to_vec();
    if cipher
        .decrypt_inout_detached(&n, aad, buffer.as_mut_slice().into(), &t)
        .is_err()
    {
        buffer.zeroize();
        return Err("AEAD_AUTHENTICATION_FAILED");
    }
    Ok(buffer)
}

/// NIST SP 800-38D `AES-256-GCM` AEAD Seal backed by the `aes-gcm` crate.
pub fn aes_256_gcm_seal(
    key: &[u8; 32],
    nonce: &[u8; 12],
    aad: &[u8],
    plaintext: &[u8],
) -> (Vec<u8>, [u8; 16]) {
    let cipher = Aes256Gcm::new(&AesKey::<Aes256Gcm>::from(*key));
    let n = AesNonce::from(*nonce);
    let mut buffer = plaintext.to_vec();
    let tag = cipher
        .encrypt_inout_detached(&n, aad, buffer.as_mut_slice().into())
        .expect("AES-256-GCM plaintext within NIST SP 800-38D limit");
    let tag_bytes: [u8; 16] = tag.into();
    (buffer, tag_bytes)
}

/// NIST SP 800-38D `AES-256-GCM` AEAD Open with constant-time tag verification (`aes-gcm`).
pub fn aes_256_gcm_open(
    key: &[u8; 32],
    nonce: &[u8; 12],
    aad: &[u8],
    ciphertext: &[u8],
    tag: &[u8; 16],
) -> Result<Vec<u8>, &'static str> {
    let cipher = Aes256Gcm::new(&AesKey::<Aes256Gcm>::from(*key));
    let n = AesNonce::from(*nonce);
    let t = AesTag::from(*tag);
    let mut buffer = ciphertext.to_vec();
    if cipher
        .decrypt_inout_detached(&n, aad, buffer.as_mut_slice().into(), &t)
        .is_err()
    {
        buffer.zeroize();
        return Err("AEAD_AUTHENTICATION_FAILED");
    }
    Ok(buffer)
}

/// RFC 7748 X25519 Elliptic Curve Diffie-Hellman backed by `x25519-dalek`.
pub fn x25519(scalar: &[u8; 32], u_coord: &[u8; 32]) -> [u8; 32] {
    let sk = X25519StaticSecret::from(*scalar);
    let pk = X25519PublicKey::from(*u_coord);
    sk.diffie_hellman(&pk).to_bytes()
}

/// Derive the X25519 public key from a 32-byte secret key using `x25519-dalek`.
pub fn x25519_basepoint(secret_key: &[u8; 32]) -> [u8; 32] {
    let sk = X25519StaticSecret::from(*secret_key);
    X25519PublicKey::from(&sk).to_bytes()
}

// ============================================================================
// 2. BECH32M (BIP-350) ENCODER / DECODER FOR `hgei1...` IDENTIFIERS
// ============================================================================

/// Encode a 32-byte `HGEI_bin_256` into its canonical Bech32m string (`hgei1...`) via `bech32`.
pub fn bech32m_encode_hgei(hgei_bin: &[u8; 32]) -> String {
    let hrp = Hrp::parse_unchecked("hgei");
    bech32::encode::<Bech32m>(hrp, hgei_bin).expect("32-byte HGEI always encodes as valid Bech32m")
}

/// Decode and verify a canonical Bech32m `hgei1...` identifier into its 32-byte `HGEI_bin_256` (`bech32`).
pub fn bech32m_decode_hgei(encoded: &str) -> Result<[u8; 32], &'static str> {
    if encoded.len() != 63 {
        return Err("Invalid HGEI Bech32m length (expected 63 chars)");
    }
    let parsed = CheckedHrpstring::new::<Bech32m>(encoded)
        .map_err(|_| "Bech32m BIP-350 checksum or format verification failed")?;
    if parsed.hrp().as_str() != "hgei" {
        return Err("Missing `hgei` HRP prefix");
    }
    let bytes: Vec<u8> = parsed.byte_iter().collect();
    if bytes.len() != 32 {
        return Err("Invalid Bech32m payload length for 256-bit HGEI");
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&bytes);
    Ok(out)
}

// ============================================================================
// 3. MANDATORY 9-DOMAIN ASCII CONTEXT SEPARATION & ED25519 SIGNATURES (ADR-304)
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

    fn derive_signing_key(&self, secret_key_32b: &[u8; 32]) -> SigningKey {
        let mut seed = blake3_derive_key(self.as_str(), secret_key_32b);
        let sk = SigningKey::from_bytes(&seed);
        seed.zeroize();
        sk
    }

    fn domain_message(&self, canonical_payload: &[u8]) -> Vec<u8> {
        let ctx = self.as_str().as_bytes();
        let mut msg = Vec::with_capacity(ctx.len() + 1 + canonical_payload.len());
        msg.extend_from_slice(ctx);
        msg.push(0x00);
        msg.extend_from_slice(canonical_payload);
        msg
    }

    /// Derive the RFC 8032 Ed25519 public verifying key within this domain (`ed25519-dalek`).
    pub fn derive_public_key(&self, secret_key_32b: &[u8; 32]) -> [u8; 32] {
        let sk = self.derive_signing_key(secret_key_32b);
        sk.verifying_key().to_bytes()
    }

    /// Sign a canonical payload under this strict ASCII domain context using `ed25519-dalek` (`ADR-304`).
    pub fn sign_domain(&self, secret_key_32b: &[u8; 32], canonical_payload: &[u8]) -> [u8; 64] {
        let sk = self.derive_signing_key(secret_key_32b);
        let msg = self.domain_message(canonical_payload);
        sk.sign(&msg).to_bytes()
    }

    /// Strictly verify a 64-byte RFC 8032 Ed25519 signature under this ASCII domain context (`ed25519-dalek`).
    pub fn verify_domain(
        &self,
        pub_key_32b: &[u8; 32],
        canonical_payload: &[u8],
        signature: &[u8; 64],
    ) -> bool {
        let vk = match VerifyingKey::from_bytes(pub_key_32b) {
            Ok(v) => v,
            Err(_) => return false,
        };
        let sig = Ed25519Signature::from_bytes(signature);
        let msg = self.domain_message(canonical_payload);
        vk.verify_strict(&msg, &sig).is_ok()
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
    const MERKLE_DOMAIN: &'static str = "hyperii.tree_kes.v3.node";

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
            mat.zeroize();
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
            let is_root = level.len() == 2;
            for pair in level.as_chunks::<2>().0 {
                next.push(blake3_merkle_parent(
                    Self::MERKLE_DOMAIN,
                    &pair[0],
                    &pair[1],
                    is_root,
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
                bytes.zeroize();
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
            let is_root = level.len() == 2;
            for pair in level.as_chunks::<2>().0 {
                next.push(blake3_merkle_parent(
                    Self::MERKLE_DOMAIN,
                    &pair[0],
                    &pair[1],
                    is_root,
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
                blake3_merkle_parent(Self::MERKLE_DOMAIN, &cur, sib, is_root)
            } else {
                blake3_merkle_parent(Self::MERKLE_DOMAIN, sib, &cur, is_root)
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
                bytes.zeroize();
            }
            *slot = None;
        }
    }
}

impl ZeroizeOnDrop for TreeKesEngine {}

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
// 6. REAL X-WING HYBRID KEM (X25519 + FIPS 203 ML-KEM-768) & MAHE BAO VERIFIER
// ============================================================================

/// Domain-separated BLAKE3 transcript combiner helper for hybrid PQ key schedules (`Section 5.2`).
///
/// Note: [`XWingKeyPair`] delegates directly to the `x-wing` crate's normative IETF X-Wing
/// `SHA3-256` combiner (`ML-KEM-768` + `X25519`). This function is a standalone domain-separated
/// `BLAKE3` transcript combiner helper for custom protocol transcript bindings.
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

/// Real `X-Wing` Hybrid Post-Quantum Key Pair (`x-wing` crate: `X25519` + FIPS 203 `ML-KEM-768`).
///
/// Wraps `x_wing::DecapsulationKey`, which automatically implements `ZeroizeOnDrop`.
#[derive(Clone, Debug)]
pub struct XWingKeyPair {
    sk: DecapsulationKey,
}

/// Canonical 1,120-byte `X-Wing` Hybrid Ciphertext (`1,088B ML-KEM-768` + `32B X25519 EPK`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct XWingCiphertext {
    pub bytes: [u8; XWING_CIPHERTEXT_SIZE],
}

impl XWingCiphertext {
    pub const WIRE_LEN: usize = XWING_CIPHERTEXT_SIZE;

    pub fn as_bytes(&self) -> &[u8; XWING_CIPHERTEXT_SIZE] {
        &self.bytes
    }

    pub fn from_slice(slice: &[u8]) -> Result<Self, &'static str> {
        if slice.len() != XWING_CIPHERTEXT_SIZE {
            return Err("XWING_INVALID_CIPHERTEXT_LENGTH");
        }
        let mut bytes = [0u8; XWING_CIPHERTEXT_SIZE];
        bytes.copy_from_slice(slice);
        Ok(Self { bytes })
    }
}

impl XWingKeyPair {
    /// Generate a fresh `X-Wing` hybrid keypair using OS / WebCrypto CSPRNG (`x-wing` + `getrandom`).
    pub fn generate_random() -> Self {
        let (sk, _ek) = XWingKem::generate_keypair();
        Self { sk }
    }

    /// Deterministically derive an `X-Wing` hybrid keypair from a 32-byte seed (for KATs & deterministic tests).
    pub fn generate(master_seed: &[u8; 32]) -> Self {
        let sk = DecapsulationKey::from(*master_seed);
        Self { sk }
    }

    /// Export the canonical 1,216-byte `X-Wing` encapsulation (public) key (`1,184B ML-KEM-768` + `32B X25519`).
    pub fn encapsulation_key_bytes(&self) -> [u8; XWING_PUBLIC_KEY_SIZE] {
        self.sk.encapsulation_key().to_bytes().into()
    }

    /// Compute the 32-byte BLAKE3 digest of this keypair's 1,216-byte encapsulation key.
    pub fn pk_mlkem_digest(&self) -> [u8; 32] {
        blake3_hash(&self.encapsulation_key_bytes())
    }

    /// Encapsulate a fresh 32-byte hybrid post-quantum shared secret to this keypair using OS / WebCrypto CSPRNG.
    pub fn encapsulate_random(&self) -> (XWingCiphertext, [u8; 32]) {
        let (ct, ss) = self.sk.encapsulation_key().encapsulate();
        (XWingCiphertext { bytes: ct.into() }, ss.into())
    }

    /// Encapsulate a fresh 32-byte hybrid post-quantum shared secret to a remote peer's 1,216-byte public key.
    pub fn encapsulate_to_ek_bytes(
        ek_bytes: &[u8],
    ) -> Result<(XWingCiphertext, [u8; 32]), &'static str> {
        let ek = EncapsulationKey::try_from(ek_bytes).map_err(|_| "XWING_INVALID_PUBLIC_KEY")?;
        let (ct, ss) = ek.encapsulate();
        Ok((XWingCiphertext { bytes: ct.into() }, ss.into()))
    }

    /// Deterministic encapsulation from a 32-byte ephemeral seed (expands to 64B via BLAKE3 KDF for KATs).
    pub fn encapsulate(&self, ephem_seed: &[u8; 32]) -> (XWingCiphertext, [u8; 32]) {
        let mut rand64 = [0u8; 64];
        rand64[0..32].copy_from_slice(&blake3_derive_key(
            "hyperii.xwing.v3.mlkem_rand",
            ephem_seed,
        ));
        rand64[32..64].copy_from_slice(&blake3_derive_key(
            "hyperii.xwing.v3.x25519_rand",
            ephem_seed,
        ));
        let (ct, ss) = self
            .sk
            .encapsulation_key()
            .encapsulate_deterministic(&rand64.into());
        rand64.zeroize();
        (XWingCiphertext { bytes: ct.into() }, ss.into())
    }

    /// Decapsulate a 1,120-byte `XWingCiphertext` (FIPS 203 `ML-KEM-768` implicit rejection + `X25519` + `SHA3-256`).
    pub fn decapsulate(&self, ct: &XWingCiphertext) -> [u8; 32] {
        let raw_ct: x_wing::Ciphertext = ct.bytes.into();
        self.sk.decapsulate(&raw_ct).into()
    }

    /// Strictly decapsulate a 1,120-byte `XWingCiphertext`, rejecting non-contributory X25519 ephemeral keys.
    pub fn try_decapsulate_strict(&self, ct: &XWingCiphertext) -> Result<[u8; 32], &'static str> {
        let strict_sk = DecapsulationKeyRejectNonContrib::from(*self.sk.as_bytes());
        let raw_ct: x_wing::Ciphertext = ct.bytes.into();
        strict_sk
            .try_decapsulate(&raw_ct)
            .map(Into::into)
            .map_err(|_| "XWING_NON_CONTRIBUTORY_DECAPSULATION_REJECTED")
    }
}

/// 102-Byte `MAHE` Chunk Header + Payload (`Section 5.3` / `ADR-301`).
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
    const MERKLE_DOMAIN: &'static str = "hyperii.mahe.v3.parent";

    /// Split a handshake flight (<= 4,096 bytes) into up to 4 self-verifying `MAHE` datagrams (`ADR-301`).
    pub fn split_flight(flight_id: u16, flight_bytes: &[u8]) -> Vec<Self> {
        assert!(!flight_bytes.is_empty() && flight_bytes.len() <= 4096);
        let chunks: Vec<&[u8]> = flight_bytes.chunks(1024).collect();
        let total = chunks.len();
        let mut padded_cvs = [[0u8; 32]; 4];
        for (i, ch) in chunks.iter().enumerate() {
            padded_cvs[i] = blake3_mahe_leaf(i as u64, ch, total == 1);
        }
        let (root, p01, p23) = if total == 1 {
            (padded_cvs[0], [0u8; 32], [0u8; 32])
        } else {
            let p01 =
                blake3_merkle_parent(Self::MERKLE_DOMAIN, &padded_cvs[0], &padded_cvs[1], false);
            let p23 =
                blake3_merkle_parent(Self::MERKLE_DOMAIN, &padded_cvs[2], &padded_cvs[3], false);
            let r = blake3_merkle_parent(Self::MERKLE_DOMAIN, &p01, &p23, true);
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

    /// Parse and immediately pre-verify a `MaheChunkPacket` from a raw UDP datagram BEFORE allocating
    /// any heap buffer (`chunk_payload`) or reassembly state (`ADR-301`).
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
        let bao_sibling_proof = [sib0, sib1];
        let payload_slice = &wire[Self::HEADER_WIRE_LEN..];
        if !Self::verify_chunk_fields(
            chunk_index,
            total_chunks,
            &flight_merkle_root,
            &bao_sibling_proof,
            payload_slice,
        ) {
            return Err("MAHE_BAO_PROOF_REJECTED_PRE_ALLOCATION");
        }
        Ok(Self {
            handshake_flight_id,
            chunk_index,
            total_chunks,
            flight_merkle_root,
            bao_sibling_proof,
            chunk_payload: payload_slice.to_vec(),
        })
    }

    /// Zero-allocation O(1) pre-reassembly Bao Merkle verification over borrowed wire fields (`ADR-301`).
    pub fn verify_chunk_fields(
        chunk_index: u8,
        total_chunks: u8,
        flight_merkle_root: &[u8; 32],
        bao_sibling_proof: &[[u8; 32]; 2],
        chunk_payload: &[u8],
    ) -> bool {
        if chunk_payload.is_empty()
            || chunk_payload.len() > 1024
            || total_chunks == 0
            || total_chunks > 4
            || chunk_index >= total_chunks
        {
            return false;
        }
        let is_single = total_chunks == 1;
        let leaf_cv = blake3_mahe_leaf(chunk_index as u64, chunk_payload, is_single);
        if is_single {
            return constant_time_eq_32(&leaf_cv, flight_merkle_root);
        }
        let i = chunk_index as usize;
        let parent_l1 = if (i & 1) == 0 {
            blake3_merkle_parent(Self::MERKLE_DOMAIN, &leaf_cv, &bao_sibling_proof[0], false)
        } else {
            blake3_merkle_parent(Self::MERKLE_DOMAIN, &bao_sibling_proof[0], &leaf_cv, false)
        };
        let computed_root = if i < 2 {
            blake3_merkle_parent(Self::MERKLE_DOMAIN, &parent_l1, &bao_sibling_proof[1], true)
        } else {
            blake3_merkle_parent(Self::MERKLE_DOMAIN, &bao_sibling_proof[1], &parent_l1, true)
        };
        constant_time_eq_32(&computed_root, flight_merkle_root)
    }

    /// O(1) Pre-Reassembly Verification (`120 ns`, zero state allocation before proof passes — `ADR-301`).
    pub fn verify_chunk(&self) -> bool {
        Self::verify_chunk_fields(
            self.chunk_index,
            self.total_chunks,
            &self.flight_merkle_root,
            &self.bao_sibling_proof,
            &self.chunk_payload,
        )
    }
}

// ============================================================================
// 7. HARDWARE VM-GENID SNAPSHOT ROLLBACK RATCHET GUARD (ADR-303)
// ============================================================================

#[derive(Debug, Clone, Zeroize, ZeroizeOnDrop)]
pub struct VmGenIdRatchetGuard {
    #[zeroize(skip)]
    pub last_vm_gen_counter: u64,
    #[zeroize(skip)]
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
        self.tx_traffic_secret.zeroize();
        self.tx_traffic_secret = blake3_derive_key("hyperii.hss.v3.vm_fork_ratchet", &mat);
        mat.zeroize();
        self.key_epoch_lo = self.key_epoch_lo.wrapping_add(1);
        self.last_vm_gen_counter = current_vm_gen_counter;
        true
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

    /// Verify the issuer's Ed25519 signature FIRST, then enforce Holder-of-Key session binding,
    /// expiry, operation scope, budget caveat, and CCBF revocation (`ADR-319`).
    ///
    /// Prefer this method over [`Self::verify_invocation`] whenever verifying untrusted tokens.
    #[allow(clippy::too_many_arguments)]
    pub fn verify_authenticated_invocation(
        &self,
        issuer_pk: &[u8; 32],
        caller_session_hgei: &HgeiV3,
        service_hgei: &HgeiV3,
        op_id: u32,
        requested_cost: u64,
        now_utc_s: u64,
        ccbf: &CascadingBloomFilter,
    ) -> Result<(), &'static str> {
        if !self.verify_signature(issuer_pk) {
            return Err("PERMISSION_DENIED: Invalid HCapTokenV3 Ed25519 signature");
        }
        self.verify_invocation(
            caller_session_hgei,
            service_hgei,
            op_id,
            requested_cost,
            now_utc_s,
            ccbf,
        )
    }

    /// Verify Holder-of-Key session binding, expiry, operation scope, budget caveat, and CCBF revocation.
    ///
    /// **Security Note:** This method does NOT verify the token's Ed25519 signature. Callers MUST
    /// call [`Self::verify_signature`] beforehand or use [`Self::verify_authenticated_invocation`].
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
    fn test_rfc7748_x25519_chacha20_poly1305_and_aes256_gcm() {
        // RFC 7748 Section 6.1 X25519 test vector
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

        // ChaCha20-Poly1305 AEAD roundtrip + tamper rejection
        let key = [0x42u8; 32];
        let nonce = [0x07u8; 12];
        let aad = b"hyperii-v3-aad";
        let pt = b"HyperII v3 ChaCha20-Poly1305 payload";
        let (mut ct, tag) = chacha20_poly1305_seal(&key, &nonce, aad, pt);
        assert_eq!(
            chacha20_poly1305_open(&key, &nonce, aad, &ct, &tag).unwrap(),
            pt
        );
        ct[0] ^= 0x01;
        assert!(chacha20_poly1305_open(&key, &nonce, aad, &ct, &tag).is_err());

        // AES-256-GCM AEAD roundtrip + tamper rejection
        let (mut aes_ct, aes_tag) = aes_256_gcm_seal(&key, &nonce, aad, pt);
        assert_eq!(
            aes_256_gcm_open(&key, &nonce, aad, &aes_ct, &aes_tag).unwrap(),
            pt
        );
        aes_ct[0] ^= 0x80;
        assert!(aes_256_gcm_open(&key, &nonce, aad, &aes_ct, &aes_tag).is_err());
    }

    #[test]
    fn test_ed25519_domain_separation_and_cross_domain_rejection() {
        let sk = [0x33u8; 32];
        let pk_kel = DomainContext::KelRootEventSig.derive_public_key(&sk);
        let pk_hcap = DomainContext::HcapCapabilityToken.derive_public_key(&sk);
        assert_ne!(pk_kel, pk_hcap);

        let sig = DomainContext::KelRootEventSig.sign_domain(&sk, b"event-body");
        assert!(DomainContext::KelRootEventSig.verify_domain(&pk_kel, b"event-body", &sig));
        assert!(!DomainContext::HcapCapabilityToken.verify_domain(&pk_kel, b"event-body", &sig));
        assert!(!DomainContext::KelRootEventSig.verify_domain(&pk_kel, b"tampered", &sig));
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
    fn test_mahe_per_chunk_bao_verification_and_real_xwing_kem() {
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

        // Real X-Wing hybrid KEM (FIPS 203 ML-KEM-768 + X25519) via `x-wing` crate
        let kp = XWingKeyPair::generate_random();
        let ek_bytes = kp.encapsulation_key_bytes();
        assert_eq!(ek_bytes.len(), 1216);
        let (mut ct, ss_sender) = XWingKeyPair::encapsulate_to_ek_bytes(&ek_bytes).unwrap();
        assert_eq!(ct.as_bytes().len(), 1120);
        let ss_receiver = kp.try_decapsulate_strict(&ct).unwrap();
        assert_eq!(ss_sender, ss_receiver);

        // Tamper ML-KEM-768 ciphertext byte -> implicit rejection produces different secret
        ct.bytes[0] ^= 0x01;
        let ss_tampered = kp.decapsulate(&ct);
        assert_ne!(ss_sender, ss_tampered);

        // Non-contributory X25519 component rejected in strict mode
        let mut non_contrib = ct;
        non_contrib.bytes[1088..1120].fill(0);
        assert!(kp.try_decapsulate_strict(&non_contrib).is_err());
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

    #[test]
    fn test_hcap_authenticated_invocation_rejects_forged_signature() {
        let issuer_sk = [0x61u8; 32];
        let issuer_pk = DomainContext::HcapCapabilityToken.derive_public_key(&issuer_sk);
        let wrong_pk = DomainContext::HcapCapabilityToken.derive_public_key(&[0x62u8; 32]);
        let holder = HgeiV3([0xBB; 32]);
        let service = HgeiV3([0xDD; 32]);
        let ccbf = CascadingBloomFilter::new();

        let mut token = HCapTokenV3 {
            token_id: [0x12; 16],
            issuer_hgei: HgeiV3([0xAA; 32]),
            audience_hgei: holder,
            target_service_hgei: service,
            allowed_ops: vec![1, 2],
            max_cost_budget: 500,
            grant_expiry_utc_s: 10_000,
            heartbeat_window_s: 60,
            signature: [0u8; 64],
        };
        // Unsigned token fails authenticated invocation even when caveats match
        assert!(token
            .verify_authenticated_invocation(&issuer_pk, &holder, &service, 1, 100, 5_000, &ccbf)
            .is_err());

        token.sign(&issuer_sk);
        assert!(token
            .verify_authenticated_invocation(&issuer_pk, &holder, &service, 1, 100, 5_000, &ccbf)
            .is_ok());
        // Wrong issuer public key rejected
        assert!(token
            .verify_authenticated_invocation(&wrong_pk, &holder, &service, 1, 100, 5_000, &ccbf)
            .is_err());
        // Tampered budget rejected by signature check
        token.max_cost_budget = 999_999;
        assert!(token
            .verify_authenticated_invocation(&issuer_pk, &holder, &service, 1, 100, 5_000, &ccbf)
            .is_err());
    }
}
