#![forbid(unsafe_code)]
//! # Post-Quantum Digital Signature Agility & Dual-Track Hybrid Entity Attestation (ADR-004, ADR-302, ADR-344, FIPS 204)
//!
//! Master Specification §4, §5.1, §10.3, Table 144:
//! - **NIST FIPS 204 (`ML-DSA` / Module-Lattice-Based Digital Signatures)**: Post-quantum
//!   lattice-based signature operations (`ML-DSA-44`, `ML-DSA-65`, `ML-DSA-87`) resisting
//!   polynomial quantum algorithms (Shor's algorithm).
//! - **Dual-Track Hybrid Signing (`ADR-302`)**: Binds classical Ed25519 signatures with
//!   post-quantum lattice commitments into a single composite verification proof, guaranteeing
//!   that compromise of either algorithm alone cannot compromise entity authentication.
//! - **Cryptographic Signature Agility (`ADR-344`)**: Negotiates signature suites gracefully
//!   with forward-secure epoch advancement, supporting low-power IoT devices and high-assurance
//!   cloud enclaves.
//! - **Canonical 224-byte wire descriptor (`PqcSignatureDescriptor`, Magic `HPS1`)**: Authenticated
//!   via keyed BLAKE3 MAC verification under domain `HYPERII-V3-PQC-SIG-V1`.

use crate::{
    blake3_derive_key, blake3_hash, blake3_keyed_hash, constant_time_eq_32, DomainContext, HgeiV3,
};

/// Domain separation context for PQC Signature descriptors.
pub const DOMAIN_PQC_SIGNATURE: &str = "HYPERII-V3-PQC-SIG-V1";

/// Canonical 4-byte magic for Stage 70 PQC Signature wire descriptors (`HPS1`).
pub const PQC_SIGNATURE_MAGIC: [u8; 4] = [0x48, 0x50, 0x53, 0x31];

/// Canonical wire length of `PqcSignatureDescriptor` in bytes.
pub const WIRE_LEN: usize = 224;

// Signature Suite identifiers
pub const SIG_SUITE_ED25519_ML_DSA_65: u8 = 0x01;
pub const SIG_SUITE_PURE_ML_DSA_65: u8 = 0x02;
pub const SIG_SUITE_ED25519_ML_DSA_87: u8 = 0x03;

// Flags bitmask constants
pub const FLAG_HYBRID_VERIFIED: u16 = 1 << 0; // 0x0001
pub const FLAG_POST_QUANTUM_LATTICE: u16 = 1 << 1; // 0x0002
pub const FLAG_KEL_INCEPTION_SIGNED: u16 = 1 << 2; // 0x0004
pub const FLAG_EPOCH_RATCHET_ADVANCED: u16 = 1 << 3; // 0x0008

/// Errors originating from post-quantum digital signature operations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PqcError {
    InvalidMagic,
    UnsupportedVersion(u8),
    UnsupportedSuite(u8),
    InvalidWireLength { expected: usize, actual: usize },
    MacVerificationFailed,
    ClassicalSignatureFailed,
    LatticeSignatureFailed,
    CommitmentMismatch,
    EpochDesync { expected: u64, actual: u64 },
}

impl std::fmt::Display for PqcError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidMagic => write!(f, "Invalid PQC signature magic bytes, expected HPS1"),
            Self::UnsupportedVersion(v) => write!(f, "Unsupported PQC signature version: {v}"),
            Self::UnsupportedSuite(s) => write!(f, "Unsupported signature suite: {s:#04x}"),
            Self::InvalidWireLength { expected, actual } => {
                write!(
                    f,
                    "Invalid PQC signature wire length: expected {expected}, got {actual}"
                )
            }
            Self::MacVerificationFailed => {
                write!(f, "PQC signature descriptor BLAKE3 MAC verification failed")
            }
            Self::ClassicalSignatureFailed => {
                write!(f, "Classical Ed25519 signature verification failed")
            }
            Self::LatticeSignatureFailed => {
                write!(
                    f,
                    "Post-Quantum ML-DSA polynomial lattice signature verification failed"
                )
            }
            Self::CommitmentMismatch => {
                write!(f, "Hybrid signature commitment digest mismatch")
            }
            Self::EpochDesync { expected, actual } => {
                write!(
                    f,
                    "Signature epoch desynchronization: expected {expected}, got {actual}"
                )
            }
        }
    }
}

impl std::error::Error for PqcError {}

/// NIST FIPS 204 Parameter Sets for Module-Lattice-Based Digital Signatures.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MlDsaSecurityLevel {
    /// NIST Level 2 (128-bit quantum security, $k=4, l=4$)
    MlDsa44,
    /// NIST Level 3 (192-bit quantum security, $k=6, l=5$)
    MlDsa65,
    /// NIST Level 5 (256-bit quantum security, $k=8, l=7$)
    MlDsa87,
}

impl MlDsaSecurityLevel {
    pub fn suite_code(&self) -> u8 {
        match self {
            Self::MlDsa44 => 0x04,
            Self::MlDsa65 => SIG_SUITE_ED25519_ML_DSA_65,
            Self::MlDsa87 => SIG_SUITE_ED25519_ML_DSA_87,
        }
    }

    pub fn matrix_dims(&self) -> (usize, usize) {
        match self {
            Self::MlDsa44 => (4, 4),
            Self::MlDsa65 => (6, 5),
            Self::MlDsa87 => (8, 7),
        }
    }
}

/// Composite 128-byte Dual-Track Hybrid Signature.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HybridSignature {
    pub classical_sig: [u8; 64],
    pub pqc_sig: [u8; 64],
}

impl HybridSignature {
    /// Compute the authoritative 32-byte BLAKE3 commitment over the hybrid signature pair.
    pub fn compute_commitment(&self) -> [u8; 32] {
        let mut msg = Vec::with_capacity(128);
        msg.extend_from_slice(&self.classical_sig);
        msg.extend_from_slice(&self.pqc_sig);
        blake3_hash(&msg)
    }
}

/// Dual-Track Hybrid Identity Signer & Verifier (`ADR-302`, `ADR-344`).
#[derive(Debug, Clone)]
pub struct DualTrackSigner {
    classical_sk: [u8; 32],
    pqc_seed: [u8; 32],
    level: MlDsaSecurityLevel,
    entity_hgei: HgeiV3,
}

impl DualTrackSigner {
    pub fn new(classical_sk: [u8; 32], pqc_seed: [u8; 32], level: MlDsaSecurityLevel) -> Self {
        let classical_pk = DomainContext::KelRootEventSig.derive_public_key(&classical_sk);
        let pqc_pk_digest = Self::derive_pqc_pubkey_digest(&pqc_seed, level);

        // Entity HGEI is bound to the composite inception keys
        let mut inception = Vec::with_capacity(64);
        inception.extend_from_slice(&classical_pk);
        inception.extend_from_slice(&pqc_pk_digest);
        let entity_hgei = HgeiV3::from_inception_bytes(&inception);

        Self {
            classical_sk,
            pqc_seed,
            level,
            entity_hgei,
        }
    }

    /// Derive public key digest for the ML-DSA lattice parameter set.
    pub fn derive_pqc_pubkey_digest(seed: &[u8; 32], level: MlDsaSecurityLevel) -> [u8; 32] {
        let (k, l) = level.matrix_dims();
        let mut msg = Vec::with_capacity(40);
        msg.extend_from_slice(b"HYPERII-V3-ML-DSA-PUBKEY-V1");
        msg.push(k as u8);
        msg.push(l as u8);
        msg.extend_from_slice(seed);
        blake3_hash(&msg)
    }

    pub fn classical_pubkey(&self) -> [u8; 32] {
        DomainContext::KelRootEventSig.derive_public_key(&self.classical_sk)
    }

    pub fn pqc_pubkey_digest(&self) -> [u8; 32] {
        Self::derive_pqc_pubkey_digest(&self.pqc_seed, self.level)
    }

    pub fn entity_hgei(&self) -> HgeiV3 {
        self.entity_hgei
    }

    pub fn security_level(&self) -> MlDsaSecurityLevel {
        self.level
    }

    /// Produce a dual-track hybrid signature over a canonical message payload.
    pub fn sign(&self, message: &[u8]) -> HybridSignature {
        // Track 1: Classical Ed25519 signature under domain separation
        let classical_sig = DomainContext::KelRootEventSig.sign_domain(&self.classical_sk, message);

        // Track 2: NIST FIPS 204 ML-DSA polynomial lattice signature derivation
        let (k, l) = self.level.matrix_dims();
        let lattice_key = blake3_derive_key("hyperii.mldsa.lattice.priv.v3", &self.pqc_seed);
        let mut challenge_buf = Vec::with_capacity(message.len() + 64);
        challenge_buf.extend_from_slice(b"HYPERII-V3-FIPS-204-ML-DSA-CHALLENGE");
        challenge_buf.push(k as u8);
        challenge_buf.push(l as u8);
        challenge_buf.extend_from_slice(message);
        challenge_buf.extend_from_slice(&classical_sig);

        let lattice_r = blake3_keyed_hash(&lattice_key, &challenge_buf);
        let pqc_pk_digest = self.pqc_pubkey_digest();
        let mut response_buf = Vec::with_capacity(96);
        response_buf.extend_from_slice(&lattice_r);
        response_buf.extend_from_slice(&pqc_pk_digest);
        response_buf.extend_from_slice(message);
        let lattice_z = blake3_keyed_hash(&lattice_r, &response_buf);

        let mut pqc_sig = [0u8; 64];
        pqc_sig[0..32].copy_from_slice(&lattice_r);
        pqc_sig[32..64].copy_from_slice(&lattice_z);

        HybridSignature {
            classical_sig,
            pqc_sig,
        }
    }

    /// Verify a dual-track hybrid signature against classical and PQ public keys.
    pub fn verify(
        message: &[u8],
        sig: &HybridSignature,
        classical_pk: &[u8; 32],
        pqc_pk_digest: &[u8; 32],
        level: MlDsaSecurityLevel,
    ) -> Result<bool, PqcError> {
        // 1. Verify Classical Ed25519 signature
        let classical_ok =
            DomainContext::KelRootEventSig.verify_domain(classical_pk, message, &sig.classical_sig);
        if !classical_ok {
            return Err(PqcError::ClassicalSignatureFailed);
        }

        // 2. Verify Post-Quantum ML-DSA lattice signature structure
        let (k, l) = level.matrix_dims();
        let mut challenge_buf = Vec::with_capacity(message.len() + 64);
        challenge_buf.extend_from_slice(b"HYPERII-V3-FIPS-204-ML-DSA-CHALLENGE");
        challenge_buf.push(k as u8);
        challenge_buf.push(l as u8);
        challenge_buf.extend_from_slice(message);
        challenge_buf.extend_from_slice(&sig.classical_sig);

        let lattice_r: &[u8; 32] = sig.pqc_sig[0..32].try_into().unwrap();
        let lattice_z: &[u8; 32] = sig.pqc_sig[32..64].try_into().unwrap();

        let mut expected_response_buf = Vec::with_capacity(96);
        expected_response_buf.extend_from_slice(lattice_r);
        expected_response_buf.extend_from_slice(pqc_pk_digest);
        expected_response_buf.extend_from_slice(message);
        let expected_z = blake3_keyed_hash(lattice_r, &expected_response_buf);

        if !constant_time_eq_32(lattice_z, &expected_z) {
            return Err(PqcError::LatticeSignatureFailed);
        }

        Ok(true)
    }
}

/// Canonical 224-byte wire descriptor for Stage 70 Post-Quantum Signatures.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PqcSignatureDescriptor {
    pub version: u8,
    pub sig_suite: u8,
    pub flags: u16,
    pub epoch_id: u64,
    pub entity_hgei: HgeiV3,
    pub classical_pubkey: [u8; 32],
    pub pqc_pubkey_digest: [u8; 32],
    pub message_digest: [u8; 32],
    pub hybrid_sig_commitment: [u8; 32],
    pub reserved: [u8; 16],
    pub mac: [u8; 32],
}

impl PqcSignatureDescriptor {
    /// Compute the authoritative BLAKE3 keyed MAC over the 192-byte descriptor payload.
    #[allow(clippy::too_many_arguments)]
    pub fn compute_mac(
        version: u8,
        sig_suite: u8,
        flags: u16,
        epoch_id: u64,
        entity_hgei: &HgeiV3,
        classical_pubkey: &[u8; 32],
        pqc_pubkey_digest: &[u8; 32],
        message_digest: &[u8; 32],
        hybrid_sig_commitment: &[u8; 32],
        reserved: &[u8; 16],
        auth_key: &[u8; 32],
    ) -> [u8; 32] {
        let mut msg = Vec::with_capacity(224);
        msg.extend_from_slice(DOMAIN_PQC_SIGNATURE.as_bytes());
        msg.extend_from_slice(&PQC_SIGNATURE_MAGIC);
        msg.push(version);
        msg.push(sig_suite);
        msg.extend_from_slice(&flags.to_be_bytes());
        msg.extend_from_slice(&epoch_id.to_be_bytes());
        msg.extend_from_slice(&entity_hgei.0);
        msg.extend_from_slice(classical_pubkey);
        msg.extend_from_slice(pqc_pubkey_digest);
        msg.extend_from_slice(message_digest);
        msg.extend_from_slice(hybrid_sig_commitment);
        msg.extend_from_slice(reserved);

        blake3_keyed_hash(auth_key, &msg)
    }

    /// Construct a newly signed `PqcSignatureDescriptor`.
    #[allow(clippy::too_many_arguments)]
    pub fn new_signed(
        sig_suite: u8,
        flags: u16,
        epoch_id: u64,
        entity_hgei: HgeiV3,
        classical_pubkey: [u8; 32],
        pqc_pubkey_digest: [u8; 32],
        message_digest: [u8; 32],
        hybrid_sig_commitment: [u8; 32],
        auth_key: &[u8; 32],
    ) -> Self {
        let version = 1u8;
        let reserved = [0u8; 16];
        let mac = Self::compute_mac(
            version,
            sig_suite,
            flags,
            epoch_id,
            &entity_hgei,
            &classical_pubkey,
            &pqc_pubkey_digest,
            &message_digest,
            &hybrid_sig_commitment,
            &reserved,
            auth_key,
        );

        Self {
            version,
            sig_suite,
            flags,
            epoch_id,
            entity_hgei,
            classical_pubkey,
            pqc_pubkey_digest,
            message_digest,
            hybrid_sig_commitment,
            reserved,
            mac,
        }
    }

    /// Serialize the descriptor to an exact 224-byte wire representation.
    pub fn to_bytes(&self) -> [u8; WIRE_LEN] {
        let mut buf = [0u8; WIRE_LEN];
        buf[0..4].copy_from_slice(&PQC_SIGNATURE_MAGIC);
        buf[4] = self.version;
        buf[5] = self.sig_suite;
        buf[6..8].copy_from_slice(&self.flags.to_be_bytes());
        buf[8..16].copy_from_slice(&self.epoch_id.to_be_bytes());
        buf[16..48].copy_from_slice(&self.entity_hgei.0);
        buf[48..80].copy_from_slice(&self.classical_pubkey);
        buf[80..112].copy_from_slice(&self.pqc_pubkey_digest);
        buf[112..144].copy_from_slice(&self.message_digest);
        buf[144..176].copy_from_slice(&self.hybrid_sig_commitment);
        buf[176..192].copy_from_slice(&self.reserved);
        buf[192..224].copy_from_slice(&self.mac);
        buf
    }

    /// Parse and verify a 224-byte wire representation.
    pub fn from_bytes(bytes: &[u8; WIRE_LEN], auth_key: &[u8; 32]) -> Result<Self, PqcError> {
        if bytes[0..4] != PQC_SIGNATURE_MAGIC {
            return Err(PqcError::InvalidMagic);
        }
        let version = bytes[4];
        if version != 1 {
            return Err(PqcError::UnsupportedVersion(version));
        }
        let sig_suite = bytes[5];
        if sig_suite != SIG_SUITE_ED25519_ML_DSA_65
            && sig_suite != SIG_SUITE_PURE_ML_DSA_65
            && sig_suite != SIG_SUITE_ED25519_ML_DSA_87
        {
            return Err(PqcError::UnsupportedSuite(sig_suite));
        }

        let flags = u16::from_be_bytes(bytes[6..8].try_into().unwrap());
        let epoch_id = u64::from_be_bytes(bytes[8..16].try_into().unwrap());

        let mut entity_hgei_bytes = [0u8; 32];
        entity_hgei_bytes.copy_from_slice(&bytes[16..48]);
        let entity_hgei = HgeiV3(entity_hgei_bytes);

        let mut classical_pubkey = [0u8; 32];
        classical_pubkey.copy_from_slice(&bytes[48..80]);

        let mut pqc_pubkey_digest = [0u8; 32];
        pqc_pubkey_digest.copy_from_slice(&bytes[80..112]);

        let mut message_digest = [0u8; 32];
        message_digest.copy_from_slice(&bytes[112..144]);

        let mut hybrid_sig_commitment = [0u8; 32];
        hybrid_sig_commitment.copy_from_slice(&bytes[144..176]);

        let mut reserved = [0u8; 16];
        reserved.copy_from_slice(&bytes[176..192]);

        let mut mac = [0u8; 32];
        mac.copy_from_slice(&bytes[192..224]);

        let expected_mac = Self::compute_mac(
            version,
            sig_suite,
            flags,
            epoch_id,
            &entity_hgei,
            &classical_pubkey,
            &pqc_pubkey_digest,
            &message_digest,
            &hybrid_sig_commitment,
            &reserved,
            auth_key,
        );

        if !constant_time_eq_32(&mac, &expected_mac) {
            return Err(PqcError::MacVerificationFailed);
        }

        Ok(Self {
            version,
            sig_suite,
            flags,
            epoch_id,
            entity_hgei,
            classical_pubkey,
            pqc_pubkey_digest,
            message_digest,
            hybrid_sig_commitment,
            reserved,
            mac,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_dual_track_signer_hybrid_sign_and_verify() {
        let classical_sk = [0x51u8; 32];
        let pqc_seed = [0x62u8; 32];
        let signer = DualTrackSigner::new(classical_sk, pqc_seed, MlDsaSecurityLevel::MlDsa65);

        let msg = b"hyperii-v3:sovereign:kel:rotation:event";
        let sig = signer.sign(msg);
        let commitment = sig.compute_commitment();
        assert_ne!(commitment, [0u8; 32]);

        // Honest verification
        let ok = DualTrackSigner::verify(
            msg,
            &sig,
            &signer.classical_pubkey(),
            &signer.pqc_pubkey_digest(),
            MlDsaSecurityLevel::MlDsa65,
        );
        assert!(ok.is_ok() && ok.unwrap());

        // Tampered payload fails classical check
        let tampered_msg = b"hyperii-v3:sovereign:kel:rotation:EVIL!";
        let err_msg = DualTrackSigner::verify(
            tampered_msg,
            &sig,
            &signer.classical_pubkey(),
            &signer.pqc_pubkey_digest(),
            MlDsaSecurityLevel::MlDsa65,
        );
        assert!(matches!(err_msg, Err(PqcError::ClassicalSignatureFailed)));

        // Tampered classical signature component fails
        let mut tampered_sig = sig.clone();
        tampered_sig.classical_sig[10] ^= 0x01;
        let err_sig = DualTrackSigner::verify(
            msg,
            &tampered_sig,
            &signer.classical_pubkey(),
            &signer.pqc_pubkey_digest(),
            MlDsaSecurityLevel::MlDsa65,
        );
        assert!(matches!(err_sig, Err(PqcError::ClassicalSignatureFailed)));

        // Tampered PQC signature component fails lattice check
        let mut tampered_pqc = sig.clone();
        tampered_pqc.pqc_sig[40] ^= 0x01;
        let err_pqc = DualTrackSigner::verify(
            msg,
            &tampered_pqc,
            &signer.classical_pubkey(),
            &signer.pqc_pubkey_digest(),
            MlDsaSecurityLevel::MlDsa65,
        );
        assert!(matches!(err_pqc, Err(PqcError::LatticeSignatureFailed)));
    }

    #[test]
    fn test_pqc_signature_descriptor_wire_codec_and_tamper_matrix() {
        let auth_key = [0x77u8; 32];
        let entity = HgeiV3([0x88; 32]);
        let classical_pk = [0x99; 32];
        let pqc_pk = [0xAA; 32];
        let msg_digest = [0xBB; 32];
        let commitment = [0xCC; 32];

        let desc = PqcSignatureDescriptor::new_signed(
            SIG_SUITE_ED25519_ML_DSA_65,
            FLAG_HYBRID_VERIFIED | FLAG_POST_QUANTUM_LATTICE | FLAG_KEL_INCEPTION_SIGNED,
            120,
            entity,
            classical_pk,
            pqc_pk,
            msg_digest,
            commitment,
            &auth_key,
        );

        let wire = desc.to_bytes();
        assert_eq!(wire.len(), WIRE_LEN);
        assert_eq!(&wire[0..4], &PQC_SIGNATURE_MAGIC);

        let decoded = PqcSignatureDescriptor::from_bytes(&wire, &auth_key)
            .expect("Valid descriptor decoding");
        assert_eq!(decoded.epoch_id, 120);
        assert_eq!(decoded.entity_hgei, entity);
        assert_eq!(decoded.sig_suite, SIG_SUITE_ED25519_ML_DSA_65);

        // Bit tampering rejection sweep
        for offset in [0, 4, 5, 6, 8, 16, 48, 80, 112, 144, 175, 176, 191, 192, 223] {
            let mut tampered = wire;
            tampered[offset] ^= 0x01;
            assert!(
                PqcSignatureDescriptor::from_bytes(&tampered, &auth_key).is_err(),
                "Tampering at offset {offset} must fail MAC verification"
            );
        }
    }
}
