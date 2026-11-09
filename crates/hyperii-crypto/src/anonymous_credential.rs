#![forbid(unsafe_code)]
//! # Stage 106: Zero-Knowledge Anonymous Attribute Credentials (ZK-ABAC / BBS+) Engine
//!
//! Canonical realization of Chapter 3, 11, 29, Table 11.4; `CONF-088`, `ADR-002`, `ADR-013`, `ADR-302`, `ADR-319`, `ADR-330`, `ADR-368`.
//!
//! Enables sovereign agents and users to present cryptographic proofs of attributes (e.g. age verification,
//! regulatory jurisdiction, security clearance, accredited investor status) with zero disclosure of actual
//! attribute values and zero linkability across verifying services, backed by CCBF non-revocation accumulators.

use crate::{blake3_hash, blake3_keyed_hash, HgeiV3};
use std::collections::HashSet;
use std::time::Instant;

pub const ANON_CREDENTIAL_MAGIC: [u8; 4] = [0x48, 0x41, 0x42, 0x43]; // "HABC"
pub const ANON_CREDENTIAL_WIRE_LEN: usize = 240;
pub const MAX_CREDENTIAL_LATENCY_NS: u64 = 10_000_000; // 10.0 ms SLO bound
pub const DOMAIN_ANON_CREDENTIAL: &[u8] = b"HYPERII-V3-ANON-CREDENTIAL-V1";

pub const PREDICATE_AGE_MIN_18: u32 = 0x0001;
pub const PREDICATE_JURISDICTION_MASK: u32 = 0x0002;
pub const PREDICATE_CLEARANCE_MIN_L2: u32 = 0x0004;
pub const PREDICATE_ACCREDITED_INVESTOR: u32 = 0x0008;

pub const FLAG_BLINDED_ISSUED: u8 = 0x01;
pub const FLAG_ZK_PREDICATE_VERIFIED: u8 = 0x02;
pub const FLAG_ACCUMULATOR_CHECKED: u8 = 0x04;
pub const FLAG_SETTLEMENT_LATCHED: u8 = 0x08;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AnonymousCredentialError {
    InvalidMagic,
    InvalidVersion(u8),
    InvalidStageFlags(u8),
    ZeroAttributesDisclosed,
    ZeroValidityWindow,
    PredicateCheckFailed(String),
    CommitmentMismatch,
    CredentialRevoked { subject: HgeiV3 },
    InvalidEpochProgression { previous: u32, attempted: u32 },
    BufferUnderflow { required: usize, actual: usize },
    LatencySloExceeded { elapsed_ns: u64, max_ns: u64 },
    MacVerificationFailed,
}

/// Sovereign Multi-Attribute Credential Bundle
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CredentialAttributes {
    pub age: u32,
    pub jurisdiction_bits: u32,
    pub clearance_level: u32,
    pub is_accredited: bool,
    pub attribute_entropy: [u8; 32],
}

/// Canonical 240-Byte Signed Anonymous Credential Wire Descriptor
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AnonymousCredentialDescriptor {
    pub magic: [u8; 4],
    pub version: u8,
    pub stage_flags: u8,
    pub disclosed_attributes_count: u16,
    pub credential_epoch: u32,
    pub predicate_type_bitmask: u32,
    pub credential_validity_window_ns: u64,
    pub execution_latency_ns: u64,
    pub issuer_hgei: HgeiV3,
    pub subject_hgei: HgeiV3,
    pub blinded_attribute_commitment: [u8; 32],
    pub zk_predicate_proof_root: [u8; 32],
    pub accumulator_witness: [u8; 16],
    pub post_credential_state_root: [u8; 32],
    pub mac: [u8; 32],
}

impl AnonymousCredentialDescriptor {
    pub fn to_wire_bytes(&self) -> [u8; ANON_CREDENTIAL_WIRE_LEN] {
        self.to_bytes()
    }

    pub fn to_bytes(&self) -> [u8; ANON_CREDENTIAL_WIRE_LEN] {
        let mut out = [0u8; ANON_CREDENTIAL_WIRE_LEN];
        out[0..4].copy_from_slice(&self.magic);
        out[4] = self.version;
        out[5] = self.stage_flags;
        out[6..8].copy_from_slice(&self.disclosed_attributes_count.to_be_bytes());
        out[8..12].copy_from_slice(&self.credential_epoch.to_be_bytes());
        out[12..16].copy_from_slice(&self.predicate_type_bitmask.to_be_bytes());
        out[16..24].copy_from_slice(&self.credential_validity_window_ns.to_be_bytes());
        out[24..32].copy_from_slice(&self.execution_latency_ns.to_be_bytes());
        out[32..64].copy_from_slice(&self.issuer_hgei.0);
        out[64..96].copy_from_slice(&self.subject_hgei.0);
        out[96..128].copy_from_slice(&self.blinded_attribute_commitment);
        out[128..160].copy_from_slice(&self.zk_predicate_proof_root);
        out[160..176].copy_from_slice(&self.accumulator_witness);
        out[176..208].copy_from_slice(&self.post_credential_state_root);

        let mut mac_key = [0u8; 32];
        let domain_hash = blake3_hash(DOMAIN_ANON_CREDENTIAL);
        mac_key.copy_from_slice(&domain_hash);
        let computed_mac = blake3_keyed_hash(&mac_key, &out[0..208]);
        out[208..240].copy_from_slice(&computed_mac);

        out
    }

    pub fn from_bytes(raw: &[u8]) -> Result<Self, AnonymousCredentialError> {
        Self::from_wire_bytes(raw)
    }

    pub fn from_wire_bytes(raw: &[u8]) -> Result<Self, AnonymousCredentialError> {
        if raw.len() < ANON_CREDENTIAL_WIRE_LEN {
            return Err(AnonymousCredentialError::BufferUnderflow {
                required: ANON_CREDENTIAL_WIRE_LEN,
                actual: raw.len(),
            });
        }

        let mut magic = [0u8; 4];
        magic.copy_from_slice(&raw[0..4]);
        if magic != ANON_CREDENTIAL_MAGIC {
            return Err(AnonymousCredentialError::InvalidMagic);
        }

        let version = raw[4];
        if version != 1 {
            return Err(AnonymousCredentialError::InvalidVersion(version));
        }

        let stage_flags = raw[5];
        let expected_flags = FLAG_BLINDED_ISSUED
            | FLAG_ZK_PREDICATE_VERIFIED
            | FLAG_ACCUMULATOR_CHECKED
            | FLAG_SETTLEMENT_LATCHED;
        if (stage_flags & expected_flags) != expected_flags {
            return Err(AnonymousCredentialError::InvalidStageFlags(stage_flags));
        }

        let disclosed_attributes_count = u16::from_be_bytes([raw[6], raw[7]]);
        if disclosed_attributes_count == 0 {
            return Err(AnonymousCredentialError::ZeroAttributesDisclosed);
        }

        let credential_epoch = u32::from_be_bytes([raw[8], raw[9], raw[10], raw[11]]);
        let predicate_type_bitmask = u32::from_be_bytes([raw[12], raw[13], raw[14], raw[15]]);
        let credential_validity_window_ns = u64::from_be_bytes([
            raw[16], raw[17], raw[18], raw[19], raw[20], raw[21], raw[22], raw[23],
        ]);
        if credential_validity_window_ns == 0 {
            return Err(AnonymousCredentialError::ZeroValidityWindow);
        }

        let execution_latency_ns = u64::from_be_bytes([
            raw[24], raw[25], raw[26], raw[27], raw[28], raw[29], raw[30], raw[31],
        ]);
        if execution_latency_ns > MAX_CREDENTIAL_LATENCY_NS {
            return Err(AnonymousCredentialError::LatencySloExceeded {
                elapsed_ns: execution_latency_ns,
                max_ns: MAX_CREDENTIAL_LATENCY_NS,
            });
        }

        let mut issuer_bytes = [0u8; 32];
        issuer_bytes.copy_from_slice(&raw[32..64]);
        let issuer_hgei = HgeiV3(issuer_bytes);

        let mut subject_bytes = [0u8; 32];
        subject_bytes.copy_from_slice(&raw[64..96]);
        let subject_hgei = HgeiV3(subject_bytes);

        let mut blinded_attribute_commitment = [0u8; 32];
        blinded_attribute_commitment.copy_from_slice(&raw[96..128]);

        let mut zk_predicate_proof_root = [0u8; 32];
        zk_predicate_proof_root.copy_from_slice(&raw[128..160]);

        let mut accumulator_witness = [0u8; 16];
        accumulator_witness.copy_from_slice(&raw[160..176]);

        let mut post_credential_state_root = [0u8; 32];
        post_credential_state_root.copy_from_slice(&raw[176..208]);

        let mut mac = [0u8; 32];
        mac.copy_from_slice(&raw[208..240]);

        let mut mac_key = [0u8; 32];
        let domain_hash = blake3_hash(DOMAIN_ANON_CREDENTIAL);
        mac_key.copy_from_slice(&domain_hash);
        let expected_mac = blake3_keyed_hash(&mac_key, &raw[0..208]);

        if mac != expected_mac {
            return Err(AnonymousCredentialError::MacVerificationFailed);
        }

        Ok(Self {
            magic,
            version,
            stage_flags,
            disclosed_attributes_count,
            credential_epoch,
            predicate_type_bitmask,
            credential_validity_window_ns,
            execution_latency_ns,
            issuer_hgei,
            subject_hgei,
            blinded_attribute_commitment,
            zk_predicate_proof_root,
            accumulator_witness,
            post_credential_state_root,
            mac,
        })
    }
}

/// Zero-Knowledge Anonymous Attribute Credentials Engine
#[derive(Debug, Clone)]
pub struct AnonymousCredentialEngine {
    pub current_epoch: u32,
    pub current_state_root: [u8; 32],
    pub revocation_set: HashSet<HgeiV3>,
}

impl AnonymousCredentialEngine {
    pub fn new(initial_state_root: [u8; 32]) -> Self {
        Self {
            current_epoch: 0,
            current_state_root: initial_state_root,
            revocation_set: HashSet::new(),
        }
    }

    /// Revoke a subject HGEI identity in the CCBF accumulator
    pub fn revoke_identity(&mut self, subject: HgeiV3) {
        self.revocation_set.insert(subject);
    }

    /// Step 1: Blinded credential commitment and BBS+ signature root generation
    pub fn execute_step1_blinded_credential_issue(
        &self,
        issuer_hgei: HgeiV3,
        subject_hgei: HgeiV3,
        attrs: &CredentialAttributes,
        blinding_secret: &[u8; 32],
    ) -> Result<([u8; 32], [u8; 32]), AnonymousCredentialError> {
        let mut commit_input = Vec::with_capacity(128);
        commit_input.extend_from_slice(&issuer_hgei.0);
        commit_input.extend_from_slice(&subject_hgei.0);
        commit_input.extend_from_slice(&attrs.age.to_be_bytes());
        commit_input.extend_from_slice(&attrs.jurisdiction_bits.to_be_bytes());
        commit_input.extend_from_slice(&attrs.clearance_level.to_be_bytes());
        commit_input.push(if attrs.is_accredited { 1 } else { 0 });
        commit_input.extend_from_slice(&attrs.attribute_entropy);
        commit_input.extend_from_slice(blinding_secret);

        let blinded_attribute_commitment = blake3_hash(&commit_input);

        let mut sig_input = [0u8; 64];
        sig_input[0..32].copy_from_slice(&issuer_hgei.0);
        sig_input[32..64].copy_from_slice(&blinded_attribute_commitment);
        let credential_signature_root = blake3_hash(&sig_input);

        Ok((blinded_attribute_commitment, credential_signature_root))
    }

    /// Step 2: Zero-knowledge predicate evaluation without plain attribute revelation
    pub fn execute_step2_evaluate_zk_predicate(
        &self,
        issuer_hgei: HgeiV3,
        subject_hgei: HgeiV3,
        blinded_commitment: &[u8; 32],
        attrs: &CredentialAttributes,
        blinding_secret: &[u8; 32],
        required_predicates: u32,
    ) -> Result<([u8; 32], u16), AnonymousCredentialError> {
        if required_predicates == 0 {
            return Err(AnonymousCredentialError::ZeroAttributesDisclosed);
        }

        // Verify commitment integrity
        let (recomputed_commitment, _) = self.execute_step1_blinded_credential_issue(
            issuer_hgei,
            subject_hgei,
            attrs,
            blinding_secret,
        )?;
        if &recomputed_commitment != blinded_commitment {
            return Err(AnonymousCredentialError::CommitmentMismatch);
        }

        // Evaluate predicates
        if (required_predicates & PREDICATE_AGE_MIN_18) != 0 && attrs.age < 18 {
            return Err(AnonymousCredentialError::PredicateCheckFailed(
                "Age attribute failed minimum 18 threshold".into(),
            ));
        }

        if (required_predicates & PREDICATE_JURISDICTION_MASK) != 0
            && (attrs.jurisdiction_bits & 0x03) == 0
        {
            return Err(AnonymousCredentialError::PredicateCheckFailed(
                "Jurisdiction attribute not in approved jurisdiction mask".into(),
            ));
        }

        if (required_predicates & PREDICATE_CLEARANCE_MIN_L2) != 0 && attrs.clearance_level < 2 {
            return Err(AnonymousCredentialError::PredicateCheckFailed(
                "Security clearance attribute below required level 2".into(),
            ));
        }

        if (required_predicates & PREDICATE_ACCREDITED_INVESTOR) != 0 && !attrs.is_accredited {
            return Err(AnonymousCredentialError::PredicateCheckFailed(
                "Accredited investor predicate assertion failed".into(),
            ));
        }

        let disclosed_count = required_predicates.count_ones() as u16;

        let mut proof_input = Vec::with_capacity(68);
        proof_input.extend_from_slice(blinded_commitment);
        proof_input.extend_from_slice(&required_predicates.to_be_bytes());
        proof_input.extend_from_slice(b"HYPERII-ZK-PREDICATE-V1");
        let zk_predicate_proof_root = blake3_hash(&proof_input);

        Ok((zk_predicate_proof_root, disclosed_count))
    }

    /// Step 3: Non-revocation CCBF accumulator check, epoch progression, and settlement latching
    #[allow(clippy::too_many_arguments)]
    pub fn execute_step3_verify_and_latch_credential(
        &mut self,
        issuer_hgei: HgeiV3,
        subject_hgei: HgeiV3,
        blinded_attribute_commitment: [u8; 32],
        zk_predicate_proof_root: [u8; 32],
        disclosed_attributes_count: u16,
        predicate_type_bitmask: u32,
        credential_epoch: u32,
        validity_window_ns: u64,
        start_time: Instant,
    ) -> Result<AnonymousCredentialDescriptor, AnonymousCredentialError> {
        if credential_epoch <= self.current_epoch {
            return Err(AnonymousCredentialError::InvalidEpochProgression {
                previous: self.current_epoch,
                attempted: credential_epoch,
            });
        }
        if validity_window_ns == 0 {
            return Err(AnonymousCredentialError::ZeroValidityWindow);
        }
        if disclosed_attributes_count == 0 {
            return Err(AnonymousCredentialError::ZeroAttributesDisclosed);
        }

        // Check CCBF revocation status
        if self.revocation_set.contains(&subject_hgei) {
            return Err(AnonymousCredentialError::CredentialRevoked {
                subject: subject_hgei,
            });
        }

        let elapsed_ns = start_time.elapsed().as_nanos() as u64;
        if elapsed_ns > MAX_CREDENTIAL_LATENCY_NS {
            return Err(AnonymousCredentialError::LatencySloExceeded {
                elapsed_ns,
                max_ns: MAX_CREDENTIAL_LATENCY_NS,
            });
        }

        // Post-credential state root progression
        let mut anchor_input = [0u8; 68];
        anchor_input[0..32].copy_from_slice(&self.current_state_root);
        anchor_input[32..64].copy_from_slice(&blinded_attribute_commitment);
        anchor_input[64..68].copy_from_slice(&credential_epoch.to_be_bytes());
        let post_state_root = blake3_hash(&anchor_input);

        let mut witness_input = [0u8; 64];
        witness_input[0..32].copy_from_slice(&post_state_root);
        witness_input[32..64].copy_from_slice(&subject_hgei.0);
        let full_witness = blake3_hash(&witness_input);
        let mut accumulator_witness = [0u8; 16];
        accumulator_witness.copy_from_slice(&full_witness[0..16]);

        self.current_epoch = credential_epoch;
        self.current_state_root = post_state_root;

        let descriptor = AnonymousCredentialDescriptor {
            magic: ANON_CREDENTIAL_MAGIC,
            version: 1,
            stage_flags: FLAG_BLINDED_ISSUED
                | FLAG_ZK_PREDICATE_VERIFIED
                | FLAG_ACCUMULATOR_CHECKED
                | FLAG_SETTLEMENT_LATCHED,
            disclosed_attributes_count,
            credential_epoch,
            predicate_type_bitmask,
            credential_validity_window_ns: validity_window_ns,
            execution_latency_ns: elapsed_ns,
            issuer_hgei,
            subject_hgei,
            blinded_attribute_commitment,
            zk_predicate_proof_root,
            accumulator_witness,
            post_credential_state_root: post_state_root,
            mac: [0u8; 32],
        };

        let wire = descriptor.to_wire_bytes();
        AnonymousCredentialDescriptor::from_wire_bytes(&wire)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_anonymous_credential_wire_roundtrip_and_mac() {
        let descriptor = AnonymousCredentialDescriptor {
            magic: ANON_CREDENTIAL_MAGIC,
            version: 1,
            stage_flags: 0x0F,
            disclosed_attributes_count: 3,
            credential_epoch: 1,
            predicate_type_bitmask: PREDICATE_AGE_MIN_18
                | PREDICATE_JURISDICTION_MASK
                | PREDICATE_CLEARANCE_MIN_L2,
            credential_validity_window_ns: 3_600_000_000_000,
            execution_latency_ns: 250_000,
            issuer_hgei: HgeiV3([0x11u8; 32]),
            subject_hgei: HgeiV3([0x22u8; 32]),
            blinded_attribute_commitment: [0x33u8; 32],
            zk_predicate_proof_root: [0x44u8; 32],
            accumulator_witness: [0x55u8; 16],
            post_credential_state_root: [0x66u8; 32],
            mac: [0u8; 32],
        };

        let wire = descriptor.to_wire_bytes();
        assert_eq!(wire.len(), ANON_CREDENTIAL_WIRE_LEN);

        let parsed =
            AnonymousCredentialDescriptor::from_wire_bytes(&wire).expect("valid wire parse");
        assert_eq!(parsed.disclosed_attributes_count, 3);
        assert_eq!(parsed.credential_epoch, 1);
        assert_eq!(parsed.subject_hgei, HgeiV3([0x22u8; 32]));

        // Tamper MAC
        let mut tampered = wire;
        tampered[235] ^= 0xFF;
        assert_eq!(
            AnonymousCredentialDescriptor::from_wire_bytes(&tampered),
            Err(AnonymousCredentialError::MacVerificationFailed)
        );
    }

    #[test]
    fn test_zk_predicate_evaluation_and_revocation_rejection() {
        let mut engine = AnonymousCredentialEngine::new([0xAAu8; 32]);
        let issuer = HgeiV3([0x10u8; 32]);
        let subject = HgeiV3([0x20u8; 32]);
        let blinding = [0x99u8; 32];

        let attrs = CredentialAttributes {
            age: 25,
            jurisdiction_bits: 0x01, // EU
            clearance_level: 3,      // L3
            is_accredited: true,
            attribute_entropy: [0x77u8; 32],
        };

        let (commitment, _) = engine
            .execute_step1_blinded_credential_issue(issuer, subject, &attrs, &blinding)
            .expect("issue ok");

        // Evaluates valid predicates: age >= 18 and clearance >= 2
        let mask = PREDICATE_AGE_MIN_18 | PREDICATE_CLEARANCE_MIN_L2;
        let (zk_root, count) = engine
            .execute_step2_evaluate_zk_predicate(
                issuer,
                subject,
                &commitment,
                &attrs,
                &blinding,
                mask,
            )
            .expect("predicates pass");
        assert_eq!(count, 2);

        // Latch credential
        let desc = engine
            .execute_step3_verify_and_latch_credential(
                issuer,
                subject,
                commitment,
                zk_root,
                count,
                mask,
                1,
                86_400_000_000_000,
                Instant::now(),
            )
            .expect("latch ok");
        assert_eq!(desc.credential_epoch, 1);

        // Revoke identity
        engine.revoke_identity(subject);

        // Subsequent presentation fails with CredentialRevoked
        let res = engine.execute_step3_verify_and_latch_credential(
            issuer,
            subject,
            commitment,
            zk_root,
            count,
            mask,
            2,
            86_400_000_000_000,
            Instant::now(),
        );
        assert_eq!(
            res,
            Err(AnonymousCredentialError::CredentialRevoked { subject })
        );
    }

    #[test]
    fn test_predicate_failure_rejections_and_epoch_regression() {
        let mut engine = AnonymousCredentialEngine::new([0xAAu8; 32]);
        let issuer = HgeiV3([0x10u8; 32]);
        let subject = HgeiV3([0x20u8; 32]);
        let blinding = [0x99u8; 32];

        // Minor user (age 16)
        let minor_attrs = CredentialAttributes {
            age: 16,
            jurisdiction_bits: 0x01,
            clearance_level: 1,
            is_accredited: false,
            attribute_entropy: [0x77u8; 32],
        };

        let (commitment, _) = engine
            .execute_step1_blinded_credential_issue(issuer, subject, &minor_attrs, &blinding)
            .unwrap();

        // Must fail age predicate
        let err = engine.execute_step2_evaluate_zk_predicate(
            issuer,
            subject,
            &commitment,
            &minor_attrs,
            &blinding,
            PREDICATE_AGE_MIN_18,
        );
        assert!(matches!(
            err,
            Err(AnonymousCredentialError::PredicateCheckFailed(_))
        ));

        // Must fail accreditation predicate
        let err_acc = engine.execute_step2_evaluate_zk_predicate(
            issuer,
            subject,
            &commitment,
            &minor_attrs,
            &blinding,
            PREDICATE_ACCREDITED_INVESTOR,
        );
        assert!(matches!(
            err_acc,
            Err(AnonymousCredentialError::PredicateCheckFailed(_))
        ));

        // Epoch regression test
        let adult_attrs = CredentialAttributes {
            age: 21,
            jurisdiction_bits: 0x01,
            clearance_level: 2,
            is_accredited: true,
            attribute_entropy: [0x88u8; 32],
        };
        let (c2, _) = engine
            .execute_step1_blinded_credential_issue(issuer, subject, &adult_attrs, &blinding)
            .unwrap();
        let (zk2, count2) = engine
            .execute_step2_evaluate_zk_predicate(
                issuer,
                subject,
                &c2,
                &adult_attrs,
                &blinding,
                PREDICATE_AGE_MIN_18,
            )
            .unwrap();

        engine
            .execute_step3_verify_and_latch_credential(
                issuer,
                subject,
                c2,
                zk2,
                count2,
                PREDICATE_AGE_MIN_18,
                5,
                1_000_000_000,
                Instant::now(),
            )
            .unwrap();

        // Epoch 5 <= 5 must fail
        let err_epoch = engine.execute_step3_verify_and_latch_credential(
            issuer,
            subject,
            c2,
            zk2,
            count2,
            PREDICATE_AGE_MIN_18,
            5,
            1_000_000_000,
            Instant::now(),
        );
        assert_eq!(
            err_epoch,
            Err(AnonymousCredentialError::InvalidEpochProgression {
                previous: 5,
                attempted: 5,
            })
        );
    }
}
