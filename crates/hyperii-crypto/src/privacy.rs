#![forbid(unsafe_code)]
//! # `privacy` — Cryptographic Privacy Profile, Blinded Discovery & Constant-Rate Traffic-Shaping Engine (Stage 53 / ADR-339)
//!
//! Provides metadata protection, unlinkable identity blinding, and constant-rate packet quantization
//! aligned with `F10` ("Privacy Profile: Blinded Discovery, Ephemeral IDs, Padding, Optional Onion Routing")
//! in `review & changes02.docx`.
//!
//! ### Core Architectural Guarantees:
//! 1. **Tor v3-Style Epoch Identity Blinding**:
//!    Derives cryptographic time-partitioned blinded identifiers from root sovereign identities:
//!    $$\text{HGEI}_\text{blinded} = \text{BLAKE3::derive\_key}(\text{"HYPERII-V3-KEY-BLINDING-V1"}, \text{HGEI} \parallel \text{Epoch} \parallel \text{Context})$$
//!    External observers and intermediary relays cannot correlate calls across distinct epochs or domains.
//! 2. **Constant-Rate Quantized Padding Classes**:
//!    Traffic-shaping engine standardizing payloads into 3 fixed byte quantization bins (256B, 1024B, 4096B)
//!    with cryptographically indistinguishable dummy padding to defeat machine-learning traffic analysis
//!    and packet-length side channels.
//! 3. **Canonical 224-Byte Wire Descriptor (`WIRE_LEN = 224`, Magic `HPR1`)**:
//!    Cryptographically authenticated privacy commitment envelope verified with keyed BLAKE3 MACs under
//!    domain separation (`ADR-301`).

use crate::{blake3_derive_key, blake3_hash, blake3_keyed_hash, constant_time_eq_32, HgeiV3};

/// Domain separation context string for privacy session descriptors (`ADR-301`).
pub const DOMAIN_PRIVACY_PROFILE: &str = "HYPERII-V3-PRIVACY-V1";

/// Domain separation context string for epoch-based identity blinding (`ADR-339`).
pub const DOMAIN_KEY_BLINDING: &str = "HYPERII-V3-KEY-BLINDING-V1";

/// Wire magic prefix for privacy descriptors ('HPR1').
pub const PRIVACY_MAGIC: [u8; 4] = [0x48, 0x50, 0x52, 0x31];

/// Standard packet quantization tiers for side-channel defense.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum PaddingTier {
    /// Tier 256: 256 bytes total frame payload (low-latency interactive signals).
    Tier256 = 0x01,
    /// Tier 1024: 1024 bytes total frame payload (normal RPC and contract actions).
    Tier1024 = 0x02,
    /// Tier 4096: 4096 bytes total frame payload (bulk data and streaming bursts).
    Tier4096 = 0x03,
}

impl PaddingTier {
    /// Return the exact target byte length for this padding tier.
    pub fn target_bytes(&self) -> usize {
        match self {
            Self::Tier256 => 256,
            Self::Tier1024 => 1024,
            Self::Tier4096 => 4096,
        }
    }

    /// Parse from wire representation byte.
    pub fn from_u8(val: u8) -> Result<Self, PrivacyError> {
        match val {
            0x01 => Ok(Self::Tier256),
            0x02 => Ok(Self::Tier1024),
            0x03 => Ok(Self::Tier4096),
            other => Err(PrivacyError::InvalidParameter(format!(
                "Invalid PaddingTier byte: {:#04x}",
                other
            ))),
        }
    }

    /// Automatically select the smallest tier that fits the unpadded payload plus 2-byte header.
    pub fn select_for_len(unpadded_len: usize) -> Result<Self, PrivacyError> {
        let needed = unpadded_len.saturating_add(2);
        if needed <= 256 {
            Ok(Self::Tier256)
        } else if needed <= 1024 {
            Ok(Self::Tier1024)
        } else if needed <= 4096 {
            Ok(Self::Tier4096)
        } else {
            Err(PrivacyError::PayloadExceedsTier {
                payload_len: unpadded_len,
                tier_capacity: 4094,
            })
        }
    }
}

/// Errors occurring during identity blinding, padding shaping, or privacy session verification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PrivacyError {
    /// Wire frame length mismatch.
    InvalidWireLength { expected: usize, received: usize },
    /// Magic frame header does not match expected identifier.
    InvalidMagic,
    /// Authorization MAC verification failed.
    AuthenticationFailed,
    /// Payload exceeds capacity of selected padding tier.
    PayloadExceedsTier {
        payload_len: usize,
        tier_capacity: usize,
    },
    /// Padding envelope is corrupted or has an invalid framing length.
    InvalidPadding,
    /// Invalid parameter value.
    InvalidParameter(String),
}

/// Epoch-blinded self-certifying identity (`BlindedHgei`).
///
/// Unlinkable across epochs without knowledge of the root inception private key.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct BlindedHgei(pub [u8; 32]);

impl BlindedHgei {
    /// Derive a blinded identifier for a given epoch and context salt.
    pub fn derive(root_hgei: &HgeiV3, epoch: u64, context_salt: &str) -> Self {
        let mut material = Vec::with_capacity(32 + 8 + context_salt.len());
        material.extend_from_slice(&root_hgei.0);
        material.extend_from_slice(&epoch.to_be_bytes());
        material.extend_from_slice(context_salt.as_bytes());

        let blinded_key = blake3_derive_key(DOMAIN_KEY_BLINDING, &material);
        Self(blinded_key)
    }
}

/// Constant-rate traffic shaper quantizing frames into uniform padding tiers.
pub struct TrafficShaper;

impl TrafficShaper {
    /// Pad an arbitrary payload into a constant-size tier frame.
    /// Frame layout: `[payload_len: u16 (big-endian)][payload bytes][keyed pseudorandom dummy padding]`
    pub fn pad(
        payload: &[u8],
        tier: PaddingTier,
        pad_key: &[u8; 32],
    ) -> Result<Vec<u8>, PrivacyError> {
        let target = tier.target_bytes();
        let payload_len = payload.len();
        if payload_len + 2 > target {
            return Err(PrivacyError::PayloadExceedsTier {
                payload_len,
                tier_capacity: target - 2,
            });
        }

        let mut out = Vec::with_capacity(target);
        out.extend_from_slice(&(payload_len as u16).to_be_bytes());
        out.extend_from_slice(payload);

        let padding_needed = target - out.len();
        if padding_needed > 0 {
            // Generate deterministic cryptographic dummy stream based on pad_key and payload hash
            let payload_digest = blake3_hash(payload);
            let mut stream_seed = [0u8; 32];
            for i in 0..32 {
                stream_seed[i] = pad_key[i] ^ payload_digest[i];
            }

            let mut block_idx = 0u64;
            while out.len() < target {
                let mut block_input = [0u8; 40];
                block_input[0..32].copy_from_slice(&stream_seed);
                block_input[32..40].copy_from_slice(&block_idx.to_be_bytes());
                let block = blake3_hash(&block_input);
                let to_take = (target - out.len()).min(32);
                out.extend_from_slice(&block[0..to_take]);
                block_idx += 1;
            }
        }

        Ok(out)
    }

    /// Strip padding from a constant-size tier frame.
    pub fn unpad(padded: &[u8], tier: PaddingTier) -> Result<Vec<u8>, PrivacyError> {
        if padded.len() != tier.target_bytes() {
            return Err(PrivacyError::InvalidWireLength {
                expected: tier.target_bytes(),
                received: padded.len(),
            });
        }

        let payload_len = u16::from_be_bytes([padded[0], padded[1]]) as usize;
        let max_allowed = tier.target_bytes() - 2;
        if payload_len > max_allowed {
            return Err(PrivacyError::InvalidPadding);
        }

        Ok(padded[2..2 + payload_len].to_vec())
    }
}

/// Canonical 224-byte wire descriptor certifying an authenticated privacy session frame (`ADR-339`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PrivacySessionDescriptor {
    /// Unique 32-byte session identifier.
    pub session_id: [u8; 32],
    /// Originating sender's blinded identity.
    pub blinded_hgei: BlindedHgei,
    /// Destination peer's blinded identity.
    pub target_blinded_hgei: BlindedHgei,
    /// Temporal epoch coordinate.
    pub epoch: u64,
    /// Monotonic causal Hybrid Logical Clock timestamp.
    pub hlc_timestamp: u64,
    /// Standardized padding tier.
    pub padding_tier: PaddingTier,
    /// Multi-hop circuit hop count.
    pub circuit_hops: u8,
    /// Reserved configuration flags / future forward-secrecy indicators.
    pub reserved_flags: [u8; 10],
    /// Cryptographic digest of unpadded payload.
    pub payload_digest: [u8; 32],
    /// Ephemeral circuit key commitment.
    pub circuit_commitment: [u8; 32],
    /// Keyed BLAKE3 MAC authenticating the privacy envelope.
    pub privacy_auth_mac: [u8; 32],
}

impl PrivacySessionDescriptor {
    /// Fixed canonical wire length in bytes: exactly 224 bytes.
    pub const WIRE_LEN: usize = 224;

    /// Compute keyed BLAKE3 authorization MAC.
    #[allow(clippy::too_many_arguments)]
    pub fn compute_mac(
        session_id: &[u8; 32],
        blinded_hgei: &BlindedHgei,
        target_blinded_hgei: &BlindedHgei,
        epoch: u64,
        hlc_timestamp: u64,
        padding_tier: PaddingTier,
        circuit_hops: u8,
        reserved_flags: &[u8; 10],
        payload_digest: &[u8; 32],
        circuit_commitment: &[u8; 32],
        auth_key: &[u8; 32],
    ) -> [u8; 32] {
        let mut msg = [0u8; 192];
        msg[0..32].copy_from_slice(session_id);
        msg[32..64].copy_from_slice(&blinded_hgei.0);
        msg[64..96].copy_from_slice(&target_blinded_hgei.0);
        msg[96..104].copy_from_slice(&epoch.to_be_bytes());
        msg[104..112].copy_from_slice(&hlc_timestamp.to_be_bytes());
        msg[112] = padding_tier as u8;
        msg[113] = circuit_hops;
        msg[114..124].copy_from_slice(reserved_flags);
        msg[124..128].copy_from_slice(&PRIVACY_MAGIC);
        msg[128..160].copy_from_slice(payload_digest);
        msg[160..192].copy_from_slice(circuit_commitment);

        blake3_keyed_hash(auth_key, &msg)
    }

    /// Construct a new signed privacy session descriptor.
    #[allow(clippy::too_many_arguments)]
    pub fn new_signed(
        session_id: [u8; 32],
        blinded_hgei: BlindedHgei,
        target_blinded_hgei: BlindedHgei,
        epoch: u64,
        hlc_timestamp: u64,
        padding_tier: PaddingTier,
        circuit_hops: u8,
        reserved_flags: [u8; 10],
        payload_digest: [u8; 32],
        circuit_commitment: [u8; 32],
        auth_key: &[u8; 32],
    ) -> Self {
        let mac = Self::compute_mac(
            &session_id,
            &blinded_hgei,
            &target_blinded_hgei,
            epoch,
            hlc_timestamp,
            padding_tier,
            circuit_hops,
            &reserved_flags,
            &payload_digest,
            &circuit_commitment,
            auth_key,
        );

        Self {
            session_id,
            blinded_hgei,
            target_blinded_hgei,
            epoch,
            hlc_timestamp,
            padding_tier,
            circuit_hops,
            reserved_flags,
            payload_digest,
            circuit_commitment,
            privacy_auth_mac: mac,
        }
    }

    /// Verify descriptor MAC authenticity in constant time.
    pub fn verify_mac(&self, auth_key: &[u8; 32]) -> bool {
        let expected = Self::compute_mac(
            &self.session_id,
            &self.blinded_hgei,
            &self.target_blinded_hgei,
            self.epoch,
            self.hlc_timestamp,
            self.padding_tier,
            self.circuit_hops,
            &self.reserved_flags,
            &self.payload_digest,
            &self.circuit_commitment,
            auth_key,
        );
        constant_time_eq_32(&self.privacy_auth_mac, &expected)
    }

    /// Serialize into canonical 224-byte wire buffer.
    /// Layout:
    /// - `[0..4]`    : Magic "HPR1" (4 bytes)
    /// - `[4..36]`   : Session ID (32 bytes)
    /// - `[36..68]`  : Blinded HGEI (32 bytes)
    /// - `[68..100]` : Target Blinded HGEI (32 bytes)
    /// - `[100..108]`: Epoch (8 bytes)
    /// - `[108..116]`: HLC Timestamp (8 bytes)
    /// - `[116]`     : Padding Tier (1 byte)
    /// - `[117]`     : Circuit Hops (1 byte)
    /// - `[118..128]`: Reserved Flags (10 bytes)
    /// - `[128..160]`: Payload Digest (32 bytes)
    /// - `[160..192]`: Circuit Commitment (32 bytes)
    /// - `[192..224]`: Privacy Auth MAC (32 bytes)
    pub fn to_wire_bytes(&self) -> [u8; Self::WIRE_LEN] {
        let mut wire = [0u8; Self::WIRE_LEN];
        wire[0..4].copy_from_slice(&PRIVACY_MAGIC);
        wire[4..36].copy_from_slice(&self.session_id);
        wire[36..68].copy_from_slice(&self.blinded_hgei.0);
        wire[68..100].copy_from_slice(&self.target_blinded_hgei.0);
        wire[100..108].copy_from_slice(&self.epoch.to_be_bytes());
        wire[108..116].copy_from_slice(&self.hlc_timestamp.to_be_bytes());
        wire[116] = self.padding_tier as u8;
        wire[117] = self.circuit_hops;
        wire[118..128].copy_from_slice(&self.reserved_flags);
        wire[128..160].copy_from_slice(&self.payload_digest);
        wire[160..192].copy_from_slice(&self.circuit_commitment);
        wire[192..224].copy_from_slice(&self.privacy_auth_mac);
        wire
    }

    /// Decode from canonical 224-byte wire slice.
    pub fn from_wire_bytes(wire: &[u8]) -> Result<Self, PrivacyError> {
        if wire.len() != Self::WIRE_LEN {
            return Err(PrivacyError::InvalidWireLength {
                expected: Self::WIRE_LEN,
                received: wire.len(),
            });
        }

        if wire[0..4] != PRIVACY_MAGIC {
            return Err(PrivacyError::InvalidMagic);
        }

        let mut session_id = [0u8; 32];
        session_id.copy_from_slice(&wire[4..36]);

        let mut blinded_raw = [0u8; 32];
        blinded_raw.copy_from_slice(&wire[36..68]);
        let blinded_hgei = BlindedHgei(blinded_raw);

        let mut target_raw = [0u8; 32];
        target_raw.copy_from_slice(&wire[68..100]);
        let target_blinded_hgei = BlindedHgei(target_raw);

        let epoch = u64::from_be_bytes(wire[100..108].try_into().unwrap());
        let hlc_timestamp = u64::from_be_bytes(wire[108..116].try_into().unwrap());

        let padding_tier = PaddingTier::from_u8(wire[116])?;
        let circuit_hops = wire[117];

        let mut reserved_flags = [0u8; 10];
        reserved_flags.copy_from_slice(&wire[118..128]);

        let mut payload_digest = [0u8; 32];
        payload_digest.copy_from_slice(&wire[128..160]);

        let mut circuit_commitment = [0u8; 32];
        circuit_commitment.copy_from_slice(&wire[160..192]);

        let mut privacy_auth_mac = [0u8; 32];
        privacy_auth_mac.copy_from_slice(&wire[192..224]);

        Ok(Self {
            session_id,
            blinded_hgei,
            target_blinded_hgei,
            epoch,
            hlc_timestamp,
            padding_tier,
            circuit_hops,
            reserved_flags,
            payload_digest,
            circuit_commitment,
            privacy_auth_mac,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_epoch_identity_blinding_unlinkability() {
        let root = HgeiV3::from_inception_bytes(b"test:alice:root_identity");

        // Same root identity in different epochs must yield completely different blinded IDs
        let b1 = BlindedHgei::derive(&root, 100, "directory_lookup");
        let b2 = BlindedHgei::derive(&root, 101, "directory_lookup");
        let b3 = BlindedHgei::derive(&root, 100, "telemetry_reporting");

        assert_ne!(b1, b2, "Different epochs must yield unlinkable blinded IDs");
        assert_ne!(
            b1, b3,
            "Different contexts must yield unlinkable blinded IDs"
        );

        // Determinism: Same root, epoch, and context must reproduce bit-for-bit identical blinded ID
        let b1_reproduced = BlindedHgei::derive(&root, 100, "directory_lookup");
        assert_eq!(b1, b1_reproduced);
    }

    #[test]
    fn test_traffic_shaper_padding_and_unpadding() {
        let pad_key = [0x55u8; 32];
        let original_data = b"CRITICAL_PRIVATE_PAYLOAD_FOR_SWARM_AGENT";

        // Auto-select tier
        let tier = PaddingTier::select_for_len(original_data.len()).unwrap();
        assert_eq!(tier, PaddingTier::Tier256);

        // Pad to 256 bytes
        let padded = TrafficShaper::pad(original_data, tier, &pad_key).expect("padding succeeds");
        assert_eq!(padded.len(), 256);

        // Unpad
        let unpadded = TrafficShaper::unpad(&padded, tier).expect("unpadding succeeds");
        assert_eq!(unpadded, original_data);

        // Test tier overflow error
        let huge_data = vec![0xAAu8; 5000];
        assert_eq!(
            PaddingTier::select_for_len(huge_data.len()),
            Err(PrivacyError::PayloadExceedsTier {
                payload_len: 5000,
                tier_capacity: 4094,
            })
        );
    }

    #[test]
    fn test_224_byte_privacy_wire_codec_and_mac_tampering() {
        let auth_key = [0x77u8; 32];
        let root_a = HgeiV3([0x01; 32]);
        let root_b = HgeiV3([0x02; 32]);

        let blinded_a = BlindedHgei::derive(&root_a, 50, "test_context");
        let blinded_b = BlindedHgei::derive(&root_b, 50, "test_context");

        let desc = PrivacySessionDescriptor::new_signed(
            [0x11u8; 32],
            blinded_a,
            blinded_b,
            50,
            1500,
            PaddingTier::Tier1024,
            3,
            [0; 10],
            [0xAA; 32],
            [0xBB; 32],
            &auth_key,
        );

        let wire = desc.to_wire_bytes();
        assert_eq!(wire.len(), PrivacySessionDescriptor::WIRE_LEN);
        assert_eq!(wire.len(), 224);

        let decoded = PrivacySessionDescriptor::from_wire_bytes(&wire).expect("decoding succeeds");
        assert_eq!(decoded.session_id, [0x11u8; 32]);
        assert_eq!(decoded.epoch, 50);
        assert_eq!(decoded.padding_tier, PaddingTier::Tier1024);
        assert_eq!(decoded.circuit_hops, 3);
        assert!(decoded.verify_mac(&auth_key));

        // Tamper magic
        let mut corrupt_magic = wire;
        corrupt_magic[0] ^= 0x55;
        assert_eq!(
            PrivacySessionDescriptor::from_wire_bytes(&corrupt_magic),
            Err(PrivacyError::InvalidMagic)
        );

        // Tamper MAC
        let mut corrupt_mac = wire;
        corrupt_mac[200] ^= 0x01;
        let parsed_corrupt = PrivacySessionDescriptor::from_wire_bytes(&corrupt_mac).unwrap();
        assert!(!parsed_corrupt.verify_mac(&auth_key));
    }
}
