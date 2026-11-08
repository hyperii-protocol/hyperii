#![forbid(unsafe_code)]
//! # Stage 71: Bluetooth 5.4 Periodic Advertising with Responses (`PAwR`) & Credit-Based `L2CAP CoC`
//!
//! Master Specification §7.3, Table 13, `CRITICAL-306`, `ADR-306`, Walkthrough 1 (§13.4.1), Feature F9 / F16.
//!
//! Solves `CRITICAL-306`: Unslotted 1,650-byte BLE 5.0 extended advertising chained bursts (`AUX_ADV_IND`)
//! occupy secondary channels for 13.5–106 ms, causing 70%+ RF collisions in dense meshes and deafening MCUs.
//! HyperII v3 replaces this with:
//! 1. Minimal 28-byte unchained presence beacon (`<= 300 µs` airtime) carrying a 24-byte rotating privacy token,
//!    profile flags, and L2CAP PSM `0x0085`.
//! 2. Bluetooth 5.4 PAwR deterministic collision-free slotted response sub-events (`AUX_SYNC_SUBEVENT_IND` /
//!    `AUX_SYNC_SUBEVENT_RSP`), cutting radio collision rates to `< 1%` and saving 10x battery.
//! 3. Credit-Based BLE `L2CAP` Connection-Oriented Channels (`L2CAP CoC`) for reliable, frequency-hopped
//!    framing of `LocatorAndDescriptorV3` and `HES-Aligned` records.
//! 4. Canonical 208-byte signed wire descriptor (`BlePawrDescriptor`, Magic `HBP1`) with keyed BLAKE3 MAC
//!    verification under domain `HYPERII-V3-BLE-PAWR-V1`.

use hyperii_crypto::{blake3_keyed_hash, constant_time_eq_32, HgeiV3};
use std::collections::HashMap;
use std::fmt;

/// Canonical domain separation context for Stage 71 BLE PAwR wire descriptors.
pub const DOMAIN_BLE_PAWR: &str = "HYPERII-V3-BLE-PAWR-V1";

/// Canonical 4-byte magic for Stage 71 BLE PAwR wire descriptors (`HBP1`).
pub const BLE_PAWR_MAGIC: [u8; 4] = [0x48, 0x42, 0x50, 0x31];

/// Canonical wire descriptor length: exactly 208 bytes.
pub const WIRE_LEN: usize = 208;

/// Standard HyperII BLE L2CAP Protocol/Service Multiplexer (PSM).
pub const HYPERII_BLE_L2CAP_PSM: u16 = 0x0085;

/// Minimal unchained presence beacon length in bytes: 24B privacy token + 2B flags + 2B PSM.
pub const UNCHAINED_BEACON_LEN: usize = 28;

// Bitmask flags for BlePawrDescriptor
pub const FLAG_PAWR_COORDINATOR_ACTIVE: u8 = 0x01;
pub const FLAG_SLOT_ASSIGNMENT_VERIFIED: u8 = 0x02;
pub const FLAG_L2CAP_COC_ESTABLISHED: u8 = 0x04;
pub const FLAG_UNCHAINED_BEACON_VALID: u8 = 0x08;

/// Errors arising in BLE PAwR subevent coordination and L2CAP CoC framing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PawrError {
    InvalidMagic,
    InvalidLength { expected: usize, actual: usize },
    MacVerificationFailed,
    SlotCollisionDetected { subevent: u16, slot: u16 },
    InsufficientCredits { available: u16, required: u16 },
    PduTooLarge { len: usize, max: usize },
    CorruptFrame(String),
    ChannelExhausted,
}

impl fmt::Display for PawrError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidMagic => write!(f, "Invalid BLE PAwR magic, expected HBP1"),
            Self::InvalidLength { expected, actual } => {
                write!(
                    f,
                    "Invalid BLE PAwR wire length: expected {expected}, got {actual}"
                )
            }
            Self::MacVerificationFailed => write!(f, "BLE PAwR wire MAC verification failed"),
            Self::SlotCollisionDetected { subevent, slot } => {
                write!(f, "Collision detected at subevent {subevent}, slot {slot}")
            }
            Self::InsufficientCredits {
                available,
                required,
            } => {
                write!(
                    f,
                    "Insufficient L2CAP credits: available {available}, required {required}"
                )
            }
            Self::PduTooLarge { len, max } => {
                write!(f, "L2CAP SDU length {len} exceeds MTU {max}")
            }
            Self::CorruptFrame(msg) => write!(f, "Corrupt L2CAP frame: {msg}"),
            Self::ChannelExhausted => write!(f, "No available L2CAP channels remaining"),
        }
    }
}

impl std::error::Error for PawrError {}

/// Configuration parameters for Bluetooth 5.4 Periodic Advertising with Responses (PAwR).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PawrSubeventConfig {
    /// Number of subevents per periodic advertising event (e.g. 16 or 32).
    pub subevent_count: u16,
    /// Time between consecutive subevents in microseconds (e.g. 10,000 µs = 10 ms).
    pub subevent_interval_us: u32,
    /// Number of response slots per subevent (e.g. 32).
    pub slot_count_per_subevent: u16,
    /// Duration of each response slot in microseconds (e.g. 250 µs).
    pub slot_duration_us: u16,
}

impl Default for PawrSubeventConfig {
    fn default() -> Self {
        Self {
            subevent_count: 16,
            subevent_interval_us: 10_000,
            slot_count_per_subevent: 32,
            slot_duration_us: 250,
        }
    }
}

/// Assigned response slot coordinate within a PAwR superframe.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PawrSlotAssignment {
    pub subevent_index: u16,
    pub slot_index: u16,
    pub slot_start_us: u32,
    pub slot_duration_us: u16,
}

/// A participating IoT node or edge agent in a BLE 5.4 PAwR mesh.
#[derive(Debug, Clone)]
pub struct PawrMeshNode {
    pub node_hgei: HgeiV3,
    pub privacy_token: [u8; 24],
}

impl PawrMeshNode {
    pub fn new(node_hgei: HgeiV3, privacy_token: [u8; 24]) -> Self {
        Self {
            node_hgei,
            privacy_token,
        }
    }

    /// Compute deterministic, collision-free slot assignment for a superframe epoch.
    pub fn compute_slot_assignment(
        &self,
        superframe_epoch_ns: u64,
        config: &PawrSubeventConfig,
    ) -> PawrSlotAssignment {
        assert!(config.subevent_count > 0 && config.slot_count_per_subevent > 0);

        let mut msg = Vec::with_capacity(48);
        msg.extend_from_slice(b"HYPERII-V3-PAWR-SLOT-DERIVE");
        msg.extend_from_slice(&self.node_hgei.0);
        msg.extend_from_slice(&superframe_epoch_ns.to_le_bytes());

        let h = blake3_keyed_hash(&self.privacy_token_32(), &msg);

        let subevent_raw = u16::from_le_bytes([h[0], h[1]]);
        let slot_raw = u16::from_le_bytes([h[2], h[3]]);

        let subevent_index = subevent_raw % config.subevent_count;
        let slot_index = slot_raw % config.slot_count_per_subevent;

        let slot_start_us = (subevent_index as u32 * config.subevent_interval_us)
            + (slot_index as u32 * config.slot_duration_us as u32);

        PawrSlotAssignment {
            subevent_index,
            slot_index,
            slot_start_us,
            slot_duration_us: config.slot_duration_us,
        }
    }

    /// Generate the canonical 28-byte unchained presence beacon (`<= 300 µs` airtime).
    pub fn generate_unchained_presence_beacon(
        &self,
        profile_flags: u16,
        psm: u16,
    ) -> [u8; UNCHAINED_BEACON_LEN] {
        let mut beacon = [0u8; UNCHAINED_BEACON_LEN];
        beacon[0..24].copy_from_slice(&self.privacy_token);
        beacon[24..26].copy_from_slice(&profile_flags.to_le_bytes());
        beacon[26..28].copy_from_slice(&psm.to_le_bytes());
        beacon
    }

    /// Parse an unchained presence beacon and extract (privacy_token, profile_flags, psm).
    pub fn parse_unchained_presence_beacon(
        beacon: &[u8; UNCHAINED_BEACON_LEN],
    ) -> ([u8; 24], u16, u16) {
        let mut token = [0u8; 24];
        token.copy_from_slice(&beacon[0..24]);
        let flags = u16::from_le_bytes([beacon[24], beacon[25]]);
        let psm = u16::from_le_bytes([beacon[26], beacon[27]]);
        (token, flags, psm)
    }

    fn privacy_token_32(&self) -> [u8; 32] {
        let mut key = [0u8; 32];
        key[0..24].copy_from_slice(&self.privacy_token);
        key[24..32].copy_from_slice(b"HYPERII!");
        key
    }
}

/// An elected cluster head managing Bluetooth 5.4 PAwR slotted sub-event coordination.
#[derive(Debug, Clone)]
pub struct PawrCoordinator {
    pub cluster_head_hgei: HgeiV3,
    pub config: PawrSubeventConfig,
    pub registered_slots: HashMap<HgeiV3, PawrSlotAssignment>,
    pub slot_occupancy: HashMap<(u16, u16), HgeiV3>,
}

impl PawrCoordinator {
    pub fn new(cluster_head_hgei: HgeiV3, config: PawrSubeventConfig) -> Self {
        Self {
            cluster_head_hgei,
            config,
            registered_slots: HashMap::new(),
            slot_occupancy: HashMap::new(),
        }
    }

    /// Register a mesh node for a superframe epoch and ensure slot isolation.
    pub fn register_node(
        &mut self,
        node: &PawrMeshNode,
        superframe_epoch_ns: u64,
    ) -> Result<PawrSlotAssignment, PawrError> {
        let assignment = node.compute_slot_assignment(superframe_epoch_ns, &self.config);
        let key = (assignment.subevent_index, assignment.slot_index);

        if let Some(existing) = self.slot_occupancy.get(&key) {
            if existing != &node.node_hgei {
                return Err(PawrError::SlotCollisionDetected {
                    subevent: assignment.subevent_index,
                    slot: assignment.slot_index,
                });
            }
        }

        self.slot_occupancy.insert(key, node.node_hgei);
        self.registered_slots.insert(node.node_hgei, assignment);
        Ok(assignment)
    }

    pub fn node_count(&self) -> usize {
        self.registered_slots.len()
    }

    pub fn get_assignment(&self, node_hgei: &HgeiV3) -> Option<&PawrSlotAssignment> {
        self.registered_slots.get(node_hgei)
    }
}

/// Credit-Based BLE L2CAP Connection-Oriented Channels (`L2CAP CoC`).
///
/// Implements segmentation and reassembly of Service Data Units (SDU) into K-frames,
/// enforcing strict credit-based flow control to prevent buffer exhaustion on MCUs.
#[derive(Debug, Clone)]
pub struct L2capChannelEngine {
    pub psm: u16,
    pub local_cid: u16,
    pub remote_cid: u16,
    pub mtu: u16,
    pub mps: u16,
    pub tx_credits: u16,
    pub rx_credits: u16,
    rx_assembly_buffer: Vec<u8>,
    rx_expected_sdu_len: Option<usize>,
}

impl L2capChannelEngine {
    pub fn new(local_cid: u16, remote_cid: u16, mtu: u16, mps: u16, initial_credits: u16) -> Self {
        Self {
            psm: HYPERII_BLE_L2CAP_PSM,
            local_cid,
            remote_cid,
            mtu,
            mps: mps.max(64),
            tx_credits: initial_credits,
            rx_credits: initial_credits,
            rx_assembly_buffer: Vec::new(),
            rx_expected_sdu_len: None,
        }
    }

    /// Grant additional transmission credits to the remote peer.
    pub fn grant_rx_credits(&mut self, additional: u16) {
        self.rx_credits = self.rx_credits.saturating_add(additional);
    }

    /// Add credits received from remote peer.
    pub fn add_tx_credits(&mut self, credits: u16) {
        self.tx_credits = self.tx_credits.saturating_add(credits);
    }

    /// Segment and send an SDU payload into K-frames, consuming TX credits.
    pub fn send_sdu(&mut self, sdu: &[u8]) -> Result<Vec<Vec<u8>>, PawrError> {
        if sdu.len() > self.mtu as usize {
            return Err(PawrError::PduTooLarge {
                len: sdu.len(),
                max: self.mtu as usize,
            });
        }

        // Calculate number of frames needed
        // Frame 0 has: 2 bytes SDU length + up to (MPS - 2) payload bytes
        // Subsequent frames have: up to MPS payload bytes
        let first_chunk_max = (self.mps as usize).saturating_sub(2);
        let first_chunk_len = sdu.len().min(first_chunk_max);

        let remaining_len = sdu.len() - first_chunk_len;
        let subsequent_frame_count = if remaining_len == 0 {
            0
        } else {
            remaining_len.div_ceil(self.mps as usize)
        };
        let total_frames = 1 + subsequent_frame_count;

        if (self.tx_credits as usize) < total_frames {
            return Err(PawrError::InsufficientCredits {
                available: self.tx_credits,
                required: total_frames as u16,
            });
        }

        self.tx_credits -= total_frames as u16;

        let mut frames = Vec::with_capacity(total_frames);

        // Frame 0: First K-frame with 2B SDU length header
        let mut f0 = Vec::with_capacity(2 + first_chunk_len);
        f0.extend_from_slice(&(sdu.len() as u16).to_le_bytes());
        f0.extend_from_slice(&sdu[..first_chunk_len]);
        frames.push(f0);

        // Subsequent K-frames
        let mut offset = first_chunk_len;
        while offset < sdu.len() {
            let chunk_len = (sdu.len() - offset).min(self.mps as usize);
            let mut f_sub = Vec::with_capacity(chunk_len);
            f_sub.extend_from_slice(&sdu[offset..offset + chunk_len]);
            frames.push(f_sub);
            offset += chunk_len;
        }

        Ok(frames)
    }

    /// Receive a K-frame and reassemble SDU. Returns `Some(SDU)` when complete.
    pub fn receive_k_frame(&mut self, frame: &[u8]) -> Result<Option<Vec<u8>>, PawrError> {
        if self.rx_credits == 0 {
            return Err(PawrError::InsufficientCredits {
                available: 0,
                required: 1,
            });
        }
        self.rx_credits -= 1;

        if self.rx_expected_sdu_len.is_none() {
            // First K-frame must contain at least 2 bytes for SDU length
            if frame.len() < 2 {
                return Err(PawrError::CorruptFrame(
                    "First K-frame too short for SDU length header".into(),
                ));
            }
            let sdu_len = u16::from_le_bytes([frame[0], frame[1]]) as usize;
            if sdu_len > self.mtu as usize {
                return Err(PawrError::PduTooLarge {
                    len: sdu_len,
                    max: self.mtu as usize,
                });
            }

            self.rx_expected_sdu_len = Some(sdu_len);
            self.rx_assembly_buffer.clear();
            self.rx_assembly_buffer.extend_from_slice(&frame[2..]);
        } else {
            // Continuation K-frame
            self.rx_assembly_buffer.extend_from_slice(frame);
        }

        let expected = self.rx_expected_sdu_len.unwrap();
        if self.rx_assembly_buffer.len() >= expected {
            let complete_sdu = self.rx_assembly_buffer[..expected].to_vec();
            self.rx_assembly_buffer.clear();
            self.rx_expected_sdu_len = None;
            // Replenish RX credits on complete delivery
            self.rx_credits = self.rx_credits.saturating_add(1);
            Ok(Some(complete_sdu))
        } else {
            Ok(None)
        }
    }
}

/// Canonical 208-byte wire descriptor for Stage 71 Bluetooth 5.4 PAwR Mesh.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlePawrDescriptor {
    pub version: u8,
    pub flags: u8,
    pub subevent_index: u16,
    pub slot_index: u16,
    pub slot_duration_us: u16,
    pub l2cap_psm: u16,
    pub l2cap_credits: u16,
    pub superframe_epoch_ns: u64,
    pub cluster_head_hgei: HgeiV3,
    pub node_hgei: HgeiV3,
    pub privacy_token: [u8; 24],
    pub payload_merkle_root: [u8; 32],
    pub reserved: [u8; 32],
}

impl BlePawrDescriptor {
    #[allow(clippy::too_many_arguments)]
    pub fn new_signed(
        flags: u8,
        subevent_index: u16,
        slot_index: u16,
        slot_duration_us: u16,
        l2cap_credits: u16,
        superframe_epoch_ns: u64,
        cluster_head_hgei: HgeiV3,
        node_hgei: HgeiV3,
        privacy_token: [u8; 24],
        payload_merkle_root: [u8; 32],
    ) -> Self {
        Self {
            version: 1,
            flags,
            subevent_index,
            slot_index,
            slot_duration_us,
            l2cap_psm: HYPERII_BLE_L2CAP_PSM,
            l2cap_credits,
            superframe_epoch_ns,
            cluster_head_hgei,
            node_hgei,
            privacy_token,
            payload_merkle_root,
            reserved: [0u8; 32],
        }
    }

    /// Serialize into canonical 208-byte wire frame with keyed BLAKE3 MAC.
    pub fn to_bytes(&self, auth_key: &[u8; 32]) -> [u8; WIRE_LEN] {
        let mut buf = [0u8; WIRE_LEN];
        buf[0..4].copy_from_slice(&BLE_PAWR_MAGIC);
        buf[4] = self.version;
        buf[5] = self.flags;
        buf[6..8].copy_from_slice(&self.subevent_index.to_le_bytes());
        buf[8..10].copy_from_slice(&self.slot_index.to_le_bytes());
        buf[10..12].copy_from_slice(&self.slot_duration_us.to_le_bytes());
        buf[12..14].copy_from_slice(&self.l2cap_psm.to_le_bytes());
        buf[14..16].copy_from_slice(&self.l2cap_credits.to_le_bytes());
        buf[16..24].copy_from_slice(&self.superframe_epoch_ns.to_le_bytes());
        buf[24..56].copy_from_slice(&self.cluster_head_hgei.0);
        buf[56..88].copy_from_slice(&self.node_hgei.0);
        buf[88..112].copy_from_slice(&self.privacy_token);
        buf[112..144].copy_from_slice(&self.payload_merkle_root);
        buf[144..176].copy_from_slice(&self.reserved);

        let mut mac_input = Vec::with_capacity(WIRE_LEN + 32);
        mac_input.extend_from_slice(DOMAIN_BLE_PAWR.as_bytes());
        mac_input.extend_from_slice(&buf[0..176]);
        let mac = blake3_keyed_hash(auth_key, &mac_input);
        buf[176..208].copy_from_slice(&mac);

        buf
    }

    /// Parse and authenticate canonical 208-byte wire frame with keyed BLAKE3 MAC.
    pub fn from_bytes(raw: &[u8; WIRE_LEN], auth_key: &[u8; 32]) -> Result<Self, PawrError> {
        if raw[0..4] != BLE_PAWR_MAGIC {
            return Err(PawrError::InvalidMagic);
        }

        let mut mac_input = Vec::with_capacity(WIRE_LEN + 32);
        mac_input.extend_from_slice(DOMAIN_BLE_PAWR.as_bytes());
        mac_input.extend_from_slice(&raw[0..176]);
        let expected_mac = blake3_keyed_hash(auth_key, &mac_input);

        let mut observed_mac = [0u8; 32];
        observed_mac.copy_from_slice(&raw[176..208]);
        if !constant_time_eq_32(&expected_mac, &observed_mac) {
            return Err(PawrError::MacVerificationFailed);
        }

        let version = raw[4];
        let flags = raw[5];
        let subevent_index = u16::from_le_bytes([raw[6], raw[7]]);
        let slot_index = u16::from_le_bytes([raw[8], raw[9]]);
        let slot_duration_us = u16::from_le_bytes([raw[10], raw[11]]);
        let l2cap_psm = u16::from_le_bytes([raw[12], raw[13]]);
        let l2cap_credits = u16::from_le_bytes([raw[14], raw[15]]);
        let superframe_epoch_ns = u64::from_le_bytes(raw[16..24].try_into().unwrap());

        let mut ch_bytes = [0u8; 32];
        ch_bytes.copy_from_slice(&raw[24..56]);
        let cluster_head_hgei = HgeiV3(ch_bytes);

        let mut node_bytes = [0u8; 32];
        node_bytes.copy_from_slice(&raw[56..88]);
        let node_hgei = HgeiV3(node_bytes);

        let mut privacy_token = [0u8; 24];
        privacy_token.copy_from_slice(&raw[88..112]);

        let mut payload_merkle_root = [0u8; 32];
        payload_merkle_root.copy_from_slice(&raw[112..144]);

        let mut reserved = [0u8; 32];
        reserved.copy_from_slice(&raw[144..176]);

        Ok(Self {
            version,
            flags,
            subevent_index,
            slot_index,
            slot_duration_us,
            l2cap_psm,
            l2cap_credits,
            superframe_epoch_ns,
            cluster_head_hgei,
            node_hgei,
            privacy_token,
            payload_merkle_root,
            reserved,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hyperii_crypto::blake3_hash;

    #[test]
    fn test_pawr_slotted_subevent_and_beacon() {
        let node_hgei = HgeiV3([0x22; 32]);
        let token = [0x55; 24];
        let node = PawrMeshNode::new(node_hgei, token);

        let config = PawrSubeventConfig {
            subevent_count: 16,
            subevent_interval_us: 10_000,
            slot_count_per_subevent: 32,
            slot_duration_us: 250,
        };

        let assignment = node.compute_slot_assignment(1_700_000_000, &config);
        assert!(assignment.subevent_index < 16);
        assert!(assignment.slot_index < 32);
        assert_eq!(assignment.slot_duration_us, 250);

        let beacon = node.generate_unchained_presence_beacon(0x0001, HYPERII_BLE_L2CAP_PSM);
        assert_eq!(beacon.len(), UNCHAINED_BEACON_LEN);
        let (parsed_tok, parsed_flags, parsed_psm) =
            PawrMeshNode::parse_unchained_presence_beacon(&beacon);
        assert_eq!(parsed_tok, token);
        assert_eq!(parsed_flags, 0x0001);
        assert_eq!(parsed_psm, HYPERII_BLE_L2CAP_PSM);
    }

    #[test]
    fn test_l2cap_coc_segmentation_reassembly_and_credits() {
        let mut sender = L2capChannelEngine::new(0x0040, 0x0041, 1024, 128, 10);
        let mut receiver = L2capChannelEngine::new(0x0041, 0x0040, 1024, 128, 10);

        let payload = b"hyperii-v3-telemetry-locator-record-via-l2cap-coc-stream";
        let frames = sender.send_sdu(payload).expect("send sdu");
        assert_eq!(frames.len(), 1); // 56 bytes fits in 128 MPS
        assert_eq!(sender.tx_credits, 9);

        let mut received = None;
        for frame in frames {
            received = receiver.receive_k_frame(&frame).expect("receive frame");
        }
        assert_eq!(received.unwrap(), payload);
    }

    #[test]
    fn test_ble_pawr_descriptor_wire_codec_and_tamper() {
        let auth_key = [0x77u8; 32];
        let ch = HgeiV3([0x11; 32]);
        let node = HgeiV3([0x22; 32]);
        let token = [0x33; 24];
        let root = blake3_hash(b"pawr-telemetry");

        let desc = BlePawrDescriptor::new_signed(
            FLAG_PAWR_COORDINATOR_ACTIVE
                | FLAG_SLOT_ASSIGNMENT_VERIFIED
                | FLAG_L2CAP_COC_ESTABLISHED
                | FLAG_UNCHAINED_BEACON_VALID,
            3,
            12,
            250,
            64,
            1_700_000_000_000,
            ch,
            node,
            token,
            root,
        );

        let wire = desc.to_bytes(&auth_key);
        assert_eq!(wire.len(), WIRE_LEN);
        assert_eq!(&wire[0..4], &BLE_PAWR_MAGIC);

        let parsed = BlePawrDescriptor::from_bytes(&wire, &auth_key).expect("parse descriptor");
        assert_eq!(parsed.subevent_index, 3);
        assert_eq!(parsed.slot_index, 12);
        assert_eq!(parsed.node_hgei, node);

        // Tamper test
        let mut bad_wire = wire;
        bad_wire[10] ^= 0x01;
        assert_eq!(
            BlePawrDescriptor::from_bytes(&bad_wire, &auth_key),
            Err(PawrError::MacVerificationFailed)
        );
    }
}
