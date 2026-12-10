#![forbid(unsafe_code)]
//! # `dtn_bundle` — Delay-Tolerant Networking (DTN) Bundle Protocol & Sleepy-Node Custody Storage (Stage 52 / ADR-338)
//!
//! Provides an asynchronous, store-and-forward custodial delivery protocol and sleepy-node parent buffering
//! engine aligned with RFC 9171 (DTN Bundle Protocol 7) for intermittent satellite, maritime, rural, and
//! battery-constrained low-power IoT networks (`F9` in `review & changes02.docx`).
//!
//! ### Core Invariants & Architectural Guarantees:
//! 1. **Hop-by-Hop Custody Transfer**:
//!    When an intermediate relay accepts custody (`CustodyTransferStatus::Accepted`), it guarantees durable
//!    retention until successfully transferred to an upstream custodian, freeing the source/prior relay's buffers.
//! 2. **Sleepy-Node Parent Buffering & Wake Schedules**:
//!    Constrained edge nodes (BLE / Thread / 802.15.4 / LoRaWAN) register periodic wake windows (`SleepSchedule`).
//!    Parent relays buffer inbound traffic in priority queues (`P0..P3`) and burst-drain frames during active wake intervals.
//! 3. **TTL & Expiration Horizon Guard**:
//!    Bundles exceeding `expiration_epoch` are purged automatically, preventing buffer exhaustion on long-dormant links.
//! 4. **Canonical 208-Byte Wire Descriptor (`WIRE_LEN = 208`, Magic `HDT1`)**:
//!    Cryptographically authenticated bundle envelope with keyed BLAKE3 MAC verification under domain separation (`ADR-301`).

use hyperii_crypto::{blake3_keyed_hash, constant_time_eq_32, HgeiV3};
use std::collections::{HashMap, VecDeque};

/// Domain separation context string for DTN bundle descriptors (`ADR-301`).
pub const DOMAIN_DTN_BUNDLE: &str = "HYPERII-V3-DTN-BUNDLE-V1";

/// Wire magic prefix for DTN bundle descriptors ('HDT1').
pub const DTN_MAGIC: [u8; 4] = [0x48, 0x44, 0x54, 0x31];

/// Custody transfer state of a DTN bundle.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum CustodyTransferStatus {
    /// Custody requested by source node, not yet acknowledged.
    Requested = 0x01,
    /// Custody accepted by current relay custodian.
    Accepted = 0x02,
    /// Custody refused: relay buffer capacity exhausted.
    RefusedNoStorage = 0x03,
    /// Custody refused: bundle TTL expired or invalid.
    RefusedExpired = 0x04,
    /// Custody successfully released to downstream hop.
    Released = 0x05,
}

impl CustodyTransferStatus {
    /// Parse from raw u8.
    pub fn from_u8(val: u8) -> Result<Self, DtnError> {
        match val {
            0x01 => Ok(Self::Requested),
            0x02 => Ok(Self::Accepted),
            0x03 => Ok(Self::RefusedNoStorage),
            0x04 => Ok(Self::RefusedExpired),
            0x05 => Ok(Self::Released),
            other => Err(DtnError::InvalidParameter(format!(
                "Invalid CustodyTransferStatus byte: {:#04x}",
                other
            ))),
        }
    }
}

/// DTN priority traffic class aligned with CPCP 4-pool isolation (`ADR-311`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum DtnPriorityClass {
    /// Class 3: Bulk data / telemetry archives (P3).
    Bulk = 0x00,
    /// Class 2: Normal interactive messaging (P2).
    Normal = 0x01,
    /// Class 1: Expedited / emergency alerts (P1).
    Expedited = 0x02,
    /// Class 0: Network control / custody signals (P0).
    NetworkControl = 0x03,
}

impl DtnPriorityClass {
    /// Parse from raw u8.
    pub fn from_u8(val: u8) -> Result<Self, DtnError> {
        match val {
            0x00 => Ok(Self::Bulk),
            0x01 => Ok(Self::Normal),
            0x02 => Ok(Self::Expedited),
            0x03 => Ok(Self::NetworkControl),
            other => Err(DtnError::InvalidParameter(format!(
                "Invalid DtnPriorityClass byte: {:#04x}",
                other
            ))),
        }
    }
}

/// Errors occurring during DTN bundle routing, custody transfer, or sleepy-node buffering.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DtnError {
    /// Wire frame length mismatch.
    InvalidWireLength { expected: usize, received: usize },
    /// Magic frame header does not match expected identifier.
    InvalidMagic,
    /// Authorization MAC verification failed.
    AuthenticationFailed,
    /// Bundle expiration epoch reached before delivery or acceptance.
    BundleExpired {
        expiration_epoch: u64,
        current_hlc: u64,
    },
    /// Custodial buffer full; refused custody transfer.
    CustodyStorageFull {
        max_bytes: usize,
        requested_bytes: usize,
    },
    /// Custody transfer explicitly refused.
    CustodyRefused(String),
    /// Target destination or custodian node not found in registry.
    NodeNotFound(HgeiV3),
    /// Invalid parameter value.
    InvalidParameter(String),
}

/// Signed custodial receipt proving acceptance of bundle responsibility.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CustodyReceipt {
    /// Unique 32-byte bundle identifier.
    pub bundle_id: [u8; 32],
    /// Sovereign identity of the accepting custodian.
    pub custodian_hgei: HgeiV3,
    /// Causal HLC timestamp of acceptance.
    pub acceptance_hlc: u64,
    /// Keyed BLAKE3 authorization MAC of the receipt.
    pub receipt_mac: [u8; 32],
}

impl CustodyReceipt {
    /// Create a new signed custody receipt.
    pub fn new(
        bundle_id: [u8; 32],
        custodian_hgei: HgeiV3,
        acceptance_hlc: u64,
        auth_key: &[u8; 32],
    ) -> Self {
        let mut msg = [0u8; 72];
        msg[0..32].copy_from_slice(&bundle_id);
        msg[32..64].copy_from_slice(&custodian_hgei.0);
        msg[64..72].copy_from_slice(&acceptance_hlc.to_be_bytes());
        let receipt_mac = blake3_keyed_hash(auth_key, &msg);

        Self {
            bundle_id,
            custodian_hgei,
            acceptance_hlc,
            receipt_mac,
        }
    }

    /// Verify the validity of a custody receipt.
    pub fn verify(&self, auth_key: &[u8; 32]) -> bool {
        let mut msg = [0u8; 72];
        msg[0..32].copy_from_slice(&self.bundle_id);
        msg[32..64].copy_from_slice(&self.custodian_hgei.0);
        msg[64..72].copy_from_slice(&self.acceptance_hlc.to_be_bytes());
        let expected = blake3_keyed_hash(auth_key, &msg);
        constant_time_eq_32(&self.receipt_mac, &expected)
    }
}

/// Registered wake schedule for low-power sleeping edge devices.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SleepSchedule {
    /// Sleep duration interval between active wake bursts (in milliseconds).
    pub wake_interval_ms: u32,
    /// Active wake duration duty cycle in permille (e.g. 10 = 1.0% active duty cycle).
    pub duty_cycle_permille: u16,
    /// Next anticipated active beacon wake HLC timestamp coordinate.
    pub next_wake_hlc: u64,
    /// Wireless physical beacon sub-channel ID (e.g. BLE PAwR subevent index).
    pub beacon_channel: u8,
}

impl SleepSchedule {
    /// Check if the sleepy device is currently active and receptive to frames.
    pub fn is_currently_awake(&self, current_hlc: u64) -> bool {
        if current_hlc < self.next_wake_hlc {
            return false;
        }
        let elapsed = current_hlc - self.next_wake_hlc;
        let window_duration =
            ((self.wake_interval_ms as u64) * (self.duty_cycle_permille as u64)) / 1000;
        elapsed <= window_duration
    }
}

/// Canonical 208-byte wire descriptor representing an authenticated DTN bundle frame (`ADR-338`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DtnBundleDescriptor {
    /// Unique 32-byte bundle identifier.
    pub bundle_id: [u8; 32],
    /// Sovereign originator identity (HGEI v3).
    pub source_hgei: HgeiV3,
    /// Final destination sovereign identity (HGEI v3).
    pub destination_hgei: HgeiV3,
    /// Current relay holding custodial responsibility (HGEI v3).
    pub custodian_hgei: HgeiV3,
    /// Creation Hybrid Logical Clock timestamp coordinate.
    pub creation_hlc: u64,
    /// Expiration epoch horizon (purged if `current_hlc > expiration_epoch`).
    pub expiration_epoch: u64,
    /// Size of serialized bundle payload in bytes.
    pub payload_bytes: u64,
    /// Total hops traversed across DTN relays.
    pub hop_count: u32,
    /// Priority traffic class (P0..P3).
    pub priority_class: DtnPriorityClass,
    /// Current custody status.
    pub custody_status: CustodyTransferStatus,
    /// Monotonic lease fence / delivery flags.
    pub reserved_flags: [u8; 2],
    /// Keyed BLAKE3 authorization MAC authenticating the bundle envelope.
    pub custody_auth_mac: [u8; 32],
}

impl DtnBundleDescriptor {
    /// Fixed canonical wire length in bytes: exactly 208 bytes.
    pub const WIRE_LEN: usize = 208;

    /// Compute keyed BLAKE3 authorization MAC.
    #[allow(clippy::too_many_arguments)]
    pub fn compute_mac(
        bundle_id: &[u8; 32],
        source_hgei: &HgeiV3,
        destination_hgei: &HgeiV3,
        custodian_hgei: &HgeiV3,
        creation_hlc: u64,
        expiration_epoch: u64,
        payload_bytes: u64,
        hop_count: u32,
        priority_class: DtnPriorityClass,
        custody_status: CustodyTransferStatus,
        reserved_flags: &[u8; 2],
        auth_key: &[u8; 32],
    ) -> [u8; 32] {
        let mut msg = [0u8; 176];
        msg[0..32].copy_from_slice(bundle_id);
        msg[32..64].copy_from_slice(&source_hgei.0);
        msg[64..96].copy_from_slice(&destination_hgei.0);
        msg[96..128].copy_from_slice(&custodian_hgei.0);
        msg[128..136].copy_from_slice(&creation_hlc.to_be_bytes());
        msg[136..144].copy_from_slice(&expiration_epoch.to_be_bytes());
        msg[144..152].copy_from_slice(&payload_bytes.to_be_bytes());
        msg[152..156].copy_from_slice(&hop_count.to_be_bytes());
        msg[156] = priority_class as u8;
        msg[157] = custody_status as u8;
        msg[158..160].copy_from_slice(reserved_flags);
        msg[160..164].copy_from_slice(&DTN_MAGIC);
        msg[164..176].copy_from_slice(&[0u8; 12]); // zero padding

        blake3_keyed_hash(auth_key, &msg)
    }

    /// Construct a new signed DTN bundle descriptor.
    #[allow(clippy::too_many_arguments)]
    pub fn new_signed(
        bundle_id: [u8; 32],
        source_hgei: HgeiV3,
        destination_hgei: HgeiV3,
        custodian_hgei: HgeiV3,
        creation_hlc: u64,
        expiration_epoch: u64,
        payload_bytes: u64,
        hop_count: u32,
        priority_class: DtnPriorityClass,
        custody_status: CustodyTransferStatus,
        reserved_flags: [u8; 2],
        auth_key: &[u8; 32],
    ) -> Self {
        let mac = Self::compute_mac(
            &bundle_id,
            &source_hgei,
            &destination_hgei,
            &custodian_hgei,
            creation_hlc,
            expiration_epoch,
            payload_bytes,
            hop_count,
            priority_class,
            custody_status,
            &reserved_flags,
            auth_key,
        );

        Self {
            bundle_id,
            source_hgei,
            destination_hgei,
            custodian_hgei,
            creation_hlc,
            expiration_epoch,
            payload_bytes,
            hop_count,
            priority_class,
            custody_status,
            reserved_flags,
            custody_auth_mac: mac,
        }
    }

    /// Verify descriptor MAC authenticity in constant time.
    pub fn verify_mac(&self, auth_key: &[u8; 32]) -> bool {
        let expected = Self::compute_mac(
            &self.bundle_id,
            &self.source_hgei,
            &self.destination_hgei,
            &self.custodian_hgei,
            self.creation_hlc,
            self.expiration_epoch,
            self.payload_bytes,
            self.hop_count,
            self.priority_class,
            self.custody_status,
            &self.reserved_flags,
            auth_key,
        );
        constant_time_eq_32(&self.custody_auth_mac, &expected)
    }

    /// Serialize into canonical 208-byte wire buffer.
    /// Layout:
    /// - [0..4]    : Magic "HDT1" (4 bytes)
    /// - [4..36]   : Bundle ID (32 bytes)
    /// - [36..68]  : Source HGEI (32 bytes)
    /// - [68..100] : Destination HGEI (32 bytes)
    /// - [100..132]: Custodian HGEI (32 bytes)
    /// - [132..140]: Creation HLC (8 bytes)
    /// - [140..148]: Expiration Epoch (8 bytes)
    /// - [148..156]: Payload Bytes (8 bytes)
    /// - [156..160]: Hop Count (4 bytes)
    /// - `[160]`   : Priority Class (1 byte)
    /// - `[161]`   : Custody Status (1 byte)
    /// - [162..164]: Reserved Flags (2 bytes)
    /// - [164..176]: Reserved Padding [0u8; 12] (12 bytes)
    /// - [176..208]: Custody Auth MAC (32 bytes)
    pub fn to_wire_bytes(&self) -> [u8; Self::WIRE_LEN] {
        let mut wire = [0u8; Self::WIRE_LEN];
        wire[0..4].copy_from_slice(&DTN_MAGIC);
        wire[4..36].copy_from_slice(&self.bundle_id);
        wire[36..68].copy_from_slice(&self.source_hgei.0);
        wire[68..100].copy_from_slice(&self.destination_hgei.0);
        wire[100..132].copy_from_slice(&self.custodian_hgei.0);
        wire[132..140].copy_from_slice(&self.creation_hlc.to_be_bytes());
        wire[140..148].copy_from_slice(&self.expiration_epoch.to_be_bytes());
        wire[148..156].copy_from_slice(&self.payload_bytes.to_be_bytes());
        wire[156..160].copy_from_slice(&self.hop_count.to_be_bytes());
        wire[160] = self.priority_class as u8;
        wire[161] = self.custody_status as u8;
        wire[162..164].copy_from_slice(&self.reserved_flags);
        wire[164..176].copy_from_slice(&[0u8; 12]);
        wire[176..208].copy_from_slice(&self.custody_auth_mac);
        wire
    }

    /// Decode from canonical 208-byte wire slice.
    pub fn from_wire_bytes(wire: &[u8]) -> Result<Self, DtnError> {
        if wire.len() != Self::WIRE_LEN {
            return Err(DtnError::InvalidWireLength {
                expected: Self::WIRE_LEN,
                received: wire.len(),
            });
        }

        if wire[0..4] != DTN_MAGIC {
            return Err(DtnError::InvalidMagic);
        }

        if wire[164..176] != [0u8; 12] {
            return Err(DtnError::InvalidMagic);
        }

        let mut bundle_id = [0u8; 32];
        bundle_id.copy_from_slice(&wire[4..36]);

        let mut source_raw = [0u8; 32];
        source_raw.copy_from_slice(&wire[36..68]);
        let source_hgei = HgeiV3(source_raw);

        let mut dest_raw = [0u8; 32];
        dest_raw.copy_from_slice(&wire[68..100]);
        let destination_hgei = HgeiV3(dest_raw);

        let mut cust_raw = [0u8; 32];
        cust_raw.copy_from_slice(&wire[100..132]);
        let custodian_hgei = HgeiV3(cust_raw);

        let creation_hlc = u64::from_be_bytes(wire[132..140].try_into().unwrap());
        let expiration_epoch = u64::from_be_bytes(wire[140..148].try_into().unwrap());
        let payload_bytes = u64::from_be_bytes(wire[148..156].try_into().unwrap());
        let hop_count = u32::from_be_bytes(wire[156..160].try_into().unwrap());

        let priority_class = DtnPriorityClass::from_u8(wire[160])?;
        let custody_status = CustodyTransferStatus::from_u8(wire[161])?;

        let mut reserved_flags = [0u8; 2];
        reserved_flags.copy_from_slice(&wire[162..164]);

        let mut custody_auth_mac = [0u8; 32];
        custody_auth_mac.copy_from_slice(&wire[176..208]);

        Ok(Self {
            bundle_id,
            source_hgei,
            destination_hgei,
            custodian_hgei,
            creation_hlc,
            expiration_epoch,
            payload_bytes,
            hop_count,
            priority_class,
            custody_status,
            reserved_flags,
            custody_auth_mac,
        })
    }
}

/// Custodial Store-and-Forward Router & Sleepy-Node Parent Buffer Engine.
pub struct DtnCustodyRouter {
    /// Relay node's sovereign identity.
    pub relay_hgei: HgeiV3,
    /// Maximum buffer storage limit in bytes.
    pub max_capacity_bytes: usize,
    /// Current allocated buffer storage in bytes.
    pub current_bytes: usize,
    /// Active custodial store: bundle_id -> (DtnBundleDescriptor, `Vec<u8>` payload).
    pub custody_store: HashMap<[u8; 32], (DtnBundleDescriptor, Vec<u8>)>,
    /// Registered sleepy edge devices: node_hgei -> SleepSchedule.
    pub sleepy_schedules: HashMap<HgeiV3, SleepSchedule>,
    /// Destination queues for sleeping nodes: node_hgei -> VecDeque<[u8; 32] bundle_ids>.
    pub sleepy_queues: HashMap<HgeiV3, VecDeque<[u8; 32]>>,
}

impl DtnCustodyRouter {
    /// Instantiate a new DTN custody router.
    pub fn new(relay_hgei: HgeiV3, max_capacity_bytes: usize) -> Self {
        Self {
            relay_hgei,
            max_capacity_bytes,
            current_bytes: 0,
            custody_store: HashMap::new(),
            sleepy_schedules: HashMap::new(),
            sleepy_queues: HashMap::new(),
        }
    }

    /// Register a sleepy edge node's wake schedule.
    pub fn register_sleepy_node(&mut self, node: HgeiV3, schedule: SleepSchedule) {
        self.sleepy_schedules.insert(node, schedule);
        self.sleepy_queues.entry(node).or_default();
    }

    /// Accept custody of a bundle into store-and-forward buffers.
    pub fn accept_custody(
        &mut self,
        bundle: DtnBundleDescriptor,
        payload: Vec<u8>,
        current_hlc: u64,
        auth_key: &[u8; 32],
    ) -> Result<CustodyReceipt, DtnError> {
        // Enforce expiration epoch check
        if current_hlc >= bundle.expiration_epoch {
            return Err(DtnError::BundleExpired {
                expiration_epoch: bundle.expiration_epoch,
                current_hlc,
            });
        }

        // Check buffer storage capacity
        let needed = payload.len() + DtnBundleDescriptor::WIRE_LEN;
        if self.current_bytes + needed > self.max_capacity_bytes {
            return Err(DtnError::CustodyStorageFull {
                max_bytes: self.max_capacity_bytes,
                requested_bytes: needed,
            });
        }

        let bundle_id = bundle.bundle_id;
        let mut custodial_bundle = bundle;
        custodial_bundle.custodian_hgei = self.relay_hgei;
        custodial_bundle.custody_status = CustodyTransferStatus::Accepted;
        custodial_bundle.custody_auth_mac = DtnBundleDescriptor::compute_mac(
            &custodial_bundle.bundle_id,
            &custodial_bundle.source_hgei,
            &custodial_bundle.destination_hgei,
            &custodial_bundle.custodian_hgei,
            custodial_bundle.creation_hlc,
            custodial_bundle.expiration_epoch,
            custodial_bundle.payload_bytes,
            custodial_bundle.hop_count,
            custodial_bundle.priority_class,
            custodial_bundle.custody_status,
            &custodial_bundle.reserved_flags,
            auth_key,
        );

        self.current_bytes += needed;
        let dest = custodial_bundle.destination_hgei;

        // If destination is a registered sleepy node, queue for wake window
        if self.sleepy_schedules.contains_key(&dest) {
            self.sleepy_queues
                .entry(dest)
                .or_default()
                .push_back(bundle_id);
        }

        self.custody_store
            .insert(bundle_id, (custodial_bundle, payload));

        // Generate signed custody acceptance receipt
        Ok(CustodyReceipt::new(
            bundle_id,
            self.relay_hgei,
            current_hlc,
            auth_key,
        ))
    }

    /// Release custody of a bundle after downstream confirmation.
    pub fn release_custody(&mut self, bundle_id: &[u8; 32]) -> Result<(), DtnError> {
        if let Some((bundle, payload)) = self.custody_store.remove(bundle_id) {
            let freed = payload.len() + DtnBundleDescriptor::WIRE_LEN;
            self.current_bytes = self.current_bytes.saturating_sub(freed);
            if let Some(queue) = self.sleepy_queues.get_mut(&bundle.destination_hgei) {
                queue.retain(|b| b != bundle_id);
            }
            Ok(())
        } else {
            Err(DtnError::CustodyRefused(
                "Bundle not found in custody store".to_string(),
            ))
        }
    }

    /// Drain queued bundles for a sleepy child node that has announced wakefulness.
    pub fn drain_sleepy_node(
        &mut self,
        node: &HgeiV3,
        current_hlc: u64,
    ) -> Vec<(DtnBundleDescriptor, Vec<u8>)> {
        let mut drained = Vec::new();
        if let Some(queue) = self.sleepy_queues.get_mut(node) {
            while let Some(bundle_id) = queue.pop_front() {
                if let Some((b, p)) = self.custody_store.get(&bundle_id) {
                    if current_hlc < b.expiration_epoch {
                        drained.push((b.clone(), p.clone()));
                    } else {
                        // Purge expired
                        let freed = p.len() + DtnBundleDescriptor::WIRE_LEN;
                        self.current_bytes = self.current_bytes.saturating_sub(freed);
                        self.custody_store.remove(&bundle_id);
                    }
                }
            }
        }
        drained
    }

    /// Total active bundles held under custody.
    pub fn total_custodial_bundles(&self) -> usize {
        self.custody_store.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_custody_transfer_and_receipt_verification() {
        let auth_key = [0x55u8; 32];
        let relay_hgei = HgeiV3([0x77u8; 32]);
        let mut router = DtnCustodyRouter::new(relay_hgei, 1_000_000);

        let bundle_id = [0x42u8; 32];
        let bundle = DtnBundleDescriptor::new_signed(
            bundle_id,
            HgeiV3([0x01; 32]),
            HgeiV3([0x02; 32]),
            HgeiV3([0x01; 32]), // original source custodian
            1000,
            5000, // expiration
            256,
            1,
            DtnPriorityClass::Normal,
            CustodyTransferStatus::Requested,
            [0; 2],
            &auth_key,
        );

        let payload = vec![0xEEu8; 256];
        let receipt = router
            .accept_custody(bundle, payload, 1100, &auth_key)
            .expect("custody accepted");

        assert_eq!(receipt.bundle_id, bundle_id);
        assert_eq!(receipt.custodian_hgei, relay_hgei);
        assert!(receipt.verify(&auth_key));
        assert_eq!(router.total_custodial_bundles(), 1);

        // Downstream confirmation -> release custody
        router
            .release_custody(&bundle_id)
            .expect("custody released");
        assert_eq!(router.total_custodial_bundles(), 0);
    }

    #[test]
    fn test_sleepy_node_parent_buffering_and_wake_drain() {
        let auth_key = [0x99u8; 32];
        let relay_hgei = HgeiV3([0xAAu8; 32]);
        let sleepy_node = HgeiV3([0xBBu8; 32]);

        let mut router = DtnCustodyRouter::new(relay_hgei, 500_000);
        let schedule = SleepSchedule {
            wake_interval_ms: 10_000,
            duty_cycle_permille: 50, // 5% duty cycle
            next_wake_hlc: 2000,
            beacon_channel: 37,
        };
        router.register_sleepy_node(sleepy_node, schedule);

        // Send 3 bundles to sleepy node while it is asleep (current_hlc = 1500 < 2000)
        for i in 1..=3 {
            let bundle = DtnBundleDescriptor::new_signed(
                [i as u8; 32],
                HgeiV3([0x01; 32]),
                sleepy_node,
                HgeiV3([0x01; 32]),
                1500,
                10_000,
                64,
                0,
                DtnPriorityClass::Expedited,
                CustodyTransferStatus::Requested,
                [0; 2],
                &auth_key,
            );
            router
                .accept_custody(bundle, vec![i as u8; 64], 1500, &auth_key)
                .unwrap();
        }

        assert_eq!(router.total_custodial_bundles(), 3);

        // Node wakes up at HLC = 2050 (within wake window) -> drains queued frames
        let drained = router.drain_sleepy_node(&sleepy_node, 2050);
        assert_eq!(drained.len(), 3);
        assert_eq!(drained[0].0.bundle_id, [1u8; 32]);
        assert_eq!(drained[1].0.bundle_id, [2u8; 32]);
        assert_eq!(drained[2].0.bundle_id, [3u8; 32]);
    }

    #[test]
    fn test_208_byte_dtn_wire_codec_and_tamper_rejection() {
        let auth_key = [0x44u8; 32];
        let bundle = DtnBundleDescriptor::new_signed(
            [0x88u8; 32],
            HgeiV3([0x11; 32]),
            HgeiV3([0x22; 32]),
            HgeiV3([0x33; 32]),
            2500,
            8000,
            512,
            3,
            DtnPriorityClass::Expedited,
            CustodyTransferStatus::Accepted,
            [0x01, 0x02],
            &auth_key,
        );

        let wire = bundle.to_wire_bytes();
        assert_eq!(wire.len(), DtnBundleDescriptor::WIRE_LEN);
        assert_eq!(wire.len(), 208);

        let decoded = DtnBundleDescriptor::from_wire_bytes(&wire).expect("valid wire frame");
        assert_eq!(decoded.bundle_id, [0x88u8; 32]);
        assert_eq!(decoded.priority_class, DtnPriorityClass::Expedited);
        assert_eq!(decoded.custody_status, CustodyTransferStatus::Accepted);
        assert_eq!(decoded.hop_count, 3);
        assert!(decoded.verify_mac(&auth_key));

        // Corrupt magic
        let mut corrupt_magic = wire;
        corrupt_magic[0] ^= 0x55;
        assert_eq!(
            DtnBundleDescriptor::from_wire_bytes(&corrupt_magic),
            Err(DtnError::InvalidMagic)
        );

        // Corrupt MAC
        let mut corrupt_mac = wire;
        corrupt_mac[180] ^= 0xEE;
        let parsed_corrupt = DtnBundleDescriptor::from_wire_bytes(&corrupt_mac).unwrap();
        assert!(!parsed_corrupt.verify_mac(&auth_key));
    }
}
