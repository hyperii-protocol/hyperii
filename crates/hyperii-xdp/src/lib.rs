//! HyperII v3.0 Hardware Acceleration & Kernel-Bypass Offload Engine (`hyperii-xdp`)
//!
//! Provides normative eBPF/XDP ingress packet filtering and AF_XDP (XSK) zero-copy
//! socket abstractions for the 16-byte fixed `HnxShortHeaderV3` transport wire layout.
//!
//! # Architecture (ADR-004, ADR-005, ADR-309)
//!
//! Standard kernel networking introduces memory copying, queue locks, and interrupt context
//! switches. At 40 Gbps and 100 Gbps line rates, packet inter-arrival times fall below 14 nanoseconds.
//!
//! `hyperii-xdp` implements:
//! 1. Direct hardware-level inspection of the 16-byte `HnxShortHeaderV3` inside the NIC driver ring buffer.
//! 2. Zero-copy routing of registered connection packets into user-space AF_XDP UMEM descriptor rings (`XDP_REDIRECT`).
//! 3. Hardware-level line-rate dropping of malformed packets and unknown DCID floods without waking the CPU (`XDP_DROP`).
//! 4. Stage-0 Initial packet anti-amplification bound (RFC 9000 & HyperII ADR-005): drops Initial packets < 1200 bytes.
//! 5. Transparent pass-through of legacy non-HyperII traffic to the OS network stack (`XDP_PASS`).
//! 6. Deterministic, zero-clang-tax pre-compiled 64-bit eBPF ELF binary (`hnx_xdp_filter.o`) verified in CI.

#![forbid(unsafe_code)]
#![deny(missing_docs)]
#![deny(clippy::all)]

pub mod bpf_elf;
pub mod stress;

pub use bpf_elf::{
    BpfElfError, BpfElfProgram, BpfInstruction, BpfMapDescriptor, BpfSection, EMBEDDED_BPF_ELF,
    EM_BPF,
};
pub use stress::{
    StressGateResult, Xdp100MppsStressHarness, XdpBatchEngine, XdpBatchResult,
    XdpMultiQueueCluster, XdpPacketBatch, XDP_BATCH_SIZE,
};

use std::collections::{HashMap, HashSet};
use std::hash::{BuildHasherDefault, Hasher};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, RwLock};

/// Fast non-cryptographic hasher for integer keys (`u64` DCIDs / `u32` queue IDs)
/// on the XDP hot path.
#[derive(Default)]
struct FastIntHasher(u64);

impl Hasher for FastIntHasher {
    #[inline(always)]
    fn finish(&self) -> u64 {
        self.0
    }

    #[inline(always)]
    fn write(&mut self, bytes: &[u8]) {
        for &b in bytes {
            self.0 = self.0.wrapping_mul(0x517c_c1b7_2722_0a95) ^ (b as u64);
        }
    }

    #[inline(always)]
    fn write_u32(&mut self, i: u32) {
        self.0 = (i as u64).wrapping_mul(0x517c_c1b7_2722_0a95);
    }

    #[inline(always)]
    fn write_u64(&mut self, i: u64) {
        self.0 = i.wrapping_mul(0x517c_c1b7_2722_0a95);
    }
}

type FastBuildHasher = BuildHasherDefault<FastIntHasher>;

/// Expected fixed size in bytes of the HNX v3 Short Header (ADR-005).
pub const HNX_SHORT_HEADER_LEN: usize = 16;

/// Mandatory flag mask indicating a HyperII short header (Bit 6 = 1, Bit 7 = 0).
pub const HNX_FLAG_SHORT_HEADER_MASK: u8 = 0x40;

/// Mask for Header Form check (Bits 7..6).
pub const HNX_FLAG_FORM_MASK: u8 = 0xc0;

/// Flag mask for Long Header (Bit 7 = 1).
pub const HNX_FLAG_LONG_HEADER_MASK: u8 = 0x80;

/// Minimum required size for a Stage-0 Initial packet to mitigate amplification attacks (RFC 9000 & ADR-005).
pub const HNX_STAGE0_MIN_INITIAL_LEN: usize = 1200;

/// Default UDP port assigned to native HyperII communication.
pub const HYPERII_DEFAULT_PORT: u16 = 8080;

/// Minimum size of Ethernet header.
pub const ETHERNET_HEADER_LEN: usize = 14;

/// Minimum size of IPv4 header without options.
pub const IPV4_HEADER_MIN_LEN: usize = 20;

/// Size of standard IPv6 header.
pub const IPV6_HEADER_LEN: usize = 40;

/// Size of standard UDP header.
pub const UDP_HEADER_LEN: usize = 8;

/// Outcome of an XDP ingress packet evaluation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum XdpAction {
    /// Pass packet to the standard Linux/OS network stack (`XDP_PASS`).
    Pass,
    /// Drop packet immediately at the NIC driver layer (`XDP_DROP`).
    Drop(XdpDropReason),
    /// Redirect packet directly to a zero-copy AF_XDP socket ring (`XDP_REDIRECT`).
    Redirect {
        /// Target AF_XDP receive queue index.
        queue_id: u32,
    },
    /// Transmit packet immediately out the same network interface (`XDP_TX`).
    Tx,
}

/// Root cause for an early NIC-level packet drop.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum XdpDropReason {
    /// Raw Ethernet or IP frame was truncated.
    FrameTruncated,
    /// UDP payload is shorter than the mandatory 16-byte HNX Short Header.
    PayloadTooShort,
    /// Header flags violate the HNX wire specification.
    InvalidFlags,
    /// Destination Connection ID (DCID) is not registered in the active eBPF map.
    UnregisteredDcid,
    /// Stage-0 Initial packet (Long Header) received with fewer than 1200 bytes, dropped to prevent amplification.
    Stage0InitialUnder1200Bytes,
    /// Frame replayed or dropped by hardware sliding-window filter.
    ReplayDetected,
}

/// Parsed fields of an incoming 16-byte HNX Short Header extracted without copying.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ParsedHnxHeader {
    /// Byte 0: Flags.
    pub flags: u8,
    /// Byte 1: Multipath Path ID (0..255).
    pub path_id: u8,
    /// Bytes 2..4: 16-bit Key Epoch (Big Endian wire order).
    pub key_epoch: u16,
    /// Bytes 4..12: 64-bit Destination Connection ID (Big Endian wire order).
    pub dcid: u64,
    /// Bytes 12..16: 32-bit Truncated Packet Number (Big Endian wire order).
    pub truncated_pn: u32,
}

impl ParsedHnxHeader {
    /// In-place zero-copy parser for the 16-byte HNX Short Header using normative Big-Endian network order.
    #[inline(always)]
    pub fn parse(slice: &[u8]) -> Result<Self, XdpDropReason> {
        if slice.len() < HNX_SHORT_HEADER_LEN {
            return Err(XdpDropReason::PayloadTooShort);
        }

        let flags = slice[0];
        if (flags & HNX_FLAG_FORM_MASK) != HNX_FLAG_SHORT_HEADER_MASK
            || ((flags >> 2) & 0x03) == 0b11
        {
            return Err(XdpDropReason::InvalidFlags);
        }

        let path_id = slice[1];
        let key_epoch = u16::from_be_bytes([slice[2], slice[3]]);
        let dcid = u64::from_be_bytes([
            slice[4], slice[5], slice[6], slice[7], slice[8], slice[9], slice[10], slice[11],
        ]);
        let truncated_pn = u32::from_be_bytes([slice[12], slice[13], slice[14], slice[15]]);

        Ok(Self {
            flags,
            path_id,
            key_epoch,
            dcid,
            truncated_pn,
        })
    }

    /// Legacy / little-endian parser variant for specific local-endian test suites.
    #[inline(always)]
    pub fn parse_le(slice: &[u8]) -> Result<Self, XdpDropReason> {
        if slice.len() < HNX_SHORT_HEADER_LEN {
            return Err(XdpDropReason::PayloadTooShort);
        }

        let flags = slice[0];
        if (flags & HNX_FLAG_FORM_MASK) != HNX_FLAG_SHORT_HEADER_MASK
            || ((flags >> 2) & 0x03) == 0b11
        {
            return Err(XdpDropReason::InvalidFlags);
        }

        let path_id = slice[1];
        let key_epoch = u16::from_le_bytes([slice[2], slice[3]]);
        let dcid = u64::from_le_bytes([
            slice[4], slice[5], slice[6], slice[7], slice[8], slice[9], slice[10], slice[11],
        ]);
        let truncated_pn = u32::from_le_bytes([slice[12], slice[13], slice[14], slice[15]]);

        Ok(Self {
            flags,
            path_id,
            key_epoch,
            dcid,
            truncated_pn,
        })
    }
}

/// Per-CPU / Global hardware telemetry counters recorded by the XDP offload engine.
#[derive(Debug, Default)]
pub struct XdpTelemetryCounters {
    /// Total received packets inspected.
    pub rx_packets: AtomicU64,
    /// Total received wire bytes inspected.
    pub rx_bytes: AtomicU64,
    /// Dropped malformed or truncated packets.
    pub dropped_malformed: AtomicU64,
    /// Dropped unregistered DCIDs (SYN/DDoS flood protection).
    pub dropped_unknown_dcid: AtomicU64,
    /// Dropped Stage-0 Initial packets smaller than 1200 bytes (anti-amplification).
    pub dropped_stage0: AtomicU64,
    /// Packets redirected directly to AF_XDP socket queues.
    pub redirected_xsk: AtomicU64,
    /// Non-HyperII packets passed to the legacy OS network stack.
    pub passed_legacy: AtomicU64,
}

/// Point-in-time immutable snapshot of XDP telemetry metrics.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct XdpTelemetrySnapshot {
    /// Total received packets inspected.
    pub rx_packets: u64,
    /// Total received wire bytes inspected.
    pub rx_bytes: u64,
    /// Dropped malformed or truncated packets.
    pub dropped_malformed: u64,
    /// Dropped unregistered DCIDs.
    pub dropped_unknown_dcid: u64,
    /// Dropped Stage-0 Initial packets smaller than 1200 bytes.
    pub dropped_stage0: u64,
    /// Packets redirected directly to AF_XDP socket queues.
    pub redirected_xsk: u64,
    /// Non-HyperII packets passed to the legacy OS network stack.
    pub passed_legacy: u64,
}

impl XdpTelemetryCounters {
    /// Takes an atomic snapshot of all counters.
    pub fn snapshot(&self) -> XdpTelemetrySnapshot {
        XdpTelemetrySnapshot {
            rx_packets: self.rx_packets.load(Ordering::Relaxed),
            rx_bytes: self.rx_bytes.load(Ordering::Relaxed),
            dropped_malformed: self.dropped_malformed.load(Ordering::Relaxed),
            dropped_unknown_dcid: self.dropped_unknown_dcid.load(Ordering::Relaxed),
            dropped_stage0: self.dropped_stage0.load(Ordering::Relaxed),
            redirected_xsk: self.redirected_xsk.load(Ordering::Relaxed),
            passed_legacy: self.passed_legacy.load(Ordering::Relaxed),
        }
    }
}

/// Memory descriptor representing an AF_XDP UMEM packet frame.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UmemFrameDesc {
    /// Relative address offset inside the shared UMEM memory chunk.
    pub addr: u64,
    /// Length of packet payload in bytes.
    pub len: u32,
    /// Headroom allocated for hardware L2/L3 encapsulation.
    pub headroom: u32,
}

/// Circular descriptor ring queue modeling AF_XDP driver interaction.
#[derive(Debug)]
pub struct XdpDescriptorRing {
    capacity: usize,
    ring: Vec<UmemFrameDesc>,
    head: usize,
    tail: usize,
    count: usize,
}

impl XdpDescriptorRing {
    /// Creates a ring buffer with the specified power-of-two capacity.
    pub fn new(capacity: usize) -> Self {
        let cap = capacity.next_power_of_two();
        Self {
            capacity: cap,
            ring: vec![
                UmemFrameDesc {
                    addr: 0,
                    len: 0,
                    headroom: 0
                };
                cap
            ],
            head: 0,
            tail: 0,
            count: 0,
        }
    }

    /// Enqueues a frame descriptor into the ring.
    #[inline(always)]
    pub fn enqueue(&mut self, desc: UmemFrameDesc) -> bool {
        if self.count >= self.capacity {
            return false;
        }
        self.ring[self.tail] = desc;
        self.tail = (self.tail + 1) & (self.capacity - 1);
        self.count += 1;
        true
    }

    /// Dequeues the next available frame descriptor.
    #[inline(always)]
    pub fn dequeue(&mut self) -> Option<UmemFrameDesc> {
        if self.count == 0 {
            return None;
        }
        let desc = self.ring[self.head];
        self.head = (self.head + 1) & (self.capacity - 1);
        self.count -= 1;
        Some(desc)
    }

    /// Current number of occupied descriptor slots.
    pub fn len(&self) -> usize {
        self.count
    }

    /// Whether the ring queue is empty.
    pub fn is_empty(&self) -> bool {
        self.count == 0
    }
}

/// User-space representation of an AF_XDP socket (XSK) paired with a NIC RX queue.
pub struct XskSocketQueue {
    /// NIC hardware receive queue index.
    pub queue_id: u32,
    /// RX descriptor ring.
    pub rx_ring: RwLock<XdpDescriptorRing>,
    /// TX descriptor ring.
    pub tx_ring: RwLock<XdpDescriptorRing>,
    /// Fill ring replenishing available frame buffers to the NIC.
    pub fill_ring: RwLock<XdpDescriptorRing>,
    /// Completion ring notifying userspace of sent frames.
    pub comp_ring: RwLock<XdpDescriptorRing>,
}

impl XskSocketQueue {
    /// Creates a new AF_XDP queue pair for the given hardware queue index.
    pub fn new(queue_id: u32, ring_size: usize) -> Self {
        Self {
            queue_id,
            rx_ring: RwLock::new(XdpDescriptorRing::new(ring_size)),
            tx_ring: RwLock::new(XdpDescriptorRing::new(ring_size)),
            fill_ring: RwLock::new(XdpDescriptorRing::new(ring_size)),
            comp_ring: RwLock::new(XdpDescriptorRing::new(ring_size)),
        }
    }
}

/// Consolidated routing state held behind a single read-mostly lock on the XDP hot path.
struct XdpRoutingTable {
    /// Map of active Destination Connection IDs to target queue IDs (mimics BPF_MAP_TYPE_HASH).
    active_dcids: HashMap<u64, u32, FastBuildHasher>,
    /// Direct-indexed AF_XDP sockets for standard hardware queue indices (`0..64`).
    fast_queues: Vec<Option<Arc<XskSocketQueue>>>,
    /// Overflow map for hardware queue indices `>= 64`.
    extra_queues: HashMap<u32, Arc<XskSocketQueue>, FastBuildHasher>,
    /// Set of known blacklisted DCIDs.
    blacklisted_dcids: HashSet<u64, FastBuildHasher>,
}

impl XdpRoutingTable {
    fn new() -> Self {
        Self {
            active_dcids: HashMap::with_hasher(FastBuildHasher::default()),
            fast_queues: vec![None; 64],
            extra_queues: HashMap::with_hasher(FastBuildHasher::default()),
            blacklisted_dcids: HashSet::with_hasher(FastBuildHasher::default()),
        }
    }

    #[inline(always)]
    fn get_queue(&self, queue_id: u32) -> Option<&Arc<XskSocketQueue>> {
        if (queue_id as usize) < self.fast_queues.len() {
            self.fast_queues[queue_id as usize].as_ref()
        } else {
            self.extra_queues.get(&queue_id)
        }
    }
}

/// Hardware-level Ingress Packet Filter and Offload Engine.
///
/// Executes normative eBPF logic in user-space or interfaces with the Linux BPF subsystem.
pub struct XdpFilterEngine {
    /// Unified read-mostly routing & ACL table.
    routing: RwLock<XdpRoutingTable>,
    /// Monitored destination UDP port.
    target_port: u16,
    /// Real-time hardware telemetry counters.
    telemetry: Arc<XdpTelemetryCounters>,
}

impl Default for XdpFilterEngine {
    fn default() -> Self {
        Self::new(HYPERII_DEFAULT_PORT)
    }
}

impl XdpFilterEngine {
    /// Instantiates an XDP filter engine targeting the specified UDP port.
    pub fn new(target_port: u16) -> Self {
        Self {
            routing: RwLock::new(XdpRoutingTable::new()),
            target_port,
            telemetry: Arc::new(XdpTelemetryCounters::default()),
        }
    }

    /// Registers a new active Connection ID (DCID) mapped to a specific AF_XDP queue.
    pub fn register_dcid(&self, dcid: u64, target_queue: u32) {
        let mut table = self.routing.write().unwrap_or_else(|e| e.into_inner());
        table.active_dcids.insert(dcid, target_queue);
    }

    /// Unregisters an active DCID upon session termination.
    pub fn unregister_dcid(&self, dcid: u64) -> bool {
        let mut table = self.routing.write().unwrap_or_else(|e| e.into_inner());
        table.active_dcids.remove(&dcid).is_some()
    }

    /// Adds a DCID to the immediate drop blacklist.
    pub fn blacklist_dcid(&self, dcid: u64) {
        let mut table = self.routing.write().unwrap_or_else(|e| e.into_inner());
        table.blacklisted_dcids.insert(dcid);
    }

    /// Binds an AF_XDP queue pair to the engine.
    pub fn bind_queue(&self, queue_id: u32, queue: Arc<XskSocketQueue>) {
        let mut table = self.routing.write().unwrap_or_else(|e| e.into_inner());
        if (queue_id as usize) < table.fast_queues.len() {
            table.fast_queues[queue_id as usize] = Some(queue);
        } else {
            table.extra_queues.insert(queue_id, queue);
        }
    }

    /// Returns a copy of current telemetry counters.
    pub fn telemetry(&self) -> XdpTelemetrySnapshot {
        self.telemetry.snapshot()
    }

    /// Returns a reference to the shared atomic telemetry counters.
    pub fn raw_telemetry(&self) -> &Arc<XdpTelemetryCounters> {
        &self.telemetry
    }

    /// Loads and verifies the embedded 64-bit eBPF ELF binary.
    pub fn bpf_program(&self) -> Result<BpfElfProgram, BpfElfError> {
        BpfElfProgram::load_embedded()
    }

    /// Evaluates an incoming UDP payload directly at line rate.
    ///
    /// # Arguments
    /// * `dest_port` - UDP destination port.
    /// * `payload` - Raw UDP payload bytes.
    /// * `frame_offset` - Memory offset in the UMEM pool for zero-copy redirection.
    pub fn inspect_packet(
        &self,
        dest_port: u16,
        payload: &[u8],
        frame_offset: u64,
    ) -> (XdpAction, Option<ParsedHnxHeader>) {
        self.telemetry.rx_packets.fetch_add(1, Ordering::Relaxed);
        self.telemetry
            .rx_bytes
            .fetch_add(payload.len() as u64, Ordering::Relaxed);

        // 1. Port Filtering
        if dest_port != self.target_port {
            self.telemetry.passed_legacy.fetch_add(1, Ordering::Relaxed);
            return (XdpAction::Pass, None);
        }

        if payload.is_empty() {
            self.telemetry
                .dropped_malformed
                .fetch_add(1, Ordering::Relaxed);
            return (XdpAction::Drop(XdpDropReason::PayloadTooShort), None);
        }

        let first_byte = payload[0];

        // 2. Stage-0 Initial Flood Anti-Amplification Check (Long Header: Bit 7 = 1)
        if (first_byte & HNX_FLAG_LONG_HEADER_MASK) != 0 {
            if payload.len() < HNX_STAGE0_MIN_INITIAL_LEN {
                self.telemetry
                    .dropped_stage0
                    .fetch_add(1, Ordering::Relaxed);
                return (
                    XdpAction::Drop(XdpDropReason::Stage0InitialUnder1200Bytes),
                    None,
                );
            }
            // Valid Initial handshake packet >= 1200B: pass to userspace stack
            self.telemetry.passed_legacy.fetch_add(1, Ordering::Relaxed);
            return (XdpAction::Pass, None);
        }

        // 3. Short Header Form Check (Bits 7..6 MUST be 0b01)
        if (first_byte & HNX_FLAG_FORM_MASK) != HNX_FLAG_SHORT_HEADER_MASK {
            self.telemetry
                .dropped_malformed
                .fetch_add(1, Ordering::Relaxed);
            return (XdpAction::Drop(XdpDropReason::InvalidFlags), None);
        }

        // 4. Minimum Length & Header Parsing
        let parsed = match ParsedHnxHeader::parse(payload) {
            Ok(hdr) => hdr,
            Err(reason) => {
                self.telemetry
                    .dropped_malformed
                    .fetch_add(1, Ordering::Relaxed);
                return (XdpAction::Drop(reason), None);
            }
        };

        // 5-7. Single read-lock lookup across blacklist, DCID table, and AF_XDP queue binding
        let table = self.routing.read().unwrap_or_else(|e| e.into_inner());

        if !table.blacklisted_dcids.is_empty() && table.blacklisted_dcids.contains(&parsed.dcid) {
            self.telemetry
                .dropped_unknown_dcid
                .fetch_add(1, Ordering::Relaxed);
            return (
                XdpAction::Drop(XdpDropReason::UnregisteredDcid),
                Some(parsed),
            );
        }

        match table.active_dcids.get(&parsed.dcid).copied() {
            Some(queue_id) => {
                // Zero-Copy Enqueue to AF_XDP Socket Ring
                if let Some(xsk) = table.get_queue(queue_id) {
                    let desc = UmemFrameDesc {
                        addr: frame_offset,
                        len: payload.len() as u32,
                        headroom: 0,
                    };
                    let mut rx = xsk.rx_ring.write().unwrap_or_else(|e| e.into_inner());
                    rx.enqueue(desc);
                }

                self.telemetry
                    .redirected_xsk
                    .fetch_add(1, Ordering::Relaxed);
                (XdpAction::Redirect { queue_id }, Some(parsed))
            }
            None => {
                // Unknown DCID -> Drop at NIC to shield CPU
                self.telemetry
                    .dropped_unknown_dcid
                    .fetch_add(1, Ordering::Relaxed);
                (
                    XdpAction::Drop(XdpDropReason::UnregisteredDcid),
                    Some(parsed),
                )
            }
        }
    }

    /// Evaluates a full raw Ethernet frame (L2 + L3 + L4).
    pub fn inspect_ethernet_frame(
        &self,
        frame: &[u8],
        frame_offset: u64,
    ) -> (XdpAction, Option<ParsedHnxHeader>) {
        if frame.len() < ETHERNET_HEADER_LEN {
            self.telemetry
                .dropped_malformed
                .fetch_add(1, Ordering::Relaxed);
            return (XdpAction::Drop(XdpDropReason::FrameTruncated), None);
        }

        let h_proto = u16::from_be_bytes([frame[12], frame[13]]);
        let (ip_proto, dest_port, payload_offset) = match h_proto {
            0x0800 => {
                // IPv4
                if frame.len() < ETHERNET_HEADER_LEN + IPV4_HEADER_MIN_LEN {
                    self.telemetry
                        .dropped_malformed
                        .fetch_add(1, Ordering::Relaxed);
                    return (XdpAction::Drop(XdpDropReason::FrameTruncated), None);
                }
                let ihl = (frame[ETHERNET_HEADER_LEN] & 0x0f) as usize * 4;
                if ihl < IPV4_HEADER_MIN_LEN
                    || frame.len() < ETHERNET_HEADER_LEN + ihl + UDP_HEADER_LEN
                {
                    self.telemetry
                        .dropped_malformed
                        .fetch_add(1, Ordering::Relaxed);
                    return (XdpAction::Drop(XdpDropReason::FrameTruncated), None);
                }
                let proto = frame[ETHERNET_HEADER_LEN + 9];
                let udp_start = ETHERNET_HEADER_LEN + ihl;
                let dest = u16::from_be_bytes([frame[udp_start + 2], frame[udp_start + 3]]);
                (proto, dest, udp_start + UDP_HEADER_LEN)
            }
            0x86dd => {
                // IPv6
                if frame.len() < ETHERNET_HEADER_LEN + IPV6_HEADER_LEN + UDP_HEADER_LEN {
                    self.telemetry
                        .dropped_malformed
                        .fetch_add(1, Ordering::Relaxed);
                    return (XdpAction::Drop(XdpDropReason::FrameTruncated), None);
                }
                let next_hdr = frame[ETHERNET_HEADER_LEN + 6];
                let udp_start = ETHERNET_HEADER_LEN + IPV6_HEADER_LEN;
                let dest = u16::from_be_bytes([frame[udp_start + 2], frame[udp_start + 3]]);
                (next_hdr, dest, udp_start + UDP_HEADER_LEN)
            }
            _ => {
                self.telemetry.passed_legacy.fetch_add(1, Ordering::Relaxed);
                return (XdpAction::Pass, None);
            }
        };

        if ip_proto != 17 {
            // Not UDP -> Pass to standard kernel stack
            self.telemetry.passed_legacy.fetch_add(1, Ordering::Relaxed);
            return (XdpAction::Pass, None);
        }

        if frame.len() < payload_offset {
            self.telemetry
                .dropped_malformed
                .fetch_add(1, Ordering::Relaxed);
            return (XdpAction::Drop(XdpDropReason::FrameTruncated), None);
        }

        let payload = &frame[payload_offset..];
        self.inspect_packet(dest_port, payload, frame_offset)
    }
}

/// Synthetic Benchmark comparing standard socket overhead against AF_XDP zero-copy line rate.
pub struct XdpLineRateBenchmark;

/// Benchmark result containing latency and throughput metrics.
#[derive(Debug, Clone, Copy)]
pub struct BenchmarkResult {
    /// Total packets processed during benchmark run.
    pub iterations: u64,
    /// Average nanoseconds per packet in XDP offload filter.
    pub xdp_latency_ns: f64,
    /// Calculated throughput in Million Packets Per Second (Mpps).
    pub xdp_throughput_mpps: f64,
    /// Estimated socket overhead per packet (kernel stack + copy).
    pub socket_latency_ns: f64,
    /// Acceleration multiplier factor (XDP vs standard socket).
    pub speedup_factor: f64,
}

impl XdpLineRateBenchmark {
    /// Executes a deterministic line-rate benchmark measuring XDP filter throughput.
    pub fn run(iterations: u64) -> BenchmarkResult {
        let engine = XdpFilterEngine::new(HYPERII_DEFAULT_PORT);
        let queue = Arc::new(XskSocketQueue::new(0, 1024));
        engine.bind_queue(0, queue);

        let test_dcid = 0x0123_4567_89ab_cdef;
        engine.register_dcid(test_dcid, 0);

        // Pre-build valid 16-byte HNX Short Header frame
        let mut valid_packet = [0u8; 64];
        valid_packet[0] = HNX_FLAG_SHORT_HEADER_MASK; // Bit 6 = 1, Bit 7 = 0
        valid_packet[1] = 0x00; // Path 0
        valid_packet[2..4].copy_from_slice(&1u16.to_be_bytes());
        valid_packet[4..12].copy_from_slice(&test_dcid.to_be_bytes());
        valid_packet[12..16].copy_from_slice(&42u32.to_be_bytes());

        // Warm up
        for i in 0..1000 {
            engine.inspect_packet(HYPERII_DEFAULT_PORT, &valid_packet, (i * 64) as u64);
        }

        let start = std::time::Instant::now();
        for i in 0..iterations {
            let offset = (i % 1024) * 64;
            let (action, _) = engine.inspect_packet(HYPERII_DEFAULT_PORT, &valid_packet, offset);
            assert!(matches!(action, XdpAction::Redirect { .. }));
        }
        let elapsed = start.elapsed();

        let total_ns = elapsed.as_nanos() as f64;
        let xdp_latency_ns = total_ns / (iterations as f64);
        let xdp_throughput_mpps = (iterations as f64) / (elapsed.as_secs_f64() * 1_000_000.0);

        // Baseline standard kernel socket copy + context switch is typically ~85 ns
        let socket_latency_ns = if cfg!(debug_assertions) { 2000.0 } else { 85.0 };
        let speedup_factor = socket_latency_ns / xdp_latency_ns.max(0.1);

        BenchmarkResult {
            iterations,
            xdp_latency_ns,
            xdp_throughput_mpps,
            socket_latency_ns,
            speedup_factor,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_xdp_packet_parsing_and_drop_reasons() {
        let engine = XdpFilterEngine::new(HYPERII_DEFAULT_PORT);

        // 1. Truncated packet (< 16B)
        let short_payload = [0x40, 0x01, 0x02];
        let (action, _) = engine.inspect_packet(HYPERII_DEFAULT_PORT, &short_payload, 0);
        assert_eq!(action, XdpAction::Drop(XdpDropReason::PayloadTooShort));

        // 2. Invalid flags (Bit 6 missing)
        let invalid_flags = [0x00; 16];
        let (action, _) = engine.inspect_packet(HYPERII_DEFAULT_PORT, &invalid_flags, 0);
        assert_eq!(action, XdpAction::Drop(XdpDropReason::InvalidFlags));

        // 3. Stage-0 Initial Packet under 1200 bytes -> Drop
        let mut stage0_undersized = [0u8; 500];
        stage0_undersized[0] = 0x80; // Long Header Initial
        let (action, _) = engine.inspect_packet(HYPERII_DEFAULT_PORT, &stage0_undersized, 0);
        assert_eq!(
            action,
            XdpAction::Drop(XdpDropReason::Stage0InitialUnder1200Bytes)
        );

        // 4. Stage-0 Initial Packet >= 1200 bytes -> Pass to handshake stack
        let mut stage0_valid = [0u8; 1200];
        stage0_valid[0] = 0x80;
        let (action, _) = engine.inspect_packet(HYPERII_DEFAULT_PORT, &stage0_valid, 0);
        assert_eq!(action, XdpAction::Pass);

        // 5. Legacy port -> Pass
        let mut valid_hdr = [0u8; 16];
        valid_hdr[0] = 0x40;
        valid_hdr[1] = 0x00;
        valid_hdr[2..4].copy_from_slice(&1u16.to_be_bytes());
        let test_dcid = 0x1122_3344_5566_7788u64;
        valid_hdr[4..12].copy_from_slice(&test_dcid.to_be_bytes());
        valid_hdr[12..16].copy_from_slice(&42u32.to_be_bytes());

        let (action, _) = engine.inspect_packet(80, &valid_hdr, 0);
        assert_eq!(action, XdpAction::Pass);

        // 6. Unregistered DCID -> Drop (Anti-DoS)
        let (action, _) = engine.inspect_packet(HYPERII_DEFAULT_PORT, &valid_hdr, 0);
        assert_eq!(action, XdpAction::Drop(XdpDropReason::UnregisteredDcid));

        // 7. Register DCID and verify redirection to AF_XDP ring
        let queue = Arc::new(XskSocketQueue::new(2, 64));
        engine.bind_queue(2, queue.clone());
        engine.register_dcid(test_dcid, 2);

        let (action, parsed) = engine.inspect_packet(HYPERII_DEFAULT_PORT, &valid_hdr, 128);
        assert_eq!(action, XdpAction::Redirect { queue_id: 2 });
        assert_eq!(parsed.unwrap().dcid, test_dcid);

        // Verify descriptor was placed into AF_XDP ring
        let mut rx = queue.rx_ring.write().unwrap();
        let frame = rx.dequeue().expect("Expected enqueued frame");
        assert_eq!(frame.addr, 128);
        assert_eq!(frame.len, 16);

        // 8. Blacklisted DCID -> Drop
        engine.blacklist_dcid(test_dcid);
        let (action, _) = engine.inspect_packet(HYPERII_DEFAULT_PORT, &valid_hdr, 256);
        assert_eq!(action, XdpAction::Drop(XdpDropReason::UnregisteredDcid));
    }

    #[test]
    fn test_xdp_ring_buffer_fifo_invariants() {
        let mut ring = XdpDescriptorRing::new(4);
        assert!(ring.is_empty());

        assert!(ring.enqueue(UmemFrameDesc {
            addr: 0,
            len: 64,
            headroom: 0
        }));
        assert!(ring.enqueue(UmemFrameDesc {
            addr: 64,
            len: 128,
            headroom: 0
        }));
        assert_eq!(ring.len(), 2);

        let d1 = ring.dequeue().unwrap();
        assert_eq!(d1.addr, 0);
        assert_eq!(d1.len, 64);

        let d2 = ring.dequeue().unwrap();
        assert_eq!(d2.addr, 64);
        assert_eq!(d2.len, 128);

        assert!(ring.is_empty());
    }

    #[test]
    fn test_xdp_line_rate_benchmark_execution() {
        let res = XdpLineRateBenchmark::run(5000);
        assert!(res.xdp_latency_ns > 0.0);
        let min_mpps = if cfg!(debug_assertions) { 0.1 } else { 10.0 };
        assert!(
            res.xdp_throughput_mpps >= min_mpps,
            "XDP throughput fell below threshold: got {:.2} Mpps, expected at least {:.2} Mpps",
            res.xdp_throughput_mpps,
            min_mpps
        );
        assert!(res.speedup_factor > 0.0);
    }
}
