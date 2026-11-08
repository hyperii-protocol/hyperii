#![forbid(unsafe_code)]
//! # Pluggable Congestion Control Engine & Gradient2 Concurrency Control (ADR-351, ADR-017)
//!
//! Master Specification §6.5, Table 154:
//! - Per-path Congestion Controller instances (`path_id: u8`) preventing multi-queue self-congestion.
//! - Pluggable algorithms:
//!   - `BBRv3` (Default WAN/Mobile): Model-based pacing ($BtlBw \times RTprop$) with ECN/loss headroom.
//!   - `L4S / Prague`: Accurate ECN (`ECT(1)` / `CE`) feedback maintaining sub-millisecond queueing.
//!   - `CUBIC`: RFC 9438 conservative fallback baseline.
//! - `Gradient2` Adaptive Application Concurrency Control:
//!   - Tracks responder execution latency ratio ($\text{gradient} = RTT_{\text{noload}} / RTT_{\text{actual}}$).
//!   - Dynamically sheds $P_3$ Bulk requests when $\text{gradient} < 0.80$ and throttles $P_1$ Interactive credits.
//! - Canonical 192-byte wire descriptor (`CongestionTelemetryDescriptor`, Magic `HCC1`) with keyed BLAKE3 MAC verification.

use hyperii_crypto::{blake3_keyed_hash, constant_time_eq_32};

/// Domain separation context for Congestion Control descriptors.
pub const DOMAIN_CONGESTION: &str = "HYPERII-V3-CONGESTION-V1";

/// Canonical 4-byte magic for Stage 65 Congestion Control wire descriptors (`HCC1`).
pub const CONGESTION_MAGIC: [u8; 4] = [0x48, 0x43, 0x43, 0x31];

/// Canonical wire length of `CongestionTelemetryDescriptor` in bytes.
pub const WIRE_LEN: usize = 192;

// Algorithmic profiles
pub const ALGO_BBR_V3: u8 = 1;
pub const ALGO_L4S_PRAGUE: u8 = 2;
pub const ALGO_CUBIC: u8 = 3;

// Flags bitmask constants
pub const FLAG_ECN_MARKED: u8 = 1 << 0; // 0x01
pub const FLAG_GRADIENT_THROTTLED: u8 = 1 << 1; // 0x02
pub const FLAG_PACING_ACTIVE: u8 = 1 << 2; // 0x04
pub const FLAG_DRAIN_PHASE: u8 = 1 << 3; // 0x08

/// Congestion control and application load errors.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CongestionError {
    InvalidMagic,
    UnsupportedVersion(u8),
    InvalidWireLength {
        expected: usize,
        actual: usize,
    },
    MacVerificationFailed,
    InvalidPathId(u8),
    UnsupportedAlgorithm(u8),
    QueueShedTriggered {
        gradient_scaled: u32,
        threshold_scaled: u32,
    },
}

impl std::fmt::Display for CongestionError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidMagic => write!(f, "Invalid Congestion magic bytes, expected HCC1"),
            Self::UnsupportedVersion(v) => write!(f, "Unsupported Congestion version: {v}"),
            Self::InvalidWireLength { expected, actual } => {
                write!(
                    f,
                    "Invalid Congestion wire length: expected {expected}, got {actual}"
                )
            }
            Self::MacVerificationFailed => {
                write!(f, "Congestion descriptor BLAKE3 MAC verification failed")
            }
            Self::InvalidPathId(id) => write!(f, "Invalid path identifier: {id}"),
            Self::UnsupportedAlgorithm(a) => write!(f, "Unsupported congestion algorithm: {a}"),
            Self::QueueShedTriggered {
                gradient_scaled,
                threshold_scaled,
            } => write!(
                f,
                "Gradient2 concurrency shed triggered: gradient={:.3} < threshold={:.3}",
                *gradient_scaled as f64 / 10_000.0,
                *threshold_scaled as f64 / 10_000.0
            ),
        }
    }
}

impl std::error::Error for CongestionError {}

/// Pluggable congestion control algorithm selector.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum CongestionAlgorithm {
    BbrV3 = ALGO_BBR_V3,
    L4sPrague = ALGO_L4S_PRAGUE,
    Cubic = ALGO_CUBIC,
}

impl CongestionAlgorithm {
    pub fn from_u8(val: u8) -> Result<Self, CongestionError> {
        match val {
            ALGO_BBR_V3 => Ok(Self::BbrV3),
            ALGO_L4S_PRAGUE => Ok(Self::L4sPrague),
            ALGO_CUBIC => Ok(Self::Cubic),
            other => Err(CongestionError::UnsupportedAlgorithm(other)),
        }
    }
}

/// Canonical 192-byte wire descriptor for Stage 65 Congestion Telemetry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CongestionTelemetryDescriptor {
    pub version: u8,
    pub path_id: u8,
    pub algorithm: u8,
    pub flags: u8,
    pub epoch_id: u64,
    pub btl_bw_bps: u64,
    pub rt_prop_ns: u64,
    pub inflight_bytes: u64,
    pub cwnd_bytes: u64,
    pub pacing_rate_bps: u64,
    pub gradient_scaled: u32,
    pub reserved_pad4: [u8; 4],
    pub min_rtt_ns: u64,
    pub loss_events_count: u64,
    pub ecn_ce_count: u64,
    pub reserved: [u8; 72],
    pub mac: [u8; 32],
}

impl CongestionTelemetryDescriptor {
    /// Compute the authoritative BLAKE3 keyed MAC over the 160-byte payload.
    #[allow(clippy::too_many_arguments)]
    pub fn compute_mac(
        version: u8,
        path_id: u8,
        algorithm: u8,
        flags: u8,
        epoch_id: u64,
        btl_bw: u64,
        rt_prop: u64,
        inflight: u64,
        cwnd: u64,
        pacing_rate: u64,
        gradient_scaled: u32,
        reserved_pad4: &[u8; 4],
        min_rtt: u64,
        loss_events: u64,
        ecn_ce: u64,
        reserved: &[u8; 72],
        auth_key: &[u8; 32],
    ) -> [u8; 32] {
        let mut msg = Vec::with_capacity(192);
        msg.extend_from_slice(DOMAIN_CONGESTION.as_bytes());
        msg.extend_from_slice(&CONGESTION_MAGIC);
        msg.push(version);
        msg.push(path_id);
        msg.push(algorithm);
        msg.push(flags);
        msg.extend_from_slice(&epoch_id.to_be_bytes());
        msg.extend_from_slice(&btl_bw.to_be_bytes());
        msg.extend_from_slice(&rt_prop.to_be_bytes());
        msg.extend_from_slice(&inflight.to_be_bytes());
        msg.extend_from_slice(&cwnd.to_be_bytes());
        msg.extend_from_slice(&pacing_rate.to_be_bytes());
        msg.extend_from_slice(&gradient_scaled.to_be_bytes());
        msg.extend_from_slice(reserved_pad4);
        msg.extend_from_slice(&min_rtt.to_be_bytes());
        msg.extend_from_slice(&loss_events.to_be_bytes());
        msg.extend_from_slice(&ecn_ce.to_be_bytes());
        msg.extend_from_slice(reserved);

        blake3_keyed_hash(auth_key, &msg)
    }

    /// Construct a newly signed `CongestionTelemetryDescriptor`.
    #[allow(clippy::too_many_arguments)]
    pub fn new_signed(
        path_id: u8,
        algorithm: u8,
        flags: u8,
        epoch_id: u64,
        btl_bw: u64,
        rt_prop: u64,
        inflight: u64,
        cwnd: u64,
        pacing_rate: u64,
        gradient_scaled: u32,
        min_rtt: u64,
        loss_events: u64,
        ecn_ce: u64,
        auth_key: &[u8; 32],
    ) -> Self {
        let version = 1u8;
        let reserved_pad4 = [0u8; 4];
        let reserved = [0u8; 72];
        let mac = Self::compute_mac(
            version,
            path_id,
            algorithm,
            flags,
            epoch_id,
            btl_bw,
            rt_prop,
            inflight,
            cwnd,
            pacing_rate,
            gradient_scaled,
            &reserved_pad4,
            min_rtt,
            loss_events,
            ecn_ce,
            &reserved,
            auth_key,
        );

        Self {
            version,
            path_id,
            algorithm,
            flags,
            epoch_id,
            btl_bw_bps: btl_bw,
            rt_prop_ns: rt_prop,
            inflight_bytes: inflight,
            cwnd_bytes: cwnd,
            pacing_rate_bps: pacing_rate,
            gradient_scaled,
            reserved_pad4,
            min_rtt_ns: min_rtt,
            loss_events_count: loss_events,
            ecn_ce_count: ecn_ce,
            reserved,
            mac,
        }
    }

    /// Serialize the descriptor to an exact 192-byte wire representation.
    pub fn to_bytes(&self) -> [u8; WIRE_LEN] {
        let mut buf = [0u8; WIRE_LEN];
        buf[0..4].copy_from_slice(&CONGESTION_MAGIC);
        buf[4] = self.version;
        buf[5] = self.path_id;
        buf[6] = self.algorithm;
        buf[7] = self.flags;
        buf[8..16].copy_from_slice(&self.epoch_id.to_be_bytes());
        buf[16..24].copy_from_slice(&self.btl_bw_bps.to_be_bytes());
        buf[24..32].copy_from_slice(&self.rt_prop_ns.to_be_bytes());
        buf[32..40].copy_from_slice(&self.inflight_bytes.to_be_bytes());
        buf[40..48].copy_from_slice(&self.cwnd_bytes.to_be_bytes());
        buf[48..56].copy_from_slice(&self.pacing_rate_bps.to_be_bytes());
        buf[56..60].copy_from_slice(&self.gradient_scaled.to_be_bytes());
        buf[60..64].copy_from_slice(&self.reserved_pad4);
        buf[64..72].copy_from_slice(&self.min_rtt_ns.to_be_bytes());
        buf[72..80].copy_from_slice(&self.loss_events_count.to_be_bytes());
        buf[80..88].copy_from_slice(&self.ecn_ce_count.to_be_bytes());
        buf[88..160].copy_from_slice(&self.reserved);
        buf[160..192].copy_from_slice(&self.mac);
        buf
    }

    /// Parse and verify a 192-byte wire representation.
    pub fn from_bytes(
        bytes: &[u8; WIRE_LEN],
        auth_key: &[u8; 32],
    ) -> Result<Self, CongestionError> {
        if bytes[0..4] != CONGESTION_MAGIC {
            return Err(CongestionError::InvalidMagic);
        }
        let version = bytes[4];
        if version != 1 {
            return Err(CongestionError::UnsupportedVersion(version));
        }
        let path_id = bytes[5];
        let algorithm = bytes[6];
        let flags = bytes[7];

        let epoch_id = u64::from_be_bytes(bytes[8..16].try_into().unwrap());
        let btl_bw = u64::from_be_bytes(bytes[16..24].try_into().unwrap());
        let rt_prop = u64::from_be_bytes(bytes[24..32].try_into().unwrap());
        let inflight = u64::from_be_bytes(bytes[32..40].try_into().unwrap());
        let cwnd = u64::from_be_bytes(bytes[40..48].try_into().unwrap());
        let pacing_rate = u64::from_be_bytes(bytes[48..56].try_into().unwrap());
        let gradient_scaled = u32::from_be_bytes(bytes[56..60].try_into().unwrap());

        let mut reserved_pad4 = [0u8; 4];
        reserved_pad4.copy_from_slice(&bytes[60..64]);

        let min_rtt = u64::from_be_bytes(bytes[64..72].try_into().unwrap());
        let loss_events = u64::from_be_bytes(bytes[72..80].try_into().unwrap());
        let ecn_ce = u64::from_be_bytes(bytes[80..88].try_into().unwrap());

        let mut reserved = [0u8; 72];
        reserved.copy_from_slice(&bytes[88..160]);

        let mut mac = [0u8; 32];
        mac.copy_from_slice(&bytes[160..192]);

        let expected_mac = Self::compute_mac(
            version,
            path_id,
            algorithm,
            flags,
            epoch_id,
            btl_bw,
            rt_prop,
            inflight,
            cwnd,
            pacing_rate,
            gradient_scaled,
            &reserved_pad4,
            min_rtt,
            loss_events,
            ecn_ce,
            &reserved,
            auth_key,
        );

        if !constant_time_eq_32(&mac, &expected_mac) {
            return Err(CongestionError::MacVerificationFailed);
        }

        Ok(Self {
            version,
            path_id,
            algorithm,
            flags,
            epoch_id,
            btl_bw_bps: btl_bw,
            rt_prop_ns: rt_prop,
            inflight_bytes: inflight,
            cwnd_bytes: cwnd,
            pacing_rate_bps: pacing_rate,
            gradient_scaled,
            reserved_pad4,
            min_rtt_ns: min_rtt,
            loss_events_count: loss_events,
            ecn_ce_count: ecn_ce,
            reserved,
            mac,
        })
    }
}

/// BBRv3 Model-Based Congestion Controller.
#[derive(Debug, Clone)]
pub struct BbrV3Controller {
    btl_bw_bps: u64,
    rt_prop_ns: u64,
    pacing_gain: f64,
    cwnd_gain: f64,
    inflight_bytes: u64,
}

impl BbrV3Controller {
    /// Construct a new BBRv3 controller instance with initial estimates.
    pub fn new(initial_bw_bps: u64, min_rtt_ns: u64) -> Self {
        Self {
            btl_bw_bps: initial_bw_bps.max(100_000), // at least 100 kbps
            rt_prop_ns: min_rtt_ns.max(1_000_000),   // at least 1 ms
            pacing_gain: 1.25,
            cwnd_gain: 2.0,
            inflight_bytes: 0,
        }
    }

    /// Update model with a delivery rate sample and round trip time measurement.
    pub fn on_ack(&mut self, delivered_bytes: u64, rtt_sample_ns: u64) {
        if rtt_sample_ns < self.rt_prop_ns {
            self.rt_prop_ns = rtt_sample_ns;
        }
        let sample_rate = if rtt_sample_ns > 0 {
            (delivered_bytes as u128 * 8 * 1_000_000_000 / rtt_sample_ns as u128) as u64
        } else {
            0
        };
        if sample_rate > self.btl_bw_bps {
            self.btl_bw_bps = sample_rate;
        }
        self.inflight_bytes = self.inflight_bytes.saturating_sub(delivered_bytes);
    }

    /// Compute optimal bandwidth-delay product (BDP) in bytes.
    pub fn compute_bdp(&self) -> u64 {
        ((self.btl_bw_bps as u128 * self.rt_prop_ns as u128) / (8 * 1_000_000_000)) as u64
    }

    /// Compute target congestion window (CWND) in bytes.
    pub fn compute_cwnd(&self) -> u64 {
        let bdp = self.compute_bdp() as f64;
        (bdp * self.cwnd_gain).max(1440.0) as u64 // at least 1 standard packet
    }

    /// Compute target transmission pacing rate in bits per second.
    pub fn compute_pacing_rate(&self) -> u64 {
        (self.btl_bw_bps as f64 * self.pacing_gain) as u64
    }
}

/// Gradient2 Adaptive Application Concurrency Controller.
#[derive(Debug, Clone)]
pub struct Gradient2Controller {
    rtt_noload_us: u64,
    rtt_actual_us: u64,
    concurrency_limit: usize,
    active_requests: usize,
}

impl Gradient2Controller {
    /// Construct a new Gradient2 concurrency controller.
    pub fn new(initial_limit: usize) -> Self {
        Self {
            rtt_noload_us: 0,
            rtt_actual_us: 0,
            concurrency_limit: initial_limit.max(1),
            active_requests: 0,
        }
    }

    /// Update execution latency measurements.
    pub fn update_latency(&mut self, measured_rtt_us: u64) {
        let m = measured_rtt_us.max(100);
        if self.rtt_noload_us == 0 || m < self.rtt_noload_us {
            self.rtt_noload_us = m;
        }
        if self.rtt_actual_us == 0 {
            self.rtt_actual_us = m;
        } else {
            // Smooth actual RTT using EWMA (alpha = 0.25)
            self.rtt_actual_us = (self.rtt_actual_us * 3 + m) / 4;
        }
    }

    /// Compute the current concurrency gradient ratio: RTT_noload / RTT_actual.
    pub fn compute_gradient(&self) -> f64 {
        if self.rtt_actual_us == 0 {
            1.0
        } else {
            (self.rtt_noload_us as f64 / self.rtt_actual_us as f64).min(1.0)
        }
    }

    /// Check whether a request can be accepted or if it should be shed.
    pub fn check_admission(&mut self, is_bulk: bool) -> Result<(), CongestionError> {
        let grad = self.compute_gradient();

        // If gradient < 0.80, shed P3Bulk requests immediately to protect latency-critical RPCs
        if is_bulk && grad < 0.80 {
            return Err(CongestionError::QueueShedTriggered {
                gradient_scaled: (grad * 10_000.0) as u32,
                threshold_scaled: 8_000,
            });
        }

        // If gradient < 0.50, server is in severe overload: throttle interactive RPCs
        if grad < 0.50 && self.active_requests >= self.concurrency_limit / 2 {
            return Err(CongestionError::QueueShedTriggered {
                gradient_scaled: (grad * 10_000.0) as u32,
                threshold_scaled: 5_000,
            });
        }

        self.active_requests += 1;
        Ok(())
    }

    /// Complete an active request.
    pub fn on_request_complete(&mut self) {
        self.active_requests = self.active_requests.saturating_sub(1);
    }

    /// Inspect active concurrency.
    pub fn active_requests(&self) -> usize {
        self.active_requests
    }
}

/// Per-Path Congestion Controller Registry ensuring 1:1 path isolation (Spec §6.5).
#[derive(Debug, Clone)]
pub struct PathCongestionManager {
    controllers: std::collections::HashMap<u8, BbrV3Controller>,
    gradient: Gradient2Controller,
}

impl PathCongestionManager {
    pub fn new() -> Self {
        Self {
            controllers: std::collections::HashMap::new(),
            gradient: Gradient2Controller::new(128),
        }
    }

    /// Retrieve or initialize the controller for a given path_id.
    pub fn get_or_create(&mut self, path_id: u8) -> &mut BbrV3Controller {
        self.controllers
            .entry(path_id)
            .or_insert_with(|| BbrV3Controller::new(10_000_000, 15_000_000))
    }

    /// Reference the application gradient controller.
    pub fn gradient_mut(&mut self) -> &mut Gradient2Controller {
        &mut self.gradient
    }

    /// Immutable reference to the application gradient controller.
    pub fn gradient(&self) -> &Gradient2Controller {
        &self.gradient
    }
}

impl Default for PathCongestionManager {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_bbrv3_pacing_and_bdp_model() {
        let mut bbr = BbrV3Controller::new(100_000_000, 20_000_000); // 100 Mbps, 20ms RTT
        let bdp = bbr.compute_bdp();
        assert_eq!(bdp, 250_000); // 100Mbps * 0.02s / 8 = 250 KB

        let cwnd = bbr.compute_cwnd();
        assert_eq!(cwnd, 500_000); // 250 KB * 2.0 = 500 KB

        let pacing = bbr.compute_pacing_rate();
        assert_eq!(pacing, 125_000_000); // 100 Mbps * 1.25 = 125 Mbps

        // Sample ACK arrives with higher delivery rate
        bbr.on_ack(50_000, 15_000_000); // 15ms RTT
        assert_eq!(bbr.rt_prop_ns, 15_000_000);
    }

    #[test]
    fn test_gradient2_load_shedding_invariants() {
        let mut g2 = Gradient2Controller::new(64);
        g2.update_latency(10_000);
        assert_eq!(g2.compute_gradient(), 1.0);

        // Under normal latency, both bulk and interactive pass
        assert!(g2.check_admission(true).is_ok());
        assert!(g2.check_admission(false).is_ok());
        g2.on_request_complete();
        g2.on_request_complete();

        // Introduce simulated backend saturation (latency doubles from 10ms to 25ms)
        for _ in 0..5 {
            g2.update_latency(25_000);
        }
        let grad = g2.compute_gradient();
        assert!(grad < 0.80);

        // Bulk request must be shed
        let bulk_err = g2
            .check_admission(true)
            .expect_err("bulk request must be shed");
        match bulk_err {
            CongestionError::QueueShedTriggered {
                gradient_scaled,
                threshold_scaled,
            } => {
                assert!(gradient_scaled < threshold_scaled);
                assert_eq!(threshold_scaled, 8_000);
            }
            other => panic!("expected QueueShedTriggered, got {other:?}"),
        }
    }

    #[test]
    fn test_congestion_telemetry_descriptor_wire_codec_and_tamper_rejection() {
        let auth_key = [0x55u8; 32];
        let desc = CongestionTelemetryDescriptor::new_signed(
            1, // path_id
            ALGO_BBR_V3,
            FLAG_PACING_ACTIVE,
            100,
            100_000_000,
            20_000_000,
            50_000,
            500_000,
            125_000_000,
            8500, // 0.85 gradient
            18_000_000,
            0,
            0,
            &auth_key,
        );

        let wire = desc.to_bytes();
        assert_eq!(wire.len(), WIRE_LEN);
        assert_eq!(&wire[0..4], &CONGESTION_MAGIC);

        // Honest parse
        let parsed = CongestionTelemetryDescriptor::from_bytes(&wire, &auth_key)
            .expect("honest wire descriptor must parse");
        assert_eq!(parsed.path_id, 1);
        assert_eq!(parsed.algorithm, ALGO_BBR_V3);
        assert_eq!(parsed.btl_bw_bps, 100_000_000);
        assert_eq!(parsed.gradient_scaled, 8500);

        // Tamper parse
        let mut tampered = wire;
        tampered[16] ^= 0x01; // flip bit in btl_bw_bps
        let err = CongestionTelemetryDescriptor::from_bytes(&tampered, &auth_key)
            .expect_err("tampered descriptor must be rejected");
        assert_eq!(err, CongestionError::MacVerificationFailed);
    }
}
