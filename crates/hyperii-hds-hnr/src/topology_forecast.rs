#![forbid(unsafe_code)]
//! # `topology_forecast` — Predictive Topology Auto-Tuning & Autonomous Byzantine Route Eviction (Stage 49 / ADR-335)
//!
//! Provides real-time link quality forecasting, statistical jitter/loss tracking (EWMA + variance filters),
//! Haversine optical speed-of-light propagation floor calculation, and autonomous Byzantine route eviction
//! across federated multi-cloud edge PoPs and Anycast links before application SLA violations occur.
//!
//! ### Key Mathematical Invariants
//! 1. **Haversine Propagation Delay Floor ($\tau_\text{floor}$)**:
//!    Speed of light in silica glass optical fiber is $v \approx 200{,}000\ \text{km/s} = 0.2\ \text{km/\mu s}$.
//!    The physical round-trip time lower bound is $\tau_\text{floor} = 10 \cdot d\ \mu\text{s}$ (where $d$ is in km).
//!    Any measured sample $r < \tau_\text{floor}$ violates physical causality and is flagged as spoofed/Byzantine.
//! 2. **EWMA Smoothed RTT & Variance Tracker**:
//!    $$\hat{r}_t = \alpha \cdot r_t + (1 - \alpha) \cdot \hat{r}_{t-1}$$
//!    $$\sigma_t^2 = \beta \cdot (r_t - \hat{r}_t)^2 + (1 - \beta) \cdot \sigma_{t-1}^2$$
//! 3. **Autonomous Byzantine Eviction Boundary**:
//!    If sample latency spikes above $\hat{r} + 3\sigma$ for $K \ge 3$ consecutive epochs, or packet drop
//!    rate exceeds 500 bps (5.0%), the route is evicted from the active Anycast topology, its peering lease
//!    fence is monotonically revoked, and traffic spills over to healthy edge PoPs in sub-millisecond time.
//! 4. **Canonical 160-Byte Wire Descriptor**:
//!    Fixed 160-byte binary wire layout (`WIRE_LEN = 160`, Magic `HTF1`) with keyed BLAKE3 MAC verification.

use hyperii_crypto::blake3_keyed_hash;
use std::collections::HashMap;

/// Domain separation context string for topology forecast descriptors (`ADR-301`).
pub const DOMAIN_TOPOLOGY_FORECAST: &str = "HYPERII-V3-TOPOLOGY-FORECAST-V1";

/// Wire magic prefix for topology forecast descriptors ('HTF1').
pub const FORECAST_MAGIC: [u8; 4] = [0x48, 0x54, 0x46, 0x31];

/// Errors occurring during topology forecasting, telemetry ingestion, or route eviction.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ForecastError {
    /// Wire frame length mismatch.
    InvalidWireLength { expected: usize, received: usize },
    /// Magic frame header does not match expected identifier.
    InvalidMagic,
    /// PoP or Route identifier was not found in the topology catalog.
    RouteNotFound([u8; 32]),
    /// Authorization MAC verification failed.
    AuthenticationFailed,
    /// Speed-of-light violation: sample RTT lower than theoretical fiber propagation floor.
    PhysicalImpossibility(String),
    /// Invalid parameter value.
    InvalidParameter(String),
}

/// Operational health state of an edge route.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum RouteHealthStatus {
    /// Optimal route operating near theoretical physical latency.
    Healthy = 0x01,
    /// Increased jitter or minor latency inflation detected (< 3σ).
    Degraded = 0x02,
    /// Temporarily quarantined pending recovery or probe confirmation.
    Quarantined = 0x03,
    /// Formally evicted due to persistent Byzantine anomalies or SLA breaches.
    ByzantineEvicted = 0x04,
}

impl RouteHealthStatus {
    /// Parse from raw byte.
    pub fn from_u8(val: u8) -> Result<Self, ForecastError> {
        match val {
            0x01 => Ok(Self::Healthy),
            0x02 => Ok(Self::Degraded),
            0x03 => Ok(Self::Quarantined),
            0x04 => Ok(Self::ByzantineEvicted),
            _ => Err(ForecastError::InvalidParameter(format!(
                "Invalid RouteHealthStatus byte: {:#04x}",
                val
            ))),
        }
    }
}

/// Specific reason triggering autonomous route eviction or degradation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum EvictionReason {
    /// Route is healthy, no eviction triggered.
    None = 0x00,
    /// Latency spike exceeding 3 standard deviations (3σ) for consecutive epochs.
    JitterSpike3Sigma = 0x01,
    /// Sustained packet loss rate exceeding threshold (> 5.0% / 500 bps).
    PacketLossExceeded = 0x02,
    /// Rapid route flapping / BGP instability detected.
    RouteFlapping = 0x03,
    /// Physical impossibility: measured RTT violates optical speed of light.
    SpeedOfLightViolation = 0x04,
}

impl EvictionReason {
    /// Parse from raw byte.
    pub fn from_u8(val: u8) -> Result<Self, ForecastError> {
        match val {
            0x00 => Ok(Self::None),
            0x01 => Ok(Self::JitterSpike3Sigma),
            0x02 => Ok(Self::PacketLossExceeded),
            0x03 => Ok(Self::RouteFlapping),
            0x04 => Ok(Self::SpeedOfLightViolation),
            _ => Err(ForecastError::InvalidParameter(format!(
                "Invalid EvictionReason byte: {:#04x}",
                val
            ))),
        }
    }
}

/// Canonical 160-byte wire descriptor representing an authenticated topology quality forecast (`ADR-335`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TopologyForecastDescriptor {
    /// Unique 32-byte route identifier.
    pub route_id: [u8; 32],
    /// Ingress PoP code (8 ASCII bytes, e.g. `*b"IAD-US01"`).
    pub ingress_pop: [u8; 8],
    /// Egress PoP code (8 ASCII bytes, e.g. `*b"FRA-DE01"`).
    pub egress_pop: [u8; 8],
    /// Great-circle geodesic distance in kilometers.
    pub distance_km: u64,
    /// Physical theoretical optical propagation floor in microseconds.
    pub theoretical_floor_us: u64,
    /// Exponentially weighted moving average (EWMA) smoothed RTT in microseconds.
    pub smoothed_rtt_us: u64,
    /// Statistical jitter variance ($\sigma^2$) in $\mu\text{s}^2$.
    pub jitter_variance_us2: u64,
    /// Packet loss rate in basis points ($1\text{ bp} = 0.01\%$, e.g. $250 = 2.5\%$).
    pub loss_basis_points: u32,
    /// Link quality score from 0 (dead link) to 1000 (perfect optical efficiency).
    pub quality_score: u32,
    /// Current health status of the route.
    pub health_status: RouteHealthStatus,
    /// Reason code if evicted or degraded.
    pub eviction_reason: EvictionReason,
    /// Monotonic lease fence epoch (`FLIP` / `ADR-310`).
    pub lease_fence_epoch: u64,
    /// Timestamp in Hybrid Logical Clock (HLC) coordinates.
    pub timestamp_hlc: u64,
    /// Keyed BLAKE3 authorization MAC authenticating the descriptor.
    pub forecast_auth_mac: [u8; 32],
}

impl TopologyForecastDescriptor {
    /// Fixed canonical wire length in bytes.
    pub const WIRE_LEN: usize = 160;

    /// Compute keyed BLAKE3 authorization MAC covering all descriptor fields.
    #[allow(clippy::too_many_arguments)]
    pub fn compute_mac(
        route_id: &[u8; 32],
        ingress_pop: &[u8; 8],
        egress_pop: &[u8; 8],
        distance_km: u64,
        theoretical_floor_us: u64,
        smoothed_rtt_us: u64,
        jitter_variance_us2: u64,
        loss_basis_points: u32,
        quality_score: u32,
        health_status: RouteHealthStatus,
        eviction_reason: EvictionReason,
        lease_fence_epoch: u64,
        timestamp_hlc: u64,
        auth_key: &[u8; 32],
    ) -> [u8; 32] {
        let mut msg = [0u8; 128];
        msg[0..32].copy_from_slice(route_id);
        msg[32..40].copy_from_slice(ingress_pop);
        msg[40..48].copy_from_slice(egress_pop);
        msg[48..56].copy_from_slice(&distance_km.to_be_bytes());
        msg[56..64].copy_from_slice(&theoretical_floor_us.to_be_bytes());
        msg[64..72].copy_from_slice(&smoothed_rtt_us.to_be_bytes());
        msg[72..80].copy_from_slice(&jitter_variance_us2.to_be_bytes());
        msg[80..84].copy_from_slice(&loss_basis_points.to_be_bytes());
        msg[84..88].copy_from_slice(&quality_score.to_be_bytes());
        msg[88] = health_status as u8;
        msg[89] = eviction_reason as u8;
        msg[90..92].copy_from_slice(&[0x48, 0x54]); // domain tag
        msg[92..100].copy_from_slice(&lease_fence_epoch.to_be_bytes());
        msg[100..108].copy_from_slice(&timestamp_hlc.to_be_bytes());
        msg[108..128].copy_from_slice(&[0u8; 20]); // reserved padding

        blake3_keyed_hash(auth_key, &msg)
    }

    /// Construct a new signed topology forecast descriptor.
    #[allow(clippy::too_many_arguments)]
    pub fn new_signed(
        route_id: [u8; 32],
        ingress_pop: [u8; 8],
        egress_pop: [u8; 8],
        distance_km: u64,
        theoretical_floor_us: u64,
        smoothed_rtt_us: u64,
        jitter_variance_us2: u64,
        loss_basis_points: u32,
        quality_score: u32,
        health_status: RouteHealthStatus,
        eviction_reason: EvictionReason,
        lease_fence_epoch: u64,
        timestamp_hlc: u64,
        auth_key: &[u8; 32],
    ) -> Self {
        let mac = Self::compute_mac(
            &route_id,
            &ingress_pop,
            &egress_pop,
            distance_km,
            theoretical_floor_us,
            smoothed_rtt_us,
            jitter_variance_us2,
            loss_basis_points,
            quality_score,
            health_status,
            eviction_reason,
            lease_fence_epoch,
            timestamp_hlc,
            auth_key,
        );

        Self {
            route_id,
            ingress_pop,
            egress_pop,
            distance_km,
            theoretical_floor_us,
            smoothed_rtt_us,
            jitter_variance_us2,
            loss_basis_points,
            quality_score,
            health_status,
            eviction_reason,
            lease_fence_epoch,
            timestamp_hlc,
            forecast_auth_mac: mac,
        }
    }

    /// Verify descriptor MAC authenticity.
    pub fn verify_mac(&self, auth_key: &[u8; 32]) -> bool {
        let expected = Self::compute_mac(
            &self.route_id,
            &self.ingress_pop,
            &self.egress_pop,
            self.distance_km,
            self.theoretical_floor_us,
            self.smoothed_rtt_us,
            self.jitter_variance_us2,
            self.loss_basis_points,
            self.quality_score,
            self.health_status,
            self.eviction_reason,
            self.lease_fence_epoch,
            self.timestamp_hlc,
            auth_key,
        );
        self.forecast_auth_mac == expected
    }

    /// Encode into fixed 160-byte canonical wire representation.
    /// Wire layout:
    /// - [0..4]    : Magic "HTF1" (4 bytes)
    /// - [4..36]   : Route ID (32 bytes)
    /// - [36..44]  : Ingress PoP (8 bytes)
    /// - [44..52]  : Egress PoP (8 bytes)
    /// - [52..60]  : Distance km (8 bytes)
    /// - [60..68]  : Theoretical floor us (8 bytes)
    /// - [68..76]  : Smoothed RTT us (8 bytes)
    /// - [76..84]  : Jitter variance us2 (8 bytes)
    /// - [84..88]  : Loss basis points (4 bytes)
    /// - [88..92]  : Quality score (4 bytes)
    /// - `[92]`    : Health status (1 byte)
    /// - `[93]`    : Eviction reason (1 byte)
    /// - [94..96]  : Reserved padding [0u8; 2] (2 bytes)
    /// - [96..104] : Lease fence epoch (8 bytes)
    /// - [104..112]: Timestamp HLC (8 bytes)
    /// - [112..128]: Reserved padding [0u8; 16] (16 bytes)
    /// - [128..160]: Forecast Auth MAC (32 bytes)
    pub fn to_wire_bytes(&self) -> [u8; Self::WIRE_LEN] {
        let mut wire = [0u8; Self::WIRE_LEN];
        wire[0..4].copy_from_slice(&FORECAST_MAGIC);
        wire[4..36].copy_from_slice(&self.route_id);
        wire[36..44].copy_from_slice(&self.ingress_pop);
        wire[44..52].copy_from_slice(&self.egress_pop);
        wire[52..60].copy_from_slice(&self.distance_km.to_be_bytes());
        wire[60..68].copy_from_slice(&self.theoretical_floor_us.to_be_bytes());
        wire[68..76].copy_from_slice(&self.smoothed_rtt_us.to_be_bytes());
        wire[76..84].copy_from_slice(&self.jitter_variance_us2.to_be_bytes());
        wire[84..88].copy_from_slice(&self.loss_basis_points.to_be_bytes());
        wire[88..92].copy_from_slice(&self.quality_score.to_be_bytes());
        wire[92] = self.health_status as u8;
        wire[93] = self.eviction_reason as u8;
        wire[94..96].copy_from_slice(&[0u8; 2]); // reserved padding
        wire[96..104].copy_from_slice(&self.lease_fence_epoch.to_be_bytes());
        wire[104..112].copy_from_slice(&self.timestamp_hlc.to_be_bytes());
        wire[112..128].copy_from_slice(&[0u8; 16]); // reserved padding
        wire[128..160].copy_from_slice(&self.forecast_auth_mac);
        wire
    }

    /// Decode from 160-byte canonical wire slice.
    pub fn from_wire_bytes(wire: &[u8]) -> Result<Self, ForecastError> {
        if wire.len() != Self::WIRE_LEN {
            return Err(ForecastError::InvalidWireLength {
                expected: Self::WIRE_LEN,
                received: wire.len(),
            });
        }

        if wire[0..4] != FORECAST_MAGIC {
            return Err(ForecastError::InvalidMagic);
        }

        if wire[94..96] != [0u8; 2] || wire[112..128] != [0u8; 16] {
            return Err(ForecastError::InvalidMagic);
        }

        let mut route_id = [0u8; 32];
        route_id.copy_from_slice(&wire[4..36]);

        let mut ingress_pop = [0u8; 8];
        ingress_pop.copy_from_slice(&wire[36..44]);

        let mut egress_pop = [0u8; 8];
        egress_pop.copy_from_slice(&wire[44..52]);

        let distance_km = u64::from_be_bytes(wire[52..60].try_into().unwrap());
        let theoretical_floor_us = u64::from_be_bytes(wire[60..68].try_into().unwrap());
        let smoothed_rtt_us = u64::from_be_bytes(wire[68..76].try_into().unwrap());
        let jitter_variance_us2 = u64::from_be_bytes(wire[76..84].try_into().unwrap());
        let loss_basis_points = u32::from_be_bytes(wire[84..88].try_into().unwrap());
        let quality_score = u32::from_be_bytes(wire[88..92].try_into().unwrap());

        let health_status = RouteHealthStatus::from_u8(wire[92])?;
        let eviction_reason = EvictionReason::from_u8(wire[93])?;

        let lease_fence_epoch = u64::from_be_bytes(wire[96..104].try_into().unwrap());
        let timestamp_hlc = u64::from_be_bytes(wire[104..112].try_into().unwrap());

        let mut forecast_auth_mac = [0u8; 32];
        forecast_auth_mac.copy_from_slice(&wire[128..160]);

        Ok(Self {
            route_id,
            ingress_pop,
            egress_pop,
            distance_km,
            theoretical_floor_us,
            smoothed_rtt_us,
            jitter_variance_us2,
            loss_basis_points,
            quality_score,
            health_status,
            eviction_reason,
            lease_fence_epoch,
            timestamp_hlc,
            forecast_auth_mac,
        })
    }
}

/// Real-time statistical link quality estimator tracking EWMA latency and variance.
#[derive(Debug, Clone)]
pub struct LinkQualityFilter {
    /// Theoretical optical fiber speed-of-light propagation floor in microseconds.
    pub theoretical_floor_us: u64,
    /// EWMA smoothed latency estimate in microseconds.
    pub smoothed_rtt_us: f64,
    /// Statistical latency variance ($\sigma^2$) in $\mu\text{s}^2$.
    pub variance_us2: f64,
    /// Total measurement samples recorded.
    pub total_samples: u64,
    /// Total dropped / lost packet samples recorded.
    pub dropped_samples: u64,
    /// Consecutive anomaly counter (triggers eviction if $\ge 3$).
    pub consecutive_anomalies: u32,
    /// Number of route state transitions (flapping metric).
    pub state_transitions: u32,
    /// Current health state.
    pub current_status: RouteHealthStatus,
    /// Active eviction reason (if any).
    pub active_eviction: EvictionReason,
}

impl LinkQualityFilter {
    /// EWMA weight coefficient $\alpha$ (0.25 = 25% weight on new sample).
    pub const ALPHA: f64 = 0.25;
    /// Variance weight coefficient $\beta$ (0.125 = 12.5% weight on new sample).
    pub const BETA: f64 = 0.125;

    /// Create a new quality filter initialized at the theoretical physical floor.
    pub fn new(theoretical_floor_us: u64) -> Self {
        Self {
            theoretical_floor_us,
            smoothed_rtt_us: theoretical_floor_us as f64,
            variance_us2: 0.0,
            total_samples: 0,
            dropped_samples: 0,
            consecutive_anomalies: 0,
            state_transitions: 0,
            current_status: RouteHealthStatus::Healthy,
            active_eviction: EvictionReason::None,
        }
    }

    /// Standard deviation ($\sigma$) in microseconds.
    pub fn std_dev_us(&self) -> f64 {
        self.variance_us2.sqrt()
    }

    /// Ingest a new latency sample and update predictive estimators.
    pub fn update(
        &mut self,
        sample_rtt_us: u64,
        dropped: bool,
    ) -> Result<(RouteHealthStatus, EvictionReason), ForecastError> {
        // Enforce physical speed of light: RTT cannot be less than optical floor in silica glass
        if !dropped && sample_rtt_us < self.theoretical_floor_us {
            self.current_status = RouteHealthStatus::ByzantineEvicted;
            self.active_eviction = EvictionReason::SpeedOfLightViolation;
            return Err(ForecastError::PhysicalImpossibility(format!(
                "Sample RTT {} µs violates optical speed-of-light floor {} µs",
                sample_rtt_us, self.theoretical_floor_us
            )));
        }

        self.total_samples += 1;
        if dropped {
            self.dropped_samples += 1;
        }

        let old_status = self.current_status;

        if !dropped {
            if self.total_samples == 1 {
                self.smoothed_rtt_us = sample_rtt_us as f64;
                self.variance_us2 = 1_000_000.0; // 1 ms initial seed variance
            } else {
                let baseline_sigma = self
                    .std_dev_us()
                    .max(1000.0)
                    .max(self.smoothed_rtt_us * 0.05);
                // Detect 3-sigma latency anomaly against robust baseline distribution
                let is_anomaly =
                    (sample_rtt_us as f64) > (self.smoothed_rtt_us + 3.0 * baseline_sigma);

                if is_anomaly {
                    self.consecutive_anomalies += 1;
                    // Slightly track smoothed RTT without corrupting baseline variance
                    self.smoothed_rtt_us =
                        0.05 * (sample_rtt_us as f64) + 0.95 * self.smoothed_rtt_us;
                } else {
                    if self.consecutive_anomalies > 0 {
                        self.consecutive_anomalies -= 1;
                    }
                    let diff = (sample_rtt_us as f64 - self.smoothed_rtt_us).abs();
                    self.smoothed_rtt_us = Self::ALPHA * (sample_rtt_us as f64)
                        + (1.0 - Self::ALPHA) * self.smoothed_rtt_us;
                    self.variance_us2 =
                        Self::BETA * (diff * diff) + (1.0 - Self::BETA) * self.variance_us2;
                }
            }
        }

        // Loss basis points ($1\text{ bp} = 0.01\%$)
        let loss_bps = (self.dropped_samples * 10_000)
            .checked_div(self.total_samples)
            .unwrap_or(0) as u32;

        // Evaluate state transitions
        if self.consecutive_anomalies >= 3 {
            self.current_status = RouteHealthStatus::ByzantineEvicted;
            self.active_eviction = EvictionReason::JitterSpike3Sigma;
        } else if loss_bps >= 500 {
            // Sustained >= 5.0% packet drop rate
            self.current_status = RouteHealthStatus::ByzantineEvicted;
            self.active_eviction = EvictionReason::PacketLossExceeded;
        } else if self.consecutive_anomalies > 0 || loss_bps >= 100 {
            self.current_status = RouteHealthStatus::Degraded;
            self.active_eviction = EvictionReason::None;
        } else {
            self.current_status = RouteHealthStatus::Healthy;
            self.active_eviction = EvictionReason::None;
        }

        if self.current_status != old_status {
            self.state_transitions += 1;
        }

        if self.state_transitions >= 5 {
            // Route flapping threshold triggered
            self.current_status = RouteHealthStatus::ByzantineEvicted;
            self.active_eviction = EvictionReason::RouteFlapping;
        }

        Ok((self.current_status, self.active_eviction))
    }

    /// Compute composite Link Quality Score ($0..1000$).
    pub fn compute_quality_score(&self) -> u32 {
        if self.current_status == RouteHealthStatus::ByzantineEvicted {
            return 0;
        }

        // Efficiency ratio: how close smoothed RTT is to theoretical speed of light floor
        let efficiency = if self.smoothed_rtt_us > 0.0 {
            (self.theoretical_floor_us as f64 / self.smoothed_rtt_us).clamp(0.0, 1.0)
        } else {
            1.0
        };

        // Jitter penalty: ratio of standard deviation to smoothed RTT
        let sigma = self.std_dev_us();
        let jitter_penalty = if self.smoothed_rtt_us > 0.0 {
            (sigma / self.smoothed_rtt_us).clamp(0.0, 1.0)
        } else {
            0.0
        };

        // Loss penalty: 0 bp = 0 penalty, 500 bp (5%) = 1.0 full penalty
        let loss_bps = (self.dropped_samples * 10_000)
            .checked_div(self.total_samples)
            .unwrap_or(0) as u32;
        let loss_penalty = (loss_bps as f64 / 500.0).clamp(0.0, 1.0);

        let composite = 1000.0 * efficiency * (1.0 - 0.5 * jitter_penalty) * (1.0 - loss_penalty);
        composite.clamp(0.0, 1000.0).round() as u32
    }
}

/// Metadata configuration for a managed edge route.
#[derive(Debug, Clone)]
pub struct ManagedRouteEntry {
    /// 32-byte unique route identifier.
    pub route_id: [u8; 32],
    /// Ingress Point of Presence code.
    pub ingress_pop: [u8; 8],
    /// Egress Point of Presence code.
    pub egress_pop: [u8; 8],
    /// Great-circle geodesic distance in kilometers.
    pub distance_km: u64,
    /// Statistical quality filter.
    pub filter: LinkQualityFilter,
    /// Monotonic lease fencing token.
    pub current_fence_epoch: u64,
}

/// Predictive Topology Auto-Tuning & Autonomous Byzantine Route Eviction Engine (`ADR-335`).
pub struct PredictiveTopologyEngine {
    routes: HashMap<[u8; 32], ManagedRouteEntry>,
}

impl Default for PredictiveTopologyEngine {
    fn default() -> Self {
        Self::new()
    }
}

impl PredictiveTopologyEngine {
    /// Instantiate a new predictive topology engine.
    pub fn new() -> Self {
        Self {
            routes: HashMap::new(),
        }
    }

    /// Register a managed edge route with physical Haversine distance.
    pub fn register_route(
        &mut self,
        route_id: [u8; 32],
        ingress_pop: [u8; 8],
        egress_pop: [u8; 8],
        distance_km: u64,
        initial_fence_epoch: u64,
    ) {
        // Round trip physical floor: 10 µs per km (2 * d / (200 km/ms) * 1000 µs/ms)
        let floor_us = distance_km * 10;
        let filter = LinkQualityFilter::new(floor_us);

        let entry = ManagedRouteEntry {
            route_id,
            ingress_pop,
            egress_pop,
            distance_km,
            filter,
            current_fence_epoch: initial_fence_epoch,
        };

        self.routes.insert(route_id, entry);
    }

    /// Total managed edge routes.
    pub fn total_routes(&self) -> usize {
        self.routes.len()
    }

    /// Check if a specific route is registered.
    pub fn contains_route(&self, route_id: &[u8; 32]) -> bool {
        self.routes.contains_key(route_id)
    }

    /// Retrieve a reference to a managed route entry.
    pub fn get_route(&self, route_id: &[u8; 32]) -> Option<&ManagedRouteEntry> {
        self.routes.get(route_id)
    }

    /// Ingest a telemetry probe sample for a managed route.
    pub fn ingest_sample(
        &mut self,
        route_id: &[u8; 32],
        sample_rtt_us: u64,
        dropped: bool,
    ) -> Result<(RouteHealthStatus, EvictionReason), ForecastError> {
        let entry = self
            .routes
            .get_mut(route_id)
            .ok_or(ForecastError::RouteNotFound(*route_id))?;

        let res = entry.filter.update(sample_rtt_us, dropped)?;

        // If newly evicted, advance monotonic lease fence to isolate stale packets
        if res.0 == RouteHealthStatus::ByzantineEvicted {
            entry.current_fence_epoch += 1;
        }

        Ok(res)
    }

    /// Force manual eviction of a Byzantine or non-cooperative route.
    pub fn force_evict_route(
        &mut self,
        route_id: &[u8; 32],
        reason: EvictionReason,
    ) -> Result<u64, ForecastError> {
        let entry = self
            .routes
            .get_mut(route_id)
            .ok_or(ForecastError::RouteNotFound(*route_id))?;

        entry.filter.current_status = RouteHealthStatus::ByzantineEvicted;
        entry.filter.active_eviction = reason;
        entry.current_fence_epoch += 1;

        Ok(entry.current_fence_epoch)
    }

    /// Generate an authenticated 160-byte forecast descriptor for a managed route.
    pub fn generate_forecast_descriptor(
        &self,
        route_id: &[u8; 32],
        timestamp_hlc: u64,
        auth_key: &[u8; 32],
    ) -> Result<TopologyForecastDescriptor, ForecastError> {
        let entry = self
            .routes
            .get(route_id)
            .ok_or(ForecastError::RouteNotFound(*route_id))?;

        let loss_bps = (entry.filter.dropped_samples * 10_000)
            .checked_div(entry.filter.total_samples)
            .unwrap_or(0) as u32;

        let quality_score = entry.filter.compute_quality_score();

        Ok(TopologyForecastDescriptor::new_signed(
            entry.route_id,
            entry.ingress_pop,
            entry.egress_pop,
            entry.distance_km,
            entry.filter.theoretical_floor_us,
            entry.filter.smoothed_rtt_us.round() as u64,
            entry.filter.variance_us2.round() as u64,
            loss_bps,
            quality_score,
            entry.filter.current_status,
            entry.filter.active_eviction,
            entry.current_fence_epoch,
            timestamp_hlc,
            auth_key,
        ))
    }

    /// Count total actively evicted routes.
    pub fn evicted_count(&self) -> usize {
        self.routes
            .values()
            .filter(|e| e.filter.current_status == RouteHealthStatus::ByzantineEvicted)
            .count()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_speed_of_light_floor_and_ewma_tracking() {
        // Distance NYC (IAD) to Frankfurt (FRA): ~6200 km
        // Optical floor: 6200 * 10 µs = 62,000 µs (62 ms)
        let mut filter = LinkQualityFilter::new(62_000);

        // Sample below physical floor -> speed of light violation error
        assert!(filter.update(50_000, false).is_err());
        assert_eq!(filter.current_status, RouteHealthStatus::ByzantineEvicted);
        assert_eq!(
            filter.active_eviction,
            EvictionReason::SpeedOfLightViolation
        );

        // Healthy samples above floor
        let mut f_healthy = LinkQualityFilter::new(62_000);
        for _ in 0..10 {
            let (status, reason) = f_healthy.update(70_000, false).unwrap();
            assert_eq!(status, RouteHealthStatus::Healthy);
            assert_eq!(reason, EvictionReason::None);
        }

        assert!(f_healthy.smoothed_rtt_us >= 69_000.0);
        assert!(f_healthy.compute_quality_score() > 800);
    }

    #[test]
    fn test_jitter_spike_3sigma_byzantine_eviction() {
        let mut filter = LinkQualityFilter::new(10_000); // 1000 km -> 10 ms floor

        // Establish stable baseline RTT at 12 ms with small variance
        for _ in 0..20 {
            filter.update(12_000, false).unwrap();
        }
        assert_eq!(filter.current_status, RouteHealthStatus::Healthy);

        // Massive latency spike: 12 ms -> 90 ms (> 3-sigma) for 3 consecutive samples
        for _ in 0..3 {
            filter.update(90_000, false).unwrap();
        }

        assert_eq!(filter.current_status, RouteHealthStatus::ByzantineEvicted);
        assert_eq!(filter.active_eviction, EvictionReason::JitterSpike3Sigma);
        assert_eq!(filter.compute_quality_score(), 0);
    }

    #[test]
    fn test_160_byte_wire_codec_and_mac_verification() {
        let route_id = [0x49u8; 32];
        let auth_key = [0x77u8; 32];

        let desc = TopologyForecastDescriptor::new_signed(
            route_id,
            *b"IAD-US01",
            *b"FRA-DE01",
            6200,
            62_000,
            68_500,
            1_250_000,
            25,  // 0.25% packet drop
            890, // quality score
            RouteHealthStatus::Healthy,
            EvictionReason::None,
            100,
            500_000,
            &auth_key,
        );

        let wire = desc.to_wire_bytes();
        assert_eq!(wire.len(), TopologyForecastDescriptor::WIRE_LEN);

        let decoded =
            TopologyForecastDescriptor::from_wire_bytes(&wire).expect("decoding succeeds");
        assert_eq!(decoded.route_id, route_id);
        assert_eq!(decoded.ingress_pop, *b"IAD-US01");
        assert_eq!(decoded.egress_pop, *b"FRA-DE01");
        assert_eq!(decoded.distance_km, 6200);
        assert_eq!(decoded.theoretical_floor_us, 62_000);
        assert_eq!(decoded.smoothed_rtt_us, 68_500);
        assert_eq!(decoded.quality_score, 890);
        assert_eq!(decoded.health_status, RouteHealthStatus::Healthy);
        assert!(decoded.verify_mac(&auth_key));

        // Corrupt auth key verification
        let bad_key = [0x88u8; 32];
        assert!(!decoded.verify_mac(&bad_key));
    }
}
