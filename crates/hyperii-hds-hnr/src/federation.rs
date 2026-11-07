#![forbid(unsafe_code)]
//! # `federation` — Multi-Cloud Edge Mesh Federation & Geo-Anycast Routing (Stage 38 / ADR-324)
//!
//! Provides enterprise multi-cloud edge mesh topology, BGP Geo-Anycast route resolution,
//! cross-cloud peering lease fencing, and sub-millisecond automated failover across
//! heterogeneous cloud providers (AWS, GCP, Azure, Cloudflare, Equinix, and On-Premise).

use hyperii_crypto::{blake3_hash, blake3_keyed_hash};
use std::collections::HashMap;
use std::fmt;

/// Cloud infrastructure provider hosting an Edge Point of Presence (PoP).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CloudProvider {
    Aws,
    Gcp,
    Azure,
    Cloudflare,
    Equinix,
    OnPremise,
}

impl CloudProvider {
    /// Canonical human-readable label.
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Aws => "AWS",
            Self::Gcp => "GCP",
            Self::Azure => "Azure",
            Self::Cloudflare => "Cloudflare",
            Self::Equinix => "Equinix",
            Self::OnPremise => "OnPremise",
        }
    }

    /// Relative inter-cloud transit cost factor (1.0 = baseline edge transit).
    pub fn transit_cost_factor(&self) -> f64 {
        match self {
            Self::Cloudflare => 1.0, // Zero egress / edge optimized
            Self::Equinix => 1.1,    // Bare-metal direct interconnect
            Self::Gcp => 1.25,       // Premium tier global backbone
            Self::Aws => 1.30,       // Standard cloud transit
            Self::Azure => 1.30,     // ExpressRoute / WAN transit
            Self::OnPremise => 1.05, // Enterprise private fiber
        }
    }
}

impl fmt::Display for CloudProvider {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.as_str())
    }
}

/// Geographic WGS84 coordinate (latitude, longitude) in degrees.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct GeoCoordinate {
    pub latitude: f64,
    pub longitude: f64,
}

impl GeoCoordinate {
    /// Creates a verified GeoCoordinate checking physical boundaries (-90..=90, -180..=180).
    pub fn new(latitude: f64, longitude: f64) -> Result<Self, FederationError> {
        if !(-90.0..=90.0).contains(&latitude) || latitude.is_nan() {
            return Err(FederationError::InvalidCoordinates(format!(
                "Latitude {} outside physical range [-90.0, 90.0]",
                latitude
            )));
        }
        if !(-180.0..=180.0).contains(&longitude) || longitude.is_nan() {
            return Err(FederationError::InvalidCoordinates(format!(
                "Longitude {} outside physical range [-180.0, 180.0]",
                longitude
            )));
        }
        Ok(Self {
            latitude,
            longitude,
        })
    }

    /// Computes the great-circle distance to another point on Earth using the Haversine formula (in kilometers).
    pub fn distance_km(&self, other: &Self) -> f64 {
        const EARTH_RADIUS_KM: f64 = 6371.0088;

        let d_lat = (other.latitude - self.latitude).to_radians();
        let d_lon = (other.longitude - self.longitude).to_radians();
        let lat1 = self.latitude.to_radians();
        let lat2 = other.latitude.to_radians();

        let sin_half_dlat = (d_lat / 2.0).sin();
        let sin_half_dlon = (d_lon / 2.0).sin();

        let a =
            sin_half_dlat * sin_half_dlat + lat1.cos() * lat2.cos() * sin_half_dlon * sin_half_dlon;
        let c = 2.0 * a.sqrt().atan2((1.0 - a).sqrt());

        EARTH_RADIUS_KM * c
    }

    /// Calculates theoretical optical fiber propagation delay in microseconds (speed in silica glass: ~200 km/ms = 0.2 km/µs).
    pub fn theoretical_fiber_rtt_us(&self, other: &Self) -> u32 {
        let dist = self.distance_km(other);
        // Round trip: 2 * (dist / 200 km/ms) * 1000 µs/ms = dist * 10 µs
        (dist * 10.0).round() as u32
    }
}

/// Point of Presence (PoP) in the multi-cloud federation mesh.
#[derive(Debug, Clone, PartialEq)]
pub struct AnycastPoP {
    /// 8-byte alphanumeric PoP identifier (e.g. `*b"IAD-US01"`, `*b"FRA-DE01"`).
    pub pop_id: [u8; 8],
    /// Autonomous System Number (ASN).
    pub asn: u32,
    /// Hosting Cloud Provider.
    pub provider: CloudProvider,
    /// Cloud Region name (e.g. "us-east-1", "europe-west3").
    pub region: String,
    /// Geographic coordinates.
    pub geo: GeoCoordinate,
    /// Ingress IPv4 address.
    pub ipv4: [u8; 4],
    /// Ingress UDP port.
    pub port: u16,
    /// Whether the PoP is currently accepting edge traffic.
    pub healthy: bool,
    /// Actively measured round-trip time in microseconds.
    pub measured_rtt_us: u32,
    /// Actively measured jitter (RTT variance) in microseconds.
    pub jitter_us: u32,
    /// Capacity load percentage (0 = idle, 100 = saturated).
    pub load_pct: u8,
}

impl AnycastPoP {
    /// Helper to format 8-byte PoP ID as an ASCII string.
    pub fn pop_id_str(&self) -> String {
        String::from_utf8_lossy(&self.pop_id).trim().to_string()
    }
}

/// Category of routing decision made by the federated edge mesh router.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RouteType {
    /// Primary direct Anycast route within the lowest latency region.
    DirectAnycast,
    /// Automatic cross-cloud failover due to primary provider degradation or outage.
    CrossCloudFailover,
    /// Traffic spillover triggered by high utilization (>85%) on the primary PoP.
    CapacitySpillover,
}

/// Concrete routing decision returned by the Anycast mesh router.
#[derive(Debug, Clone, PartialEq)]
pub struct AnycastRouteDecision {
    /// Primary steered Point of Presence.
    pub primary_pop: AnycastPoP,
    /// Designated cross-cloud secondary failover PoP (if available).
    pub failover_pop: Option<AnycastPoP>,
    /// Client origin geographic coordinates.
    pub client_geo: GeoCoordinate,
    /// Great-circle distance to primary PoP in kilometers.
    pub distance_km: f64,
    /// Computed composite routing cost metric (lower is better).
    pub composite_metric: f64,
    /// Nature of this routing resolution.
    pub route_type: RouteType,
}

/// Cryptographically signed cross-cloud federation peering lease (`ADR-324`).
///
/// Ensures inter-cloud peering links are cryptographically attested and epoch-fenced
/// to prevent unauthorized BGP prefix injection or route hijacking.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FederationPeeringLease {
    /// Unique 16-byte lease identifier.
    pub lease_id: [u8; 16],
    /// Source cloud provider.
    pub source_provider: CloudProvider,
    /// Target cloud provider.
    pub target_provider: CloudProvider,
    /// Source PoP ID.
    pub source_pop: [u8; 8],
    /// Target PoP ID.
    pub target_pop: [u8; 8],
    /// Provisioned bandwidth capacity in Megabits per second (Mbps).
    pub bandwidth_mbps: u32,
    /// Monotonically increasing lease epoch counter.
    pub epoch: u64,
    /// Expiry UNIX timestamp in seconds.
    pub expiry_timestamp_s: u64,
    /// Keyed BLAKE3 cryptographic MAC signature over lease fields.
    pub signature: [u8; 32],
}

impl FederationPeeringLease {
    /// Generates the deterministic wire preimage for the lease signature.
    pub fn compute_preimage(
        lease_id: &[u8; 16],
        source_pop: &[u8; 8],
        target_pop: &[u8; 8],
        bandwidth_mbps: u32,
        epoch: u64,
        expiry_timestamp_s: u64,
    ) -> Vec<u8> {
        let mut buf = Vec::with_capacity(64);
        buf.extend_from_slice(b"HYPERII_PEERING_LEASE_V3\0");
        buf.extend_from_slice(lease_id);
        buf.extend_from_slice(source_pop);
        buf.extend_from_slice(target_pop);
        buf.extend_from_slice(&bandwidth_mbps.to_le_bytes());
        buf.extend_from_slice(&epoch.to_le_bytes());
        buf.extend_from_slice(&expiry_timestamp_s.to_le_bytes());
        buf
    }

    /// Verifies the cryptographic integrity and temporal validity of the lease.
    pub fn verify(
        &self,
        current_time_s: u64,
        min_acceptable_epoch: u64,
        master_auth_key: &[u8; 32],
    ) -> Result<(), FederationError> {
        if self.expiry_timestamp_s <= current_time_s {
            return Err(FederationError::LeaseExpired(format!(
                "Peering lease expired at {}, current time is {}",
                self.expiry_timestamp_s, current_time_s
            )));
        }
        if self.epoch < min_acceptable_epoch {
            return Err(FederationError::LeaseEpochStale(format!(
                "Lease epoch {} is behind current threshold {}",
                self.epoch, min_acceptable_epoch
            )));
        }
        let preimage = Self::compute_preimage(
            &self.lease_id,
            &self.source_pop,
            &self.target_pop,
            self.bandwidth_mbps,
            self.epoch,
            self.expiry_timestamp_s,
        );
        let expected_sig = blake3_keyed_hash(master_auth_key, &preimage);
        if expected_sig != self.signature {
            return Err(FederationError::InvalidLeaseSignature);
        }
        Ok(())
    }
}

/// Telemetry metrics for the Federated Edge Mesh.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MeshTelemetrySnapshot {
    pub total_registered_pops: usize,
    pub active_healthy_pops: usize,
    pub total_routing_decisions: u64,
    pub failover_events_triggered: u64,
    pub spillover_events_triggered: u64,
    pub active_peering_leases: usize,
    pub multi_cloud_coverage_count: usize,
}

/// Errors originating from federation mesh and anycast operations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FederationError {
    InvalidCoordinates(String),
    PoPNotFound(String),
    NoHealthyPoPAvailable,
    LeaseExpired(String),
    LeaseEpochStale(String),
    InvalidLeaseSignature,
    DuplicatePoPId(String),
}

impl fmt::Display for FederationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidCoordinates(msg) => write!(f, "Invalid coordinates: {}", msg),
            Self::PoPNotFound(msg) => write!(f, "PoP not found: {}", msg),
            Self::NoHealthyPoPAvailable => write!(f, "No healthy anycast PoP available in mesh"),
            Self::LeaseExpired(msg) => write!(f, "Peering lease expired: {}", msg),
            Self::LeaseEpochStale(msg) => write!(f, "Peering lease epoch stale: {}", msg),
            Self::InvalidLeaseSignature => {
                write!(f, "Cryptographic lease signature verification failed")
            }
            Self::DuplicatePoPId(msg) => write!(f, "PoP ID already registered: {}", msg),
        }
    }
}

impl std::error::Error for FederationError {}

/// The Federated Multi-Cloud Edge Mesh and Geo-Anycast Router.
///
/// Thread-safe, deterministic, `#![forbid(unsafe_code)]` engine coordinating
/// edge PoPs across cloud boundaries.
#[derive(Debug, Clone)]
pub struct FederatedEdgeMesh {
    /// Human-readable mesh federation name (e.g., "hyperii-global-mesh-1").
    pub federation_name: String,
    /// 32-byte cryptographic master authentication key for signing peering leases.
    master_auth_key: [u8; 32],
    /// Registry of all known PoPs keyed by 8-byte PoP ID.
    pops: HashMap<[u8; 8], AnycastPoP>,
    /// Active authenticated cross-cloud peering leases keyed by 16-byte lease ID.
    peering_leases: HashMap<[u8; 16], FederationPeeringLease>,
    /// Minimum monotonic epoch counter for peering leases.
    current_min_epoch: u64,
    /// Internal telemetry counters.
    total_routing_decisions: u64,
    failover_events_triggered: u64,
    spillover_events_triggered: u64,
}

impl FederatedEdgeMesh {
    /// Initializes a new Federated Edge Mesh.
    pub fn new(federation_name: impl Into<String>, master_auth_key: [u8; 32]) -> Self {
        Self {
            federation_name: federation_name.into(),
            master_auth_key,
            pops: HashMap::new(),
            peering_leases: HashMap::new(),
            current_min_epoch: 1,
            total_routing_decisions: 0,
            failover_events_triggered: 0,
            spillover_events_triggered: 0,
        }
    }

    /// Returns the current minimum acceptable lease epoch.
    pub fn current_min_epoch(&self) -> u64 {
        self.current_min_epoch
    }

    /// Advances the minimum acceptable lease epoch counter monotonically.
    pub fn advance_epoch(&mut self, next_epoch: u64) {
        if next_epoch > self.current_min_epoch {
            self.current_min_epoch = next_epoch;
        }
    }

    /// Prunes expired or stale-epoch peering leases from the active registry.
    pub fn prune_stale_leases(&mut self, current_time_s: u64) -> usize {
        let min_epoch = self.current_min_epoch;
        let auth_key = self.master_auth_key;
        let before_count = self.peering_leases.len();
        self.peering_leases
            .retain(|_, lease| lease.verify(current_time_s, min_epoch, &auth_key).is_ok());
        before_count.saturating_sub(self.peering_leases.len())
    }

    /// Registers a new Point of Presence in the multi-cloud edge mesh.
    pub fn register_pop(&mut self, pop: AnycastPoP) -> Result<(), FederationError> {
        if self.pops.contains_key(&pop.pop_id) {
            return Err(FederationError::DuplicatePoPId(pop.pop_id_str()));
        }
        self.pops.insert(pop.pop_id, pop);
        Ok(())
    }

    /// Updates the real-time operational health, measured RTT, and jitter of an edge PoP.
    pub fn update_pop_health(
        &mut self,
        pop_id: &[u8; 8],
        healthy: bool,
        measured_rtt_us: u32,
        jitter_us: u32,
        load_pct: u8,
    ) -> Result<(), FederationError> {
        let pop = self.pops.get_mut(pop_id).ok_or_else(|| {
            FederationError::PoPNotFound(String::from_utf8_lossy(pop_id).to_string())
        })?;
        pop.healthy = healthy;
        pop.measured_rtt_us = measured_rtt_us;
        pop.jitter_us = jitter_us;
        pop.load_pct = load_pct.min(100);
        Ok(())
    }

    /// Establishes and cryptographically signs a cross-cloud peering lease (`ADR-324`).
    pub fn create_peering_lease(
        &mut self,
        source_pop_id: [u8; 8],
        target_pop_id: [u8; 8],
        bandwidth_mbps: u32,
        epoch: u64,
        expiry_timestamp_s: u64,
    ) -> Result<FederationPeeringLease, FederationError> {
        let src = self.pops.get(&source_pop_id).ok_or_else(|| {
            FederationError::PoPNotFound(String::from_utf8_lossy(&source_pop_id).to_string())
        })?;
        let dst = self.pops.get(&target_pop_id).ok_or_else(|| {
            FederationError::PoPNotFound(String::from_utf8_lossy(&target_pop_id).to_string())
        })?;

        let mut lease_id = [0u8; 16];
        let seed = [
            &source_pop_id[..],
            &target_pop_id[..],
            &epoch.to_le_bytes()[..],
            &expiry_timestamp_s.to_le_bytes()[..],
        ]
        .concat();
        let digest = blake3_hash(&seed);
        lease_id.copy_from_slice(&digest[..16]);

        let preimage = FederationPeeringLease::compute_preimage(
            &lease_id,
            &source_pop_id,
            &target_pop_id,
            bandwidth_mbps,
            epoch,
            expiry_timestamp_s,
        );
        let signature = blake3_keyed_hash(&self.master_auth_key, &preimage);

        let lease = FederationPeeringLease {
            lease_id,
            source_provider: src.provider,
            target_provider: dst.provider,
            source_pop: source_pop_id,
            target_pop: target_pop_id,
            bandwidth_mbps,
            epoch,
            expiry_timestamp_s,
            signature,
        };

        self.peering_leases.insert(lease_id, lease.clone());
        Ok(lease)
    }

    /// Resolves the optimal Anycast route for a client at `client_geo`.
    ///
    /// Computes latency-optimized routing across physical distance, measured latency,
    /// provider transit tier, and handles automated capacity spillover and cross-cloud failover:
    pub fn resolve_anycast_route(
        &mut self,
        client_geo: &GeoCoordinate,
    ) -> Result<AnycastRouteDecision, FederationError> {
        self.total_routing_decisions += 1;

        if self.pops.is_empty() {
            return Err(FederationError::NoHealthyPoPAvailable);
        }

        // 1. Identify the absolute geographically closest PoP in the registry (healthy or offline)
        let absolute_closest_pop = self
            .pops
            .values()
            .min_by(|a, b| {
                let d1 = client_geo.distance_km(&a.geo);
                let d2 = client_geo.distance_km(&b.geo);
                d1.partial_cmp(&d2).unwrap_or(std::cmp::Ordering::Equal)
            })
            .cloned();

        // 2. Collect healthy candidate PoPs with their baseline routing cost
        let mut candidates: Vec<(f64, AnycastPoP, f64)> = Vec::new();

        for pop in self.pops.values() {
            if !pop.healthy {
                continue;
            }
            let dist_km = client_geo.distance_km(&pop.geo);
            let cost = (dist_km * 0.1)
                + (pop.measured_rtt_us as f64 * 0.001)
                + (pop.jitter_us as f64 * 0.005) * pop.provider.transit_cost_factor();

            candidates.push((cost, pop.clone(), dist_km));
        }

        if candidates.is_empty() {
            return Err(FederationError::NoHealthyPoPAvailable);
        }

        // Sort candidates ascending by baseline cost
        candidates.sort_by(|a, b| a.0.partial_cmp(&b.0).unwrap_or(std::cmp::Ordering::Equal));

        let (best_cost, best_pop, best_dist) = candidates[0].clone();

        // 3. Determine RouteType and Primary PoP (checking Capacity Spillover & CrossCloud Failover)
        let (primary_pop, route_type, cost_val, dist_val) =
            if best_pop.load_pct > 85 && candidates.len() > 1 {
                self.spillover_events_triggered += 1;
                let (alt_cost, alt_pop, alt_dist) = candidates[1].clone();
                (alt_pop, RouteType::CapacitySpillover, alt_cost, alt_dist)
            } else if let Some(ref abs_closest) = absolute_closest_pop {
                if !abs_closest.healthy && abs_closest.provider != best_pop.provider {
                    (
                        best_pop.clone(),
                        RouteType::CrossCloudFailover,
                        best_cost,
                        best_dist,
                    )
                } else {
                    (
                        best_pop.clone(),
                        RouteType::DirectAnycast,
                        best_cost,
                        best_dist,
                    )
                }
            } else {
                (
                    best_pop.clone(),
                    RouteType::DirectAnycast,
                    best_cost,
                    best_dist,
                )
            };

        // 4. Find secondary cross-cloud failover PoP from a different provider if available
        let failover_pop = candidates
            .iter()
            .find(|(_, p, _)| p.provider != primary_pop.provider)
            .map(|(_, p, _)| p.clone())
            .or_else(|| {
                candidates
                    .iter()
                    .find(|(_, p, _)| p.pop_id != primary_pop.pop_id)
                    .map(|(_, p, _)| p.clone())
            });

        Ok(AnycastRouteDecision {
            primary_pop,
            failover_pop,
            client_geo: *client_geo,
            distance_km: dist_val,
            composite_metric: cost_val,
            route_type,
        })
    }

    /// Simulates a cloud provider region-wide outage or fiber cut.
    ///
    /// Automatically marks all PoPs belonging to `provider` as offline (`healthy = false`)
    /// and records a failover trigger event.
    pub fn simulate_cloud_provider_outage(&mut self, provider: CloudProvider) -> usize {
        let mut count = 0;
        for pop in self.pops.values_mut() {
            if pop.provider == provider && pop.healthy {
                pop.healthy = false;
                count += 1;
            }
        }
        if count > 0 {
            self.failover_events_triggered += 1;
        }
        count
    }

    /// Restores all PoPs for a cloud provider.
    pub fn restore_cloud_provider(&mut self, provider: CloudProvider) -> usize {
        let mut count = 0;
        for pop in self.pops.values_mut() {
            if pop.provider == provider && !pop.healthy {
                pop.healthy = true;
                count += 1;
            }
        }
        count
    }

    /// Generates a signed cryptographic attestation root of the entire multi-cloud federation state.
    pub fn attest_state_root(&self) -> [u8; 32] {
        let mut sorted_keys: Vec<[u8; 8]> = self.pops.keys().cloned().collect();
        sorted_keys.sort();

        let mut transcript = Vec::new();
        transcript.extend_from_slice(b"HYPERII_FEDERATION_STATE_V3\0");
        transcript.extend_from_slice(self.federation_name.as_bytes());

        for key in sorted_keys {
            if let Some(pop) = self.pops.get(&key) {
                transcript.extend_from_slice(&pop.pop_id);
                transcript.push(if pop.healthy { 1 } else { 0 });
                transcript.push(pop.load_pct);
                transcript.extend_from_slice(&pop.measured_rtt_us.to_le_bytes());
            }
        }

        blake3_keyed_hash(&self.master_auth_key, &transcript)
    }

    /// Returns a telemetry snapshot of the mesh.
    pub fn telemetry(&self) -> MeshTelemetrySnapshot {
        let active_healthy = self.pops.values().filter(|p| p.healthy).count();
        let mut providers = std::collections::HashSet::new();
        for pop in self.pops.values() {
            providers.insert(pop.provider);
        }

        MeshTelemetrySnapshot {
            total_registered_pops: self.pops.len(),
            active_healthy_pops: active_healthy,
            total_routing_decisions: self.total_routing_decisions,
            failover_events_triggered: self.failover_events_triggered,
            spillover_events_triggered: self.spillover_events_triggered,
            active_peering_leases: self.peering_leases.len(),
            multi_cloud_coverage_count: providers.len(),
        }
    }
}

// ============================================================================
// UNIT TESTS (Stage 38 Normative Invariants)
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_geo_coordinate_haversine_distance() {
        // New York (JFK): 40.6413 N, 73.7781 W (-73.7781)
        let jfk = GeoCoordinate::new(40.6413, -73.7781).unwrap();
        // London (LHR): 51.4700 N, 0.4543 W (-0.4543)
        let lhr = GeoCoordinate::new(51.4700, -0.4543).unwrap();

        let dist = jfk.distance_km(&lhr);
        // Distance is ~5550 km
        assert!(
            (dist - 5550.0).abs() < 100.0,
            "JFK to LHR distance should be ~5550 km, got {}",
            dist
        );

        let fiber_rtt = jfk.theoretical_fiber_rtt_us(&lhr);
        assert!(
            fiber_rtt > 50_000 && fiber_rtt < 60_000,
            "Theoretical fiber RTT ~55 ms, got {} µs",
            fiber_rtt
        );
    }

    #[test]
    fn test_federation_peering_lease_verification_and_epoch_fencing() {
        let master_key = [0x42u8; 32];
        let mut mesh = FederatedEdgeMesh::new("test-federation", master_key);

        let pop_aws = AnycastPoP {
            pop_id: *b"IAD-US01",
            asn: 16509,
            provider: CloudProvider::Aws,
            region: "us-east-1".to_string(),
            geo: GeoCoordinate::new(39.0438, -77.4874).unwrap(), // Ashburn, VA
            ipv4: [52, 0, 0, 1],
            port: 8080,
            healthy: true,
            measured_rtt_us: 15_000,
            jitter_us: 500,
            load_pct: 30,
        };
        let pop_gcp = AnycastPoP {
            pop_id: *b"IAD-US02",
            asn: 15169,
            provider: CloudProvider::Gcp,
            region: "us-east4".to_string(),
            geo: GeoCoordinate::new(39.0438, -77.4874).unwrap(), // Ashburn, VA
            ipv4: [34, 0, 0, 1],
            port: 8080,
            healthy: true,
            measured_rtt_us: 16_000,
            jitter_us: 600,
            load_pct: 25,
        };

        mesh.register_pop(pop_aws).unwrap();
        mesh.register_pop(pop_gcp).unwrap();

        // 1. Valid lease
        let lease = mesh
            .create_peering_lease(*b"IAD-US01", *b"IAD-US02", 10_000, 10, 2000)
            .expect("Create lease");
        assert!(lease.verify(1000, 5, &master_key).is_ok());

        // 2. Expired lease rejected
        let exp_err = lease.verify(3000, 5, &master_key);
        assert!(matches!(exp_err, Err(FederationError::LeaseExpired(_))));

        // 3. Stale epoch rejected
        let epoch_err = lease.verify(1000, 15, &master_key);
        assert!(matches!(
            epoch_err,
            Err(FederationError::LeaseEpochStale(_))
        ));

        // 4. Corrupted signature rejected
        let mut bad_lease = lease.clone();
        bad_lease.signature[0] ^= 0xFF;
        let sig_err = bad_lease.verify(1000, 5, &master_key);
        assert_eq!(sig_err, Err(FederationError::InvalidLeaseSignature));
    }

    #[test]
    fn test_anycast_routing_with_cloud_failover_and_spillover() {
        let master_key = [0x99u8; 32];
        let mut mesh = FederatedEdgeMesh::new("global-edge-mesh", master_key);

        // Client in New York City (40.7128, -74.0060)
        let nyc_client = GeoCoordinate::new(40.7128, -74.0060).unwrap();

        // PoP 1: AWS US-East (Ashburn, VA: ~350 km away)
        mesh.register_pop(AnycastPoP {
            pop_id: *b"IAD-AWS1",
            asn: 16509,
            provider: CloudProvider::Aws,
            region: "us-east-1".to_string(),
            geo: GeoCoordinate::new(39.0438, -77.4874).unwrap(),
            ipv4: [52, 1, 1, 1],
            port: 8080,
            healthy: true,
            measured_rtt_us: 10_000,
            jitter_us: 400,
            load_pct: 40,
        })
        .unwrap();

        // PoP 2: Cloudflare Edge (Newark, NJ: ~20 km away)
        mesh.register_pop(AnycastPoP {
            pop_id: *b"EWR-CF01",
            asn: 13335,
            provider: CloudProvider::Cloudflare,
            region: "ewr".to_string(),
            geo: GeoCoordinate::new(40.7357, -74.1724).unwrap(),
            ipv4: [104, 16, 1, 1],
            port: 8080,
            healthy: true,
            measured_rtt_us: 2_000,
            jitter_us: 100,
            load_pct: 35,
        })
        .unwrap();

        // PoP 3: GCP Europe (Frankfurt: ~6200 km away)
        mesh.register_pop(AnycastPoP {
            pop_id: *b"FRA-GCP1",
            asn: 15169,
            provider: CloudProvider::Gcp,
            region: "europe-west3".to_string(),
            geo: GeoCoordinate::new(50.1109, 8.6821).unwrap(),
            ipv4: [34, 1, 1, 1],
            port: 8080,
            healthy: true,
            measured_rtt_us: 85_000,
            jitter_us: 1200,
            load_pct: 20,
        })
        .unwrap();

        // Step 1: Normal Anycast route resolution should select Cloudflare Newark (lowest cost & distance)
        let route1 = mesh
            .resolve_anycast_route(&nyc_client)
            .expect("Resolve route");
        assert_eq!(route1.primary_pop.pop_id, *b"EWR-CF01");
        assert_eq!(route1.route_type, RouteType::DirectAnycast);
        assert!(route1.failover_pop.is_some());
        // Failover should pick AWS US-East (next best from different provider)
        assert_eq!(route1.failover_pop.unwrap().pop_id, *b"IAD-AWS1");

        // Step 2: Simulate Cloudflare outage -> Immediate zero-packet-loss failover to AWS US-East
        let dropped = mesh.simulate_cloud_provider_outage(CloudProvider::Cloudflare);
        assert_eq!(dropped, 1);

        let route2 = mesh
            .resolve_anycast_route(&nyc_client)
            .expect("Resolve after outage");
        assert_eq!(route2.primary_pop.pop_id, *b"IAD-AWS1");
        assert_eq!(route2.primary_pop.provider, CloudProvider::Aws);
        assert_eq!(route2.route_type, RouteType::CrossCloudFailover);

        // Step 3: Capacity Spillover test
        // Restore Cloudflare, but set its load to 95%
        mesh.restore_cloud_provider(CloudProvider::Cloudflare);
        mesh.update_pop_health(b"EWR-CF01", true, 2_000, 100, 95)
            .unwrap();

        let route3 = mesh
            .resolve_anycast_route(&nyc_client)
            .expect("Spillover route");
        assert_eq!(route3.route_type, RouteType::CapacitySpillover);
        assert_eq!(route3.primary_pop.pop_id, *b"IAD-AWS1"); // Spilled over to AWS!

        let snap = mesh.telemetry();
        assert_eq!(snap.total_registered_pops, 3);
        assert_eq!(snap.active_healthy_pops, 3);
        assert!(snap.total_routing_decisions >= 3);
        assert_eq!(snap.failover_events_triggered, 1);
        assert_eq!(snap.spillover_events_triggered, 1);

        // Step 4: Signed State Root verification
        let root = mesh.attest_state_root();
        assert_ne!(root, [0u8; 32]);
    }
}
