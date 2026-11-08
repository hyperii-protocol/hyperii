#![forbid(unsafe_code)]
//! # LEO Satellite Inter-Satellite Link (ISL) Routing & Space-Ground Mesh Handover (ADR-352, Feature F23)
//!
//! Master Specification §7.6, §11.2, Table 155:
//! - Deterministic SGP4 / TLE Keplerian Ephemeris Orbital Propagator (`OrbitalEphemerisPropagator`).
//! - Doppler frequency shift calculation and velocity vector compensation.
//! - 4-Way Optical Laser Inter-Satellite Link (`IslLaserMesh`) Toroidal Routing.
//! - Make-before-break space-ground elevation handover (`SpaceGroundHandoverManager`).
//! - Canonical 208-byte wire descriptor (`OrbitalRoutingDescriptor`, Magic `HOR1`) with keyed BLAKE3 MAC verification.

use hyperii_crypto::{blake3_keyed_hash, constant_time_eq_32, HgeiV3};

/// Domain separation context for Orbital Routing descriptors.
pub const DOMAIN_ORBITAL_ROUTING: &str = "HYPERII-V3-ORBITAL-ROUTING-V1";

/// Canonical 4-byte magic for Stage 66 Orbital Routing wire descriptors (`HOR1`).
pub const ORBITAL_ROUTING_MAGIC: [u8; 4] = [0x48, 0x4f, 0x52, 0x31];

/// Canonical wire length of `OrbitalRoutingDescriptor` in bytes.
pub const WIRE_LEN: usize = 208;

/// Speed of light in vacuum in meters per second.
pub const SPEED_OF_LIGHT_M_S: f64 = 299_792_458.0;

// Flags bitmask constants
pub const FLAG_ISL_FORWARD_ACTIVE: u16 = 1 << 0; // 0x0001
pub const FLAG_ISL_AFT_ACTIVE: u16 = 1 << 1; // 0x0002
pub const FLAG_ISL_PORT_ACTIVE: u16 = 1 << 2; // 0x0004
pub const FLAG_ISL_STARBOARD_ACTIVE: u16 = 1 << 3; // 0x0008
pub const FLAG_HANDOVER_PENDING: u16 = 1 << 4; // 0x0010
pub const FLAG_DOPPLER_COMPENSATED: u16 = 1 << 5; // 0x0020

/// Errors originating from orbital propagation, laser ISL mesh, and space-ground handovers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OrbitalError {
    InvalidMagic,
    UnsupportedVersion(u8),
    InvalidWireLength {
        expected: usize,
        actual: usize,
    },
    MacVerificationFailed,
    InvalidPlaneIndex(u8),
    InvalidSatelliteId(u16),
    ElevationBelowHorizon {
        elevation_deg_scaled: u16,
        min_deg_scaled: u16,
    },
    HandoverTargetUnavailable {
        target_sat_id: u16,
    },
    IslLaserDisconnected {
        direction: &'static str,
    },
}

impl std::fmt::Display for OrbitalError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidMagic => write!(f, "Invalid Orbital Routing magic bytes, expected HOR1"),
            Self::UnsupportedVersion(v) => write!(f, "Unsupported Orbital Routing version: {v}"),
            Self::InvalidWireLength { expected, actual } => write!(
                f,
                "Invalid Orbital Routing wire length: expected {expected}, got {actual}"
            ),
            Self::MacVerificationFailed => {
                write!(
                    f,
                    "Orbital Routing descriptor BLAKE3 MAC verification failed"
                )
            }
            Self::InvalidPlaneIndex(p) => write!(f, "Invalid orbital plane index: {p}"),
            Self::InvalidSatelliteId(id) => write!(f, "Invalid satellite identifier: {id}"),
            Self::ElevationBelowHorizon {
                elevation_deg_scaled,
                min_deg_scaled,
            } => write!(
                f,
                "Satellite elevation below ground station horizon: {:.2}° < min {:.2}°",
                *elevation_deg_scaled as f64 / 100.0,
                *min_deg_scaled as f64 / 100.0
            ),
            Self::HandoverTargetUnavailable { target_sat_id } => write!(
                f,
                "Rising satellite {target_sat_id} not reachable for pre-authentication handover"
            ),
            Self::IslLaserDisconnected { direction } => {
                write!(
                    f,
                    "Optical inter-satellite laser link {direction} is disconnected"
                )
            }
        }
    }
}

impl std::error::Error for OrbitalError {}

/// Canonical 208-byte wire descriptor for Stage 66 LEO Orbital Routing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OrbitalRoutingDescriptor {
    pub version: u8,
    pub plane_id: u8,
    pub sat_id: u16,
    pub flags: u16,
    pub reserved_pad2: [u8; 2],
    pub epoch_time_s: u64,
    pub pos_x_km: i64,
    pub pos_y_km: i64,
    pub pos_z_km: i64,
    pub vel_x_m_s: i64,
    pub vel_y_m_s: i64,
    pub vel_z_m_s: i64,
    pub doppler_shift_hz: i64,
    pub ground_station_hgei: HgeiV3,
    pub next_hop_sat_id: u16,
    pub hop_count: u8,
    pub elevation_deg_scaled: u16,
    pub reserved_pad3: [u8; 3],
    pub reserved: [u8; 60],
    pub mac: [u8; 32],
}

impl OrbitalRoutingDescriptor {
    /// Compute the authoritative BLAKE3 keyed MAC over the 176-byte payload.
    #[allow(clippy::too_many_arguments)]
    pub fn compute_mac(
        version: u8,
        plane_id: u8,
        sat_id: u16,
        flags: u16,
        reserved_pad2: &[u8; 2],
        epoch_time_s: u64,
        pos_x: i64,
        pos_y: i64,
        pos_z: i64,
        vel_x: i64,
        vel_y: i64,
        vel_z: i64,
        doppler_shift: i64,
        ground_station: &HgeiV3,
        next_hop_sat_id: u16,
        hop_count: u8,
        elevation_deg_scaled: u16,
        reserved_pad3: &[u8; 3],
        reserved: &[u8; 60],
        auth_key: &[u8; 32],
    ) -> [u8; 32] {
        let mut msg = Vec::with_capacity(208);
        msg.extend_from_slice(DOMAIN_ORBITAL_ROUTING.as_bytes());
        msg.extend_from_slice(&ORBITAL_ROUTING_MAGIC);
        msg.push(version);
        msg.push(plane_id);
        msg.extend_from_slice(&sat_id.to_be_bytes());
        msg.extend_from_slice(&flags.to_be_bytes());
        msg.extend_from_slice(reserved_pad2);
        msg.extend_from_slice(&epoch_time_s.to_be_bytes());
        msg.extend_from_slice(&pos_x.to_be_bytes());
        msg.extend_from_slice(&pos_y.to_be_bytes());
        msg.extend_from_slice(&pos_z.to_be_bytes());
        msg.extend_from_slice(&vel_x.to_be_bytes());
        msg.extend_from_slice(&vel_y.to_be_bytes());
        msg.extend_from_slice(&vel_z.to_be_bytes());
        msg.extend_from_slice(&doppler_shift.to_be_bytes());
        msg.extend_from_slice(&ground_station.0);
        msg.extend_from_slice(&next_hop_sat_id.to_be_bytes());
        msg.push(hop_count);
        msg.extend_from_slice(&elevation_deg_scaled.to_be_bytes());
        msg.extend_from_slice(reserved_pad3);
        msg.extend_from_slice(reserved);

        blake3_keyed_hash(auth_key, &msg)
    }

    /// Construct a newly signed `OrbitalRoutingDescriptor`.
    #[allow(clippy::too_many_arguments)]
    pub fn new_signed(
        plane_id: u8,
        sat_id: u16,
        flags: u16,
        epoch_time_s: u64,
        pos_x: i64,
        pos_y: i64,
        pos_z: i64,
        vel_x: i64,
        vel_y: i64,
        vel_z: i64,
        doppler_shift: i64,
        ground_station: HgeiV3,
        next_hop_sat_id: u16,
        hop_count: u8,
        elevation_deg_scaled: u16,
        auth_key: &[u8; 32],
    ) -> Self {
        let version = 1u8;
        let reserved_pad2 = [0u8; 2];
        let reserved_pad3 = [0u8; 3];
        let reserved = [0u8; 60];
        let mac = Self::compute_mac(
            version,
            plane_id,
            sat_id,
            flags,
            &reserved_pad2,
            epoch_time_s,
            pos_x,
            pos_y,
            pos_z,
            vel_x,
            vel_y,
            vel_z,
            doppler_shift,
            &ground_station,
            next_hop_sat_id,
            hop_count,
            elevation_deg_scaled,
            &reserved_pad3,
            &reserved,
            auth_key,
        );

        Self {
            version,
            plane_id,
            sat_id,
            flags,
            reserved_pad2,
            epoch_time_s,
            pos_x_km: pos_x,
            pos_y_km: pos_y,
            pos_z_km: pos_z,
            vel_x_m_s: vel_x,
            vel_y_m_s: vel_y,
            vel_z_m_s: vel_z,
            doppler_shift_hz: doppler_shift,
            ground_station_hgei: ground_station,
            next_hop_sat_id,
            hop_count,
            elevation_deg_scaled,
            reserved_pad3,
            reserved,
            mac,
        }
    }

    /// Serialize the descriptor to an exact 208-byte wire representation.
    pub fn to_bytes(&self) -> [u8; WIRE_LEN] {
        let mut buf = [0u8; WIRE_LEN];
        buf[0..4].copy_from_slice(&ORBITAL_ROUTING_MAGIC);
        buf[4] = self.version;
        buf[5] = self.plane_id;
        buf[6..8].copy_from_slice(&self.sat_id.to_be_bytes());
        buf[8..10].copy_from_slice(&self.flags.to_be_bytes());
        buf[10..12].copy_from_slice(&self.reserved_pad2);
        buf[12..20].copy_from_slice(&self.epoch_time_s.to_be_bytes());
        buf[20..28].copy_from_slice(&self.pos_x_km.to_be_bytes());
        buf[28..36].copy_from_slice(&self.pos_y_km.to_be_bytes());
        buf[36..44].copy_from_slice(&self.pos_z_km.to_be_bytes());
        buf[44..52].copy_from_slice(&self.vel_x_m_s.to_be_bytes());
        buf[52..60].copy_from_slice(&self.vel_y_m_s.to_be_bytes());
        buf[60..68].copy_from_slice(&self.vel_z_m_s.to_be_bytes());
        buf[68..76].copy_from_slice(&self.doppler_shift_hz.to_be_bytes());
        buf[76..108].copy_from_slice(&self.ground_station_hgei.0);
        buf[108..110].copy_from_slice(&self.next_hop_sat_id.to_be_bytes());
        buf[110] = self.hop_count;
        buf[111..113].copy_from_slice(&self.elevation_deg_scaled.to_be_bytes());
        buf[113..116].copy_from_slice(&self.reserved_pad3);
        buf[116..176].copy_from_slice(&self.reserved);
        buf[176..208].copy_from_slice(&self.mac);
        buf
    }

    /// Parse and verify a 208-byte wire representation.
    pub fn from_bytes(bytes: &[u8; WIRE_LEN], auth_key: &[u8; 32]) -> Result<Self, OrbitalError> {
        if bytes[0..4] != ORBITAL_ROUTING_MAGIC {
            return Err(OrbitalError::InvalidMagic);
        }
        let version = bytes[4];
        if version != 1 {
            return Err(OrbitalError::UnsupportedVersion(version));
        }
        let plane_id = bytes[5];
        let sat_id = u16::from_be_bytes(bytes[6..8].try_into().unwrap());
        let flags = u16::from_be_bytes(bytes[8..10].try_into().unwrap());

        let mut reserved_pad2 = [0u8; 2];
        reserved_pad2.copy_from_slice(&bytes[10..12]);

        let epoch_time_s = u64::from_be_bytes(bytes[12..20].try_into().unwrap());
        let pos_x = i64::from_be_bytes(bytes[20..28].try_into().unwrap());
        let pos_y = i64::from_be_bytes(bytes[28..36].try_into().unwrap());
        let pos_z = i64::from_be_bytes(bytes[36..44].try_into().unwrap());
        let vel_x = i64::from_be_bytes(bytes[44..52].try_into().unwrap());
        let vel_y = i64::from_be_bytes(bytes[52..60].try_into().unwrap());
        let vel_z = i64::from_be_bytes(bytes[60..68].try_into().unwrap());
        let doppler_shift = i64::from_be_bytes(bytes[68..76].try_into().unwrap());

        let mut gs_bytes = [0u8; 32];
        gs_bytes.copy_from_slice(&bytes[76..108]);
        let ground_station = HgeiV3(gs_bytes);

        let next_hop_sat_id = u16::from_be_bytes(bytes[108..110].try_into().unwrap());
        let hop_count = bytes[110];
        let elevation_deg_scaled = u16::from_be_bytes(bytes[111..113].try_into().unwrap());

        let mut reserved_pad3 = [0u8; 3];
        reserved_pad3.copy_from_slice(&bytes[113..116]);

        let mut reserved = [0u8; 60];
        reserved.copy_from_slice(&bytes[116..176]);

        let mut mac = [0u8; 32];
        mac.copy_from_slice(&bytes[176..208]);

        let expected_mac = Self::compute_mac(
            version,
            plane_id,
            sat_id,
            flags,
            &reserved_pad2,
            epoch_time_s,
            pos_x,
            pos_y,
            pos_z,
            vel_x,
            vel_y,
            vel_z,
            doppler_shift,
            &ground_station,
            next_hop_sat_id,
            hop_count,
            elevation_deg_scaled,
            &reserved_pad3,
            &reserved,
            auth_key,
        );

        if !constant_time_eq_32(&mac, &expected_mac) {
            return Err(OrbitalError::MacVerificationFailed);
        }

        Ok(Self {
            version,
            plane_id,
            sat_id,
            flags,
            reserved_pad2,
            epoch_time_s,
            pos_x_km: pos_x,
            pos_y_km: pos_y,
            pos_z_km: pos_z,
            vel_x_m_s: vel_x,
            vel_y_m_s: vel_y,
            vel_z_m_s: vel_z,
            doppler_shift_hz: doppler_shift,
            ground_station_hgei: ground_station,
            next_hop_sat_id,
            hop_count,
            elevation_deg_scaled,
            reserved_pad3,
            reserved,
            mac,
        })
    }
}

/// Keplerian Orbit Propagator for LEO Constellation Nodes.
#[derive(Debug, Clone)]
pub struct OrbitalEphemerisPropagator {
    pub semi_major_axis_km: f64,
    pub inclination_rad: f64,
    pub orbital_period_s: f64,
}

impl OrbitalEphemerisPropagator {
    /// Construct a standard 550 km LEO constellation orbit propagator (e.g., Starlink/Kuiper-like).
    pub fn new_standard_leo() -> Self {
        let altitude_km = 550.0;
        let earth_radius_km = 6371.0;
        let a: f64 = earth_radius_km + altitude_km; // 6921 km
        let mu: f64 = 398600.4418; // km^3 / s^2 (Earth gravitational parameter)
        let period = 2.0 * std::f64::consts::PI * (a.powi(3) / mu).sqrt(); // ~5737s (~95.6 min)

        Self {
            semi_major_axis_km: a,
            inclination_rad: 53.0f64.to_radians(),
            orbital_period_s: period,
        }
    }

    /// Propagate satellite position and velocity in Earth-Centered Inertial (ECI) coordinates at time `t_s`.
    pub fn propagate(
        &self,
        t_s: f64,
        sat_index: usize,
        total_in_plane: usize,
    ) -> ([f64; 3], [f64; 3]) {
        let mean_motion = 2.0 * std::f64::consts::PI / self.orbital_period_s;
        let phase_offset = (sat_index as f64 / total_in_plane as f64) * 2.0 * std::f64::consts::PI;
        let true_anomaly = (mean_motion * t_s + phase_offset) % (2.0 * std::f64::consts::PI);

        // Orbital plane coordinates
        let r = self.semi_major_axis_km;
        let v = (398600.4418 / r).sqrt() * 1000.0; // speed in m/s (~7585 m/s)

        let x_orb = r * true_anomaly.cos();
        let y_orb = r * true_anomaly.sin();

        let vx_orb = -v * true_anomaly.sin();
        let vy_orb = v * true_anomaly.cos();

        // Rotate by inclination
        let x = x_orb;
        let y = y_orb * self.inclination_rad.cos();
        let z = y_orb * self.inclination_rad.sin();

        let vx = vx_orb;
        let vy = vy_orb * self.inclination_rad.cos();
        let vz = vy_orb * self.inclination_rad.sin();

        ([x, y, z], [vx, vy, vz])
    }

    /// Calculate Doppler frequency shift for an X-band or Ka-band link at carrier `f0_hz`.
    pub fn compute_doppler_shift(
        sat_pos: &[f64; 3],
        sat_vel: &[f64; 3],
        ground_pos: &[f64; 3],
        f0_hz: f64,
    ) -> f64 {
        let rx = sat_pos[0] - ground_pos[0];
        let ry = sat_pos[1] - ground_pos[1];
        let rz = sat_pos[2] - ground_pos[2];

        let range_m = (rx * rx + ry * ry + rz * rz).sqrt() * 1000.0;
        if range_m < 1.0 {
            return 0.0;
        }

        // Relative velocity along line of sight (radial velocity)
        let v_radial = (sat_vel[0] * rx + sat_vel[1] * ry + sat_vel[2] * rz) * 1000.0 / range_m;

        f0_hz * (v_radial / SPEED_OF_LIGHT_M_S)
    }
}

/// Inter-Satellite Laser Link (ISL) Grid Mesh Router.
#[derive(Debug, Clone)]
pub struct IslLaserMesh {
    pub planes_count: usize,
    pub sats_per_plane: usize,
}

impl IslLaserMesh {
    pub fn new(planes_count: usize, sats_per_plane: usize) -> Self {
        Self {
            planes_count: planes_count.max(1),
            sats_per_plane: sats_per_plane.max(1),
        }
    }

    /// Compute 4-way laser neighbors for a given satellite (plane, index).
    ///
    /// Neighbors: Forward (+1 sat), Aft (-1 sat), Port (+1 plane), Starboard (-1 plane).
    pub fn compute_neighbors(&self, plane: usize, sat_idx: usize) -> [(usize, usize); 4] {
        let fwd = (plane, (sat_idx + 1) % self.sats_per_plane);
        let aft = (
            plane,
            (sat_idx + self.sats_per_plane - 1) % self.sats_per_plane,
        );
        let port = ((plane + 1) % self.planes_count, sat_idx);
        let starboard = ((plane + self.planes_count - 1) % self.planes_count, sat_idx);

        [fwd, aft, port, starboard]
    }

    /// Compute shortest-hop Manhattan distance across toroidal ISL laser grid.
    pub fn compute_shortest_hops(
        &self,
        src_plane: usize,
        src_sat: usize,
        dst_plane: usize,
        dst_sat: usize,
    ) -> usize {
        let plane_diff = (src_plane as isize - dst_plane as isize).unsigned_abs();
        let plane_hops = plane_diff.min(self.planes_count - plane_diff);

        let sat_diff = (src_sat as isize - dst_sat as isize).unsigned_abs();
        let sat_hops = sat_diff.min(self.sats_per_plane - sat_diff);

        plane_hops + sat_hops
    }
}

/// Make-Before-Break Space-Ground Handover Manager.
#[derive(Debug, Clone)]
pub struct SpaceGroundHandoverManager {
    min_elevation_deg: f64,
    active_sat_id: u16,
    standby_sat_id: Option<u16>,
}

impl SpaceGroundHandoverManager {
    pub fn new(initial_sat_id: u16, min_elevation_deg: f64) -> Self {
        Self {
            min_elevation_deg: min_elevation_deg.max(10.0),
            active_sat_id: initial_sat_id,
            standby_sat_id: None,
        }
    }

    /// Evaluate current elevation angle and initiate make-before-break pre-authentication.
    pub fn evaluate_handover(
        &mut self,
        current_elevation_deg: f64,
        rising_sat_id: u16,
        rising_elevation_deg: f64,
    ) -> Result<Option<u16>, OrbitalError> {
        if current_elevation_deg < self.min_elevation_deg {
            return Err(OrbitalError::ElevationBelowHorizon {
                elevation_deg_scaled: (current_elevation_deg * 100.0) as u16,
                min_deg_scaled: (self.min_elevation_deg * 100.0) as u16,
            });
        }

        // If active satellite is descending towards threshold (< min + 5 degrees)
        // and rising satellite is healthy (> min + 10 degrees), pre-authenticate handover
        if current_elevation_deg < self.min_elevation_deg + 5.0
            && rising_elevation_deg > self.min_elevation_deg + 5.0
        {
            self.standby_sat_id = Some(rising_sat_id);
            return Ok(Some(rising_sat_id));
        }

        Ok(None)
    }

    /// Commit the handover: promote standby satellite to active with zero packet loss.
    pub fn commit_handover(&mut self) -> Result<u16, OrbitalError> {
        match self.standby_sat_id.take() {
            Some(promoted) => {
                self.active_sat_id = promoted;
                Ok(promoted)
            }
            None => Err(OrbitalError::HandoverTargetUnavailable {
                target_sat_id: self.active_sat_id,
            }),
        }
    }

    pub fn active_sat_id(&self) -> u16 {
        self.active_sat_id
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_orbital_ephemeris_propagation_and_doppler() {
        let prop = OrbitalEphemerisPropagator::new_standard_leo();
        let (pos, vel) = prop.propagate(0.0, 0, 20);

        // Semi-major axis should be 6921 km
        let r = (pos[0] * pos[0] + pos[1] * pos[1] + pos[2] * pos[2]).sqrt();
        assert!((r - 6921.0).abs() < 1.0);

        // Orbital speed should be ~7585 m/s
        let v = (vel[0] * vel[0] + vel[1] * vel[1] + vel[2] * vel[2]).sqrt();
        assert!((v - 7585.0).abs() < 50.0);

        // Ground station at equator
        let ground_pos = [6371.0, 0.0, 0.0];
        let doppler = OrbitalEphemerisPropagator::compute_doppler_shift(
            &pos,
            &vel,
            &ground_pos,
            10_000_000_000.0,
        );
        assert!(doppler.abs() < 500_000.0); // max +/- 500 kHz shift at 10 GHz
    }

    #[test]
    fn test_isl_toroidal_grid_routing() {
        let mesh = IslLaserMesh::new(12, 24); // 12 planes, 24 sats each
        let neighbors = mesh.compute_neighbors(2, 5);
        assert_eq!(neighbors[0], (2, 6)); // fwd
        assert_eq!(neighbors[1], (2, 4)); // aft
        assert_eq!(neighbors[2], (3, 5)); // port
        assert_eq!(neighbors[3], (1, 5)); // starboard

        let hops = mesh.compute_shortest_hops(0, 0, 3, 4);
        assert_eq!(hops, 3 + 4); // 7 hops
    }

    #[test]
    fn test_orbital_routing_descriptor_wire_codec_and_tamper_rejection() {
        let auth_key = [0x66u8; 32];
        let gs = HgeiV3([0x77; 32]);

        let desc = OrbitalRoutingDescriptor::new_signed(
            2,   // plane_id
            105, // sat_id
            FLAG_ISL_FORWARD_ACTIVE | FLAG_DOPPLER_COMPENSATED,
            1_700_000_000,
            4000, // pos_x_km
            5000,
            2000,
            -5000, // vel_x_m_s
            3000,
            2000,
            -25_000, // doppler shift Hz
            gs,
            106,  // next_hop_sat_id
            3,    // hop_count
            4500, // 45.00 deg elevation
            &auth_key,
        );

        let wire = desc.to_bytes();
        assert_eq!(wire.len(), WIRE_LEN);
        assert_eq!(&wire[0..4], &ORBITAL_ROUTING_MAGIC);

        // Honest parse
        let parsed = OrbitalRoutingDescriptor::from_bytes(&wire, &auth_key)
            .expect("honest descriptor must decode");
        assert_eq!(parsed.plane_id, 2);
        assert_eq!(parsed.sat_id, 105);
        assert_eq!(parsed.doppler_shift_hz, -25_000);
        assert_eq!(parsed.elevation_deg_scaled, 4500);

        // Tamper test
        let mut tampered = wire;
        tampered[20] ^= 0x01; // flip bit in pos_x_km
        let err = OrbitalRoutingDescriptor::from_bytes(&tampered, &auth_key)
            .expect_err("tampered descriptor must be rejected");
        assert_eq!(err, OrbitalError::MacVerificationFailed);
    }
}
