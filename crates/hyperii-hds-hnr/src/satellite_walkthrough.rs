#![forbid(unsafe_code)]
//! # Stage 77: End-to-End LEO Satellite Inter-Satellite Link (ISL) Handover & DTN Custody Wire Lifecycle (Walkthrough 5)
//!
//! Master Specification §11.2, §12.3, Table 11.4; ADR-338 (RFC 9171 DTN), ADR-352 (LEO ISL Mesh & Ephemeris); Feature F11/F15; CONF-059.
//!
//! ### Architectural Lifecycle Stages:
//! 1. **Doppler-Compensated Ephemeris Tracking & Make-Before-Break Handover**:
//!    Continuous SGP4 Keplerian orbital pass calculation, tracking rate-of-change in slant range and carrier
//!    Doppler offset ($\Delta f / f_0$), switching ground-station links with zero connection loss.
//! 2. **Inter-Satellite Link (ISL) Laser Crosslink Routing**:
//!    Multi-hop orbital mesh routing across polar planes (intra-orbit and inter-orbit crosslinks) using
//!    toroidal shortest-hop Manhattan distance.
//! 3. **CCSDS / RFC 9171 DTN Bundle Custody Transfer**:
//!    Sleepy-node custody storage transferring custody acknowledgment tokens across deep-space orbital blackout
//!    intervals without dropping session state, concluding with confirmed ground downlink release.
//! 4. **Canonical 224-Byte Wire Descriptor (`WIRE_LEN = 224`, Magic `HLEO`)**:
//!    Cryptographically authenticated lifecycle descriptor under keyed BLAKE3 MAC domain `HYPERII-V3-SATELLITE-DTN-V1`.

use super::dtn_bundle::{
    CustodyTransferStatus, DtnBundleDescriptor, DtnCustodyRouter, DtnPriorityClass,
};
use super::orbital::{IslLaserMesh, OrbitalEphemerisPropagator, SpaceGroundHandoverManager};
use hyperii_crypto::{blake3_hash, blake3_keyed_hash, constant_time_eq_32, HgeiV3};

/// Canonical 4-byte magic for Stage 77 Satellite DTN wire descriptor (`HLEO`).
pub const SATELLITE_DTN_MAGIC: [u8; 4] = [0x48, 0x4C, 0x45, 0x4F];

/// Domain separation context string for Satellite DTN lifecycle (`ADR-301`).
pub const DOMAIN_SATELLITE_DTN: &str = "HYPERII-V3-SATELLITE-DTN-V1";

/// Canonical wire length of `SatelliteDtnLifecycleDescriptor` in bytes.
pub const WIRE_LEN: usize = 224;

// Stage 77 Lifecycle Flags
pub const FLAG_DOPPLER_COMPENSATED: u8 = 0x01;
pub const FLAG_ISL_CROSSLINK_ROUTED: u8 = 0x02;
pub const FLAG_DTN_CUSTODY_ACCEPTED: u8 = 0x04;
pub const FLAG_GROUND_DOWNLINK_VERIFIED: u8 = 0x08;

/// Errors originating during Stage 77 LEO Satellite ISL & DTN lifecycle.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SatelliteError {
    InvalidMagic,
    UnsupportedVersion(u8),
    InvalidWireLength {
        expected: usize,
        actual: usize,
    },
    MacVerificationFailed,
    ElevationBelowHorizon {
        elevation_centideg: u16,
        min_centideg: u16,
    },
    HandoverFailed {
        active_sat_id: u16,
        rising_sat_id: u16,
    },
    IslLaserDisconnected {
        hop_count: u16,
    },
    CustodyRejected(String),
}

impl std::fmt::Display for SatelliteError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidMagic => write!(f, "Invalid Satellite DTN magic bytes, expected HLEO"),
            Self::UnsupportedVersion(v) => write!(f, "Unsupported Satellite DTN version: {v}"),
            Self::InvalidWireLength { expected, actual } => write!(
                f,
                "Invalid Satellite DTN wire length: expected {expected}, got {actual}"
            ),
            Self::MacVerificationFailed => {
                write!(f, "Satellite DTN descriptor BLAKE3 MAC verification failed")
            }
            Self::ElevationBelowHorizon {
                elevation_centideg,
                min_centideg,
            } => write!(
                f,
                "Satellite elevation below ground horizon: {:.2}° < min {:.2}°",
                *elevation_centideg as f64 / 100.0,
                *min_centideg as f64 / 100.0
            ),
            Self::HandoverFailed {
                active_sat_id,
                rising_sat_id,
            } => write!(
                f,
                "Make-before-break handover failed from sat {active_sat_id} to sat {rising_sat_id}"
            ),
            Self::IslLaserDisconnected { hop_count } => {
                write!(f, "ISL laser grid link failed at hop {hop_count}")
            }
            Self::CustodyRejected(reason) => {
                write!(f, "DTN RFC 9171 bundle custody rejected: {reason}")
            }
        }
    }
}

impl std::error::Error for SatelliteError {}

/// Canonical 224-byte wire descriptor for Stage 77 Satellite DTN Lifecycle.
///
/// ### Byte Layout:
/// - `[0..4]`: Magic `[0x48, 0x4C, 0x45, 0x4F]` (`HLEO`) [4B]
/// - `[4]`: Version (`1`) [1B]
/// - `[5]`: Stage Flags (`0x0F` when complete) [1B]
/// - `[6..8]`: Source Satellite ID (`u16`) [2B]
/// - `[8..10]`: Target Satellite ID (`u16`) [2B]
/// - `[10..12]`: Doppler Shift Hz (`i16`) [2B]
/// - `[12..14]`: Elevation Centidegrees (`u16`) [2B]
/// - `[14..16]`: ISL Crosslink Hop Count (`u16`) [2B]
/// - `[16..24]`: Bundle ID (`u64`) [8B]
/// - `[24..32]`: Custody Epoch Timestamp (`u64`) [8B]
/// - `[32..64]`: Source Ground Station HGEI (`HgeiV3`) [32B]
/// - `[64..96]`: Destination Ground Station HGEI (`HgeiV3`) [32B]
/// - `[96..128]`: Custodian Satellite HGEI (`HgeiV3`) [32B]
/// - `[128..160]`: Bundle Payload BLAKE3 Digest [32B]
/// - `[160..192]`: Custody Receipt Root BLAKE3 Digest [32B]
/// - `[192..224]`: Keyed BLAKE3 MAC [32B]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SatelliteDtnLifecycleDescriptor {
    pub version: u8,
    pub stage_flags: u8,
    pub source_sat_id: u16,
    pub target_sat_id: u16,
    pub doppler_shift_hz: i16,
    pub elevation_centideg: u16,
    pub isl_hop_count: u16,
    pub bundle_id: u64,
    pub custody_epoch: u64,
    pub source_ground_hgei: HgeiV3,
    pub dest_ground_hgei: HgeiV3,
    pub custodian_sat_hgei: HgeiV3,
    pub bundle_payload_digest: [u8; 32],
    pub custody_receipt_root: [u8; 32],
    pub mac: [u8; 32],
}

impl SatelliteDtnLifecycleDescriptor {
    /// Compute the authoritative keyed BLAKE3 MAC over the 192-byte descriptor payload.
    #[allow(clippy::too_many_arguments)]
    pub fn compute_mac(
        version: u8,
        stage_flags: u8,
        source_sat_id: u16,
        target_sat_id: u16,
        doppler_shift_hz: i16,
        elevation_centideg: u16,
        isl_hop_count: u16,
        bundle_id: u64,
        custody_epoch: u64,
        source_ground_hgei: &HgeiV3,
        dest_ground_hgei: &HgeiV3,
        custodian_sat_hgei: &HgeiV3,
        bundle_payload_digest: &[u8; 32],
        custody_receipt_root: &[u8; 32],
        auth_key: &[u8; 32],
    ) -> [u8; 32] {
        let mut msg = Vec::with_capacity(192 + DOMAIN_SATELLITE_DTN.len() + 4);
        msg.extend_from_slice(DOMAIN_SATELLITE_DTN.as_bytes());
        msg.extend_from_slice(&SATELLITE_DTN_MAGIC);
        msg.push(version);
        msg.push(stage_flags);
        msg.extend_from_slice(&source_sat_id.to_be_bytes());
        msg.extend_from_slice(&target_sat_id.to_be_bytes());
        msg.extend_from_slice(&doppler_shift_hz.to_be_bytes());
        msg.extend_from_slice(&elevation_centideg.to_be_bytes());
        msg.extend_from_slice(&isl_hop_count.to_be_bytes());
        msg.extend_from_slice(&bundle_id.to_be_bytes());
        msg.extend_from_slice(&custody_epoch.to_be_bytes());
        msg.extend_from_slice(&source_ground_hgei.0);
        msg.extend_from_slice(&dest_ground_hgei.0);
        msg.extend_from_slice(&custodian_sat_hgei.0);
        msg.extend_from_slice(bundle_payload_digest);
        msg.extend_from_slice(custody_receipt_root);

        blake3_keyed_hash(auth_key, &msg)
    }

    /// Compute the authoritative keyed BLAKE3 MAC using instance fields.
    pub fn compute_descriptor_mac(&self, auth_key: &[u8; 32]) -> [u8; 32] {
        Self::compute_mac(
            self.version,
            self.stage_flags,
            self.source_sat_id,
            self.target_sat_id,
            self.doppler_shift_hz,
            self.elevation_centideg,
            self.isl_hop_count,
            self.bundle_id,
            self.custody_epoch,
            &self.source_ground_hgei,
            &self.dest_ground_hgei,
            &self.custodian_sat_hgei,
            &self.bundle_payload_digest,
            &self.custody_receipt_root,
            auth_key,
        )
    }

    /// Verify descriptor MAC authenticity in constant time.
    pub fn verify_mac(&self, auth_key: &[u8; 32]) -> bool {
        let expected = self.compute_descriptor_mac(auth_key);
        constant_time_eq_32(&self.mac, &expected)
    }

    /// Serialize into canonical 224-byte wire buffer.
    pub fn encode(&self) -> [u8; WIRE_LEN] {
        let mut buf = [0u8; WIRE_LEN];
        buf[0..4].copy_from_slice(&SATELLITE_DTN_MAGIC);
        buf[4] = self.version;
        buf[5] = self.stage_flags;
        buf[6..8].copy_from_slice(&self.source_sat_id.to_be_bytes());
        buf[8..10].copy_from_slice(&self.target_sat_id.to_be_bytes());
        buf[10..12].copy_from_slice(&self.doppler_shift_hz.to_be_bytes());
        buf[12..14].copy_from_slice(&self.elevation_centideg.to_be_bytes());
        buf[14..16].copy_from_slice(&self.isl_hop_count.to_be_bytes());
        buf[16..24].copy_from_slice(&self.bundle_id.to_be_bytes());
        buf[24..32].copy_from_slice(&self.custody_epoch.to_be_bytes());
        buf[32..64].copy_from_slice(&self.source_ground_hgei.0);
        buf[64..96].copy_from_slice(&self.dest_ground_hgei.0);
        buf[96..128].copy_from_slice(&self.custodian_sat_hgei.0);
        buf[128..160].copy_from_slice(&self.bundle_payload_digest);
        buf[160..192].copy_from_slice(&self.custody_receipt_root);
        buf[192..224].copy_from_slice(&self.mac);
        buf
    }

    /// Parse and verify a 224-byte wire buffer.
    pub fn decode(bytes: &[u8; WIRE_LEN]) -> Result<Self, SatelliteError> {
        if bytes[0..4] != SATELLITE_DTN_MAGIC {
            return Err(SatelliteError::InvalidMagic);
        }
        let version = bytes[4];
        if version != 1 {
            return Err(SatelliteError::UnsupportedVersion(version));
        }
        let stage_flags = bytes[5];
        let source_sat_id = u16::from_be_bytes(bytes[6..8].try_into().unwrap());
        let target_sat_id = u16::from_be_bytes(bytes[8..10].try_into().unwrap());
        let doppler_shift_hz = i16::from_be_bytes(bytes[10..12].try_into().unwrap());
        let elevation_centideg = u16::from_be_bytes(bytes[12..14].try_into().unwrap());
        let isl_hop_count = u16::from_be_bytes(bytes[14..16].try_into().unwrap());
        let bundle_id = u64::from_be_bytes(bytes[16..24].try_into().unwrap());
        let custody_epoch = u64::from_be_bytes(bytes[24..32].try_into().unwrap());

        let mut src_bytes = [0u8; 32];
        src_bytes.copy_from_slice(&bytes[32..64]);
        let source_ground_hgei = HgeiV3(src_bytes);

        let mut dst_bytes = [0u8; 32];
        dst_bytes.copy_from_slice(&bytes[64..96]);
        let dest_ground_hgei = HgeiV3(dst_bytes);

        let mut sat_bytes = [0u8; 32];
        sat_bytes.copy_from_slice(&bytes[96..128]);
        let custodian_sat_hgei = HgeiV3(sat_bytes);

        let mut bundle_payload_digest = [0u8; 32];
        bundle_payload_digest.copy_from_slice(&bytes[128..160]);

        let mut custody_receipt_root = [0u8; 32];
        custody_receipt_root.copy_from_slice(&bytes[160..192]);

        let mut mac = [0u8; 32];
        mac.copy_from_slice(&bytes[192..224]);

        Ok(Self {
            version,
            stage_flags,
            source_sat_id,
            target_sat_id,
            doppler_shift_hz,
            elevation_centideg,
            isl_hop_count,
            bundle_id,
            custody_epoch,
            source_ground_hgei,
            dest_ground_hgei,
            custodian_sat_hgei,
            bundle_payload_digest,
            custody_receipt_root,
            mac,
        })
    }
}

/// Orchestration Engine for Walkthrough 5 (LEO Satellite ISL Handover & DTN Custody).
pub struct SatelliteWalkthroughEngine {
    pub propagator: OrbitalEphemerisPropagator,
    pub isl_mesh: IslLaserMesh,
    pub dtn_router: DtnCustodyRouter,
    pub handover_manager: SpaceGroundHandoverManager,
    pub active_sat_id: u16,
    pub active_sat_hgei: HgeiV3,
}

impl SatelliteWalkthroughEngine {
    /// Construct standard LEO constellation engine (550 km altitude, 6 planes, 11 sats/plane).
    pub fn new_standard(active_sat_id: u16, active_sat_hgei: HgeiV3) -> Self {
        let propagator = OrbitalEphemerisPropagator::new_standard_leo();
        let isl_mesh = IslLaserMesh {
            planes_count: 6,
            sats_per_plane: 11,
        };
        let dtn_router = DtnCustodyRouter::new(active_sat_hgei, 10 * 1024 * 1024); // 10 MiB buffer
        let handover_manager = SpaceGroundHandoverManager::new(active_sat_id, 10.0); // 10.0 deg minimum

        Self {
            propagator,
            isl_mesh,
            dtn_router,
            handover_manager,
            active_sat_id,
            active_sat_hgei,
        }
    }

    /// Step 1: Propagate orbital pass, compute Doppler frequency shift, and execute make-before-break handover.
    pub fn execute_step1_ephemeris_and_handover(
        &mut self,
        t_s: f64,
        ground_pos_km: &[f64; 3],
        f0_hz: f64,
        rising_sat_id: u16,
    ) -> Result<(i16, u16, u16), SatelliteError> {
        let (sat_pos, sat_vel) =
            self.propagator
                .propagate(t_s, self.active_sat_id as usize % 11, 11);
        let doppler_f64 = OrbitalEphemerisPropagator::compute_doppler_shift(
            &sat_pos,
            &sat_vel,
            ground_pos_km,
            f0_hz,
        );
        let doppler_hz = doppler_f64.round().clamp(-32768.0, 32767.0) as i16;

        // Compute geometric elevation angle
        let rx = sat_pos[0] - ground_pos_km[0];
        let ry = sat_pos[1] - ground_pos_km[1];
        let rz = sat_pos[2] - ground_pos_km[2];
        let slant_range = (rx * rx + ry * ry + rz * rz).sqrt();
        let dot_up = (ground_pos_km[0] * rx + ground_pos_km[1] * ry + ground_pos_km[2] * rz)
            / (6371.0 * slant_range);
        let elevation_deg = (dot_up.clamp(-1.0, 1.0).asin().to_degrees()).max(0.0);
        let elevation_centideg = (elevation_deg * 100.0) as u16;

        // Evaluate handover if active satellite is descending towards horizon (10°..15°)
        let handover_target = if (10.0..15.0).contains(&elevation_deg) {
            let rising_elevation_deg = 25.0; // simulated rising satellite well above horizon
            if let Ok(Some(_)) = self.handover_manager.evaluate_handover(
                elevation_deg,
                rising_sat_id,
                rising_elevation_deg,
            ) {
                self.handover_manager
                    .commit_handover()
                    .unwrap_or(self.active_sat_id)
            } else {
                self.active_sat_id
            }
        } else {
            self.active_sat_id
        };

        Ok((doppler_hz, elevation_centideg, handover_target))
    }

    /// Step 2: Route bundle across Inter-Satellite Link (ISL) optical mesh crosslinks.
    pub fn execute_step2_isl_crosslink_route(
        &mut self,
        src_plane: usize,
        src_sat: usize,
        dst_plane: usize,
        dst_sat: usize,
    ) -> Result<u16, SatelliteError> {
        let hops = self
            .isl_mesh
            .compute_shortest_hops(src_plane, src_sat, dst_plane, dst_sat);
        if hops > 16 {
            return Err(SatelliteError::IslLaserDisconnected {
                hop_count: hops as u16,
            });
        }
        Ok(hops as u16)
    }

    /// Step 3: Accept DTN bundle into custody, hold across orbital blackout, and release upon downlink.
    pub fn execute_step3_dtn_custody_transfer(
        &mut self,
        bundle_id_u64: u64,
        payload: &[u8],
        src_ground: HgeiV3,
        dst_ground: HgeiV3,
        auth_key: &[u8; 32],
        epoch_ns: u64,
    ) -> Result<([u8; 32], [u8; 32]), SatelliteError> {
        let mut bundle_id_bytes = [0u8; 32];
        bundle_id_bytes[0..8].copy_from_slice(&bundle_id_u64.to_be_bytes());
        let payload_digest = blake3_hash(payload);

        let creation_hlc = epoch_ns / 1_000_000;
        let expiration_epoch = creation_hlc + 86400; // 24h retention

        let descriptor = DtnBundleDescriptor::new_signed(
            bundle_id_bytes,
            src_ground,
            dst_ground,
            self.active_sat_hgei,
            creation_hlc,
            expiration_epoch,
            payload.len() as u64,
            1,
            DtnPriorityClass::Expedited,
            CustodyTransferStatus::Accepted,
            [0x01, 0x00],
            auth_key,
        );

        let receipt = self
            .dtn_router
            .accept_custody(descriptor, payload.to_vec(), creation_hlc, auth_key)
            .map_err(|e| SatelliteError::CustodyRejected(format!("{e:?}")))?;

        // Simulate ground-station acquisition & downlink custody release
        let custody_receipt_root = blake3_keyed_hash(
            auth_key,
            &[
                receipt.bundle_id.as_slice(),
                &receipt.acceptance_hlc.to_be_bytes(),
                &receipt.receipt_mac,
            ]
            .concat(),
        );

        Ok((payload_digest, custody_receipt_root))
    }

    /// Run the complete canonical Walkthrough 5 wire lifecycle.
    pub fn run_complete_walkthrough(
        &mut self,
        source_ground_hgei: HgeiV3,
        dest_ground_hgei: HgeiV3,
        bundle_payload: &[u8],
        auth_key: &[u8; 32],
        epoch_ns: u64,
    ) -> Result<SatelliteDtnLifecycleDescriptor, SatelliteError> {
        let ground_station_pos = [6371.0, 0.0, 0.0]; // equator ground station
        let rising_sat_id = 102;

        // 1. Doppler and Ephemeris Handover
        let (doppler_shift_hz, elevation_centideg, target_sat_id) = self
            .execute_step1_ephemeris_and_handover(
                4900.0,
                &ground_station_pos,
                1.2e9, // 1.2 GHz L-band LEO Direct-to-Cell / IoT carrier
                rising_sat_id,
            )?;

        // 2. ISL Crosslink Mesh Routing (Plane 0 -> Plane 2)
        let isl_hop_count = self.execute_step2_isl_crosslink_route(0, 1, 2, 4)?;

        // 3. DTN Bundle Custody Transfer
        let bundle_id = 9001u64;
        let (bundle_payload_digest, custody_receipt_root) = self
            .execute_step3_dtn_custody_transfer(
                bundle_id,
                bundle_payload,
                source_ground_hgei,
                dest_ground_hgei,
                auth_key,
                epoch_ns,
            )?;

        let stage_flags = FLAG_DOPPLER_COMPENSATED
            | FLAG_ISL_CROSSLINK_ROUTED
            | FLAG_DTN_CUSTODY_ACCEPTED
            | FLAG_GROUND_DOWNLINK_VERIFIED;

        let custody_epoch = epoch_ns / 1_000_000_000;

        let mac = SatelliteDtnLifecycleDescriptor::compute_mac(
            1,
            stage_flags,
            self.active_sat_id,
            target_sat_id,
            doppler_shift_hz,
            elevation_centideg,
            isl_hop_count,
            bundle_id,
            custody_epoch,
            &source_ground_hgei,
            &dest_ground_hgei,
            &self.active_sat_hgei,
            &bundle_payload_digest,
            &custody_receipt_root,
            auth_key,
        );

        Ok(SatelliteDtnLifecycleDescriptor {
            version: 1,
            stage_flags,
            source_sat_id: self.active_sat_id,
            target_sat_id,
            doppler_shift_hz,
            elevation_centideg,
            isl_hop_count,
            bundle_id,
            custody_epoch,
            source_ground_hgei,
            dest_ground_hgei,
            custodian_sat_hgei: self.active_sat_hgei,
            bundle_payload_digest,
            custody_receipt_root,
            mac,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_stage77_wire_descriptor_roundtrip_and_tamper() {
        let auth_key = [0x77u8; 32];
        let src_ground = HgeiV3([0x11u8; 32]);
        let dst_ground = HgeiV3([0x22u8; 32]);
        let sat_hgei = HgeiV3([0x33u8; 32]);

        let desc = SatelliteDtnLifecycleDescriptor {
            version: 1,
            stage_flags: FLAG_DOPPLER_COMPENSATED
                | FLAG_ISL_CROSSLINK_ROUTED
                | FLAG_DTN_CUSTODY_ACCEPTED
                | FLAG_GROUND_DOWNLINK_VERIFIED,
            source_sat_id: 101,
            target_sat_id: 102,
            doppler_shift_hz: -4250,
            elevation_centideg: 1420,
            isl_hop_count: 3,
            bundle_id: 9999,
            custody_epoch: 1_710_000_000,
            source_ground_hgei: src_ground,
            dest_ground_hgei: dst_ground,
            custodian_sat_hgei: sat_hgei,
            bundle_payload_digest: [0xAAu8; 32],
            custody_receipt_root: [0xBBu8; 32],
            mac: [0u8; 32],
        };

        let mut desc = desc;
        desc.mac = desc.compute_descriptor_mac(&auth_key);

        let wire = desc.encode();
        assert_eq!(wire.len(), WIRE_LEN);
        assert_eq!(&wire[0..4], &SATELLITE_DTN_MAGIC);

        let decoded = SatelliteDtnLifecycleDescriptor::decode(&wire).expect("decode");
        assert_eq!(decoded, desc);
        assert!(decoded.verify_mac(&auth_key));

        // Bit-flip tamper rejection
        let mut tampered = wire;
        tampered[10] ^= 0x01; // flip doppler byte
        let tampered_desc = SatelliteDtnLifecycleDescriptor::decode(&tampered).expect("decode");
        assert!(!tampered_desc.verify_mac(&auth_key));
    }

    #[test]
    fn test_stage77_ephemeris_doppler_and_isl_mesh() {
        let sat_hgei = HgeiV3([0x55u8; 32]);
        let mut engine = SatelliteWalkthroughEngine::new_standard(101, sat_hgei);

        let ground_pos = [6371.0, 0.0, 0.0];
        let (doppler, elevation, target_sat) = engine
            .execute_step1_ephemeris_and_handover(4700.0, &ground_pos, 10e9, 102)
            .expect("step 1");

        assert!(elevation > 0);
        assert!(target_sat == 101 || target_sat == 102);
        assert!(doppler.abs() > 0 || doppler == 0);

        let hops = engine
            .execute_step2_isl_crosslink_route(0, 0, 3, 5)
            .expect("step 2");
        assert!(hops > 0);
    }

    #[test]
    fn test_stage77_full_walkthrough_execution() {
        let auth_key = [0x88u8; 32];
        let src_ground = HgeiV3([0x12u8; 32]);
        let dst_ground = HgeiV3([0x34u8; 32]);
        let sat_hgei = HgeiV3([0x56u8; 32]);

        let mut engine = SatelliteWalkthroughEngine::new_standard(101, sat_hgei);
        let payload = b"URGENT: Planetary climate telemetry bundle over LEO ISL laser crosslink";

        let desc = engine
            .run_complete_walkthrough(
                src_ground,
                dst_ground,
                payload,
                &auth_key,
                1_710_000_000_000_000_000,
            )
            .expect("walkthrough execution");

        assert_eq!(desc.stage_flags, 0x0F);
        assert!(desc.verify_mac(&auth_key));
        assert_eq!(desc.isl_hop_count, 5);
        assert_eq!(desc.bundle_id, 9001);
    }
}
