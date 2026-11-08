#![forbid(unsafe_code)]
//! # Stage 77 Integration Tests: LEO Satellite ISL Handover & DTN Custody Wire Lifecycle (Walkthrough 5)
//!
//! Master Specification §11.2, §12.3, Table 11.4; ADR-338, ADR-352; Feature F11/F15; CONF-059.

use hyperii_crypto::HgeiV3;
use hyperii_hds_hnr::satellite_walkthrough::{
    SatelliteDtnLifecycleDescriptor, SatelliteWalkthroughEngine, FLAG_DOPPLER_COMPENSATED,
    FLAG_DTN_CUSTODY_ACCEPTED, FLAG_GROUND_DOWNLINK_VERIFIED, FLAG_ISL_CROSSLINK_ROUTED,
    SATELLITE_DTN_MAGIC, WIRE_LEN,
};

#[test]
fn integration_stage77_satellite_wire_descriptor_and_mac_tamper() {
    let auth_key = [0x5Au8; 32];
    let src_ground = HgeiV3([0xAAu8; 32]);
    let dst_ground = HgeiV3([0xBBu8; 32]);
    let sat_hgei = HgeiV3([0xCCu8; 32]);

    let flags = FLAG_DOPPLER_COMPENSATED
        | FLAG_ISL_CROSSLINK_ROUTED
        | FLAG_DTN_CUSTODY_ACCEPTED
        | FLAG_GROUND_DOWNLINK_VERIFIED;

    let desc = SatelliteDtnLifecycleDescriptor {
        version: 1,
        stage_flags: flags,
        source_sat_id: 101,
        target_sat_id: 102,
        doppler_shift_hz: -5120,
        elevation_centideg: 1350,
        isl_hop_count: 4,
        bundle_id: 8888,
        custody_epoch: 1_710_000_500,
        source_ground_hgei: src_ground,
        dest_ground_hgei: dst_ground,
        custodian_sat_hgei: sat_hgei,
        bundle_payload_digest: [0x11u8; 32],
        custody_receipt_root: [0x22u8; 32],
        mac: [0u8; 32],
    };

    let mut desc = desc;
    desc.mac = desc.compute_descriptor_mac(&auth_key);

    // 1. Verify byte-exact length and magic
    let wire = desc.encode();
    assert_eq!(wire.len(), WIRE_LEN);
    assert_eq!(&wire[0..4], &SATELLITE_DTN_MAGIC);
    assert_eq!(wire[4], 1);
    assert_eq!(wire[5], 0x0F);

    // 2. Decode and verify MAC
    let decoded = SatelliteDtnLifecycleDescriptor::decode(&wire).expect("decode");
    assert_eq!(decoded, desc);
    assert!(decoded.verify_mac(&auth_key));

    // 3. 16-point tamper rejection matrix
    let tamper_indices = [0, 3, 4, 5, 6, 8, 10, 12, 14, 16, 24, 32, 64, 96, 128, 160];
    for &idx in &tamper_indices {
        let mut tampered = wire;
        tampered[idx] ^= 0xFF;
        if idx < 4 {
            // Magic tamper causes InvalidMagic
            assert!(SatelliteDtnLifecycleDescriptor::decode(&tampered).is_err());
        } else if idx == 4 {
            // Version tamper causes UnsupportedVersion
            assert!(SatelliteDtnLifecycleDescriptor::decode(&tampered).is_err());
        } else {
            let t_desc = SatelliteDtnLifecycleDescriptor::decode(&tampered).expect("decode ok");
            assert!(!t_desc.verify_mac(&auth_key));
        }
    }
}

#[test]
fn integration_stage77_orbital_handover_and_isl_mesh_resilience() {
    let sat_hgei = HgeiV3([0x33u8; 32]);
    let mut engine = SatelliteWalkthroughEngine::new_standard(101, sat_hgei);
    let ground_pos = [6371.0, 0.0, 0.0];

    // Evaluate pass and ensure Doppler is physically realistic (< +/- 30 kHz at 1.2 GHz)
    let (doppler, elevation, target) = engine
        .execute_step1_ephemeris_and_handover(4900.0, &ground_pos, 1.2e9, 102)
        .expect("step 1");

    assert!(elevation > 0);
    assert!(doppler.abs() < 30000); // Ku-band relative Doppler
    assert!(target == 101 || target == 102);

    // Test multi-plane ISL laser mesh routing
    let hops = engine
        .execute_step2_isl_crosslink_route(0, 2, 4, 9)
        .expect("step 2 ISL");
    assert_eq!(hops, 6); // 2 plane hops + 4 sat hops
}

#[test]
fn integration_stage77_full_lifecycle_walkthrough_and_dtn_custody() {
    let auth_key = [0x99u8; 32];
    let src_ground = HgeiV3([0x44u8; 32]);
    let dest_ground = HgeiV3([0x77u8; 32]);
    let sat_hgei = HgeiV3([0x88u8; 32]);

    let mut engine = SatelliteWalkthroughEngine::new_standard(301, sat_hgei);
    let payload =
        b"Deep-Space RFC 9171 Autonomous Custody Bundle: LEO Inter-Satellite Link Mesh Telemetry";

    let descriptor = engine
        .run_complete_walkthrough(
            src_ground,
            dest_ground,
            payload,
            &auth_key,
            1_710_000_123_000_000_000,
        )
        .expect("full walkthrough");

    assert_eq!(descriptor.stage_flags, 0x0F);
    assert!(descriptor.verify_mac(&auth_key));
    assert_eq!(descriptor.bundle_id, 9001);
    assert_eq!(descriptor.isl_hop_count, 5);
    assert_eq!(descriptor.source_ground_hgei, src_ground);
    assert_eq!(descriptor.dest_ground_hgei, dest_ground);
}
