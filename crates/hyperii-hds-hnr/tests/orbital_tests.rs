#![forbid(unsafe_code)]
//! # Stage 66 Integration Tests: LEO Satellite ISL Routing & Space-Ground Mesh Handover (ADR-352, Feature F23)

use hyperii_crypto::HgeiV3;
use hyperii_hds_hnr::orbital::{
    IslLaserMesh, OrbitalEphemerisPropagator, OrbitalError, OrbitalRoutingDescriptor,
    SpaceGroundHandoverManager, FLAG_DOPPLER_COMPENSATED, FLAG_HANDOVER_PENDING,
    FLAG_ISL_FORWARD_ACTIVE, FLAG_ISL_PORT_ACTIVE, ORBITAL_ROUTING_MAGIC, WIRE_LEN,
};

#[test]
fn integration_stage66_orbital_ephemeris_propagation_and_doppler_compensation() {
    let prop = OrbitalEphemerisPropagator::new_standard_leo();
    let gs_pos = [6371.0, 0.0, 0.0]; // equator ground station

    // Propagate over a 90-minute pass
    for t_min in [0.0, 15.0, 30.0, 45.0, 60.0] {
        let t_s = t_min * 60.0;
        let (pos, vel) = prop.propagate(t_s, 3, 24);

        let speed = (vel[0] * vel[0] + vel[1] * vel[1] + vel[2] * vel[2]).sqrt();
        assert!((speed - 7585.0).abs() < 50.0); // LEO circular speed

        let doppler = OrbitalEphemerisPropagator::compute_doppler_shift(
            &pos,
            &vel,
            &gs_pos,
            12_000_000_000.0,
        );
        assert!(doppler.abs() < 600_000.0); // max +/- 600 kHz shift at 12 GHz Ku-band
    }
}

#[test]
fn integration_stage66_isl_laser_toroidal_mesh_routing() {
    let mesh = IslLaserMesh::new(8, 16); // 8 planes x 16 satellites

    // Verify 4-way laser link connectivity
    let neighbors = mesh.compute_neighbors(3, 7);
    assert_eq!(neighbors[0], (3, 8)); // forward
    assert_eq!(neighbors[1], (3, 6)); // aft
    assert_eq!(neighbors[2], (4, 7)); // port
    assert_eq!(neighbors[3], (2, 7)); // starboard

    // Shortest-path routing over toroidal geometry
    // From plane 0, sat 0 to plane 4, sat 8:
    // Plane diff = 4 (min of 4 and 8-4=4)
    // Sat diff = 8 (min of 8 and 16-8=8)
    // Total hops = 12
    let hops = mesh.compute_shortest_hops(0, 0, 4, 8);
    assert_eq!(hops, 12);
}

#[test]
fn integration_stage66_make_before_break_space_ground_handover_and_208b_wire_codec() {
    let auth_key = [0x66u8; 32];
    let ground_station = HgeiV3([0x55; 32]);

    // 1. Handover workflow
    let mut handover = SpaceGroundHandoverManager::new(101, 25.0); // active sat 101, 25 deg min elevation
    assert_eq!(handover.active_sat_id(), 101);

    // High elevation (50 deg): no handover
    let no_ho = handover
        .evaluate_handover(50.0, 102, 35.0)
        .expect("Evaluation passes");
    assert_eq!(no_ho, None);

    // Current satellite drops to 28 deg (near 25 deg threshold), rising sat 102 reaches 38 deg
    let ho_target = handover
        .evaluate_handover(28.0, 102, 38.0)
        .expect("Evaluation passes");
    assert_eq!(ho_target, Some(102));

    // Commit handover with make-before-break zero loss
    let new_active = handover.commit_handover().expect("Handover commits");
    assert_eq!(new_active, 102);
    assert_eq!(handover.active_sat_id(), 102);

    // 2. Canonical 208-byte wire descriptor roundtrip
    let desc = OrbitalRoutingDescriptor::new_signed(
        1,   // plane_id
        102, // sat_id
        FLAG_ISL_FORWARD_ACTIVE
            | FLAG_ISL_PORT_ACTIVE
            | FLAG_HANDOVER_PENDING
            | FLAG_DOPPLER_COMPENSATED,
        1_700_000_100,
        3500,
        4500,
        2500,
        -4800,
        3200,
        2100,
        -15_400,
        ground_station,
        103,  // next hop
        2,    // hop count
        3800, // 38.00 deg elevation
        &auth_key,
    );

    let wire = desc.to_bytes();
    assert_eq!(wire.len(), WIRE_LEN);
    assert_eq!(&wire[0..4], &ORBITAL_ROUTING_MAGIC);

    let parsed = OrbitalRoutingDescriptor::from_bytes(&wire, &auth_key)
        .expect("honest descriptor must decode");
    assert_eq!(parsed.plane_id, 1);
    assert_eq!(parsed.sat_id, 102);
    assert_eq!(parsed.doppler_shift_hz, -15_400);
    assert_eq!(parsed.next_hop_sat_id, 103);
    assert_eq!(parsed.elevation_deg_scaled, 3800);

    // Tamper detection
    let mut tampered = wire;
    tampered[12] ^= 0x01; // flip bit in epoch_time_s
    let err = OrbitalRoutingDescriptor::from_bytes(&tampered, &auth_key)
        .expect_err("tampered descriptor must be rejected");
    assert_eq!(err, OrbitalError::MacVerificationFailed);
}
