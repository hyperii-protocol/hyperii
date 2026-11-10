#![forbid(unsafe_code)]
//! Integration tests for Stage 138: Atmospheric Muon Tomography & Cosmic-Ray Scattering Extreme-Depth Geo-Positioning Mesh Engine.

use hyperii_crypto::HgeiV3;
use hyperii_hnx::muon_tomography_mesh::{
    DensityTomographyVoxelEntry, MuonTomographyMeshDescriptor, MuonTomographyMeshEngine,
    MuonTomographyMeshError, MuonTrackTrajectoryEntry, MAX_MUON_TOMOGRAPHY_LATENCY_NS,
    MAX_POSITION_FIX_PRECISION_MM, MIN_MUON_TRACKS, MUON_TOMOGRAPHY_MESH_MAGIC,
    MUON_TOMOGRAPHY_MESH_WIRE_LEN, PROFILE_BOREHOLE_SCINTILLATOR_ARRAY,
    PROFILE_COULOMB_SCATTERING_DENSITY, PROFILE_DEEP_OCEAN_CHERENKOV_MUON,
    PROFILE_TRANSMISSION_MUOGRAPHY,
};

fn make_hgei(seed: u8) -> HgeiV3 {
    HgeiV3([seed; 32])
}

fn sample_muon_tracks(count: usize) -> Vec<MuonTrackTrajectoryEntry> {
    (0..count)
        .map(|i| MuonTrackTrajectoryEntry {
            track_index: i as u32,
            zenith_angle_cdeg: ((i as u16) * 45) % 9000,
            azimuth_angle_cdeg: ((i as u16) * 90) % 36000,
            estimated_energy_gev: 80 + (i as u32 % 300),
            time_of_flight_ps: 18_000 + (i as u32 % 500),
            track_digest: [(((i + 1) * 37) & 0xFF) as u8; 32],
        })
        .collect()
}

fn sample_voxels(count: usize) -> Vec<DensityTomographyVoxelEntry> {
    (0..count)
        .map(|i| DensityTomographyVoxelEntry {
            voxel_id: i as u32,
            coordinate_x_m: (i as i32 % 10) * 10,
            coordinate_y_m: (i as i32 % 10) * 10,
            coordinate_z_m: -250 - (i as i32 * 20),
            density_g_per_cm3_permille: 2_700 + ((i as u16 % 5) * 50),
            voxel_digest: [(((i + 1) * 53) & 0xFF) as u8; 32],
        })
        .collect()
}

#[test]
fn integration_stage138_muon_tomography_mesh_lifecycle() {
    let mut engine = MuonTomographyMeshEngine::new(0);
    let surface = make_hgei(0x55);
    let subterranean = make_hgei(0x66);

    let tracks = sample_muon_tracks(MIN_MUON_TRACKS as usize);
    let voxels = sample_voxels(4);

    // Epoch 1: Transmission Muography
    let (desc1, wire1) = engine
        .execute_full_muon_tomography_mesh(
            PROFILE_TRANSMISSION_MUOGRAPHY,
            &tracks,
            300, // 300 m.w.e.
            &voxels,
            150,   // 1.50 deg
            40,    // 0.040 g/cm^3
            3_500, // 3.5 m precision
            850,   // 85.0% flux
            1,
            &surface.0,
            &subterranean.0,
        )
        .expect("epoch 1");
    assert_eq!(desc1.tomography_epoch, 1);
    assert_eq!(desc1.tomography_profile, PROFILE_TRANSMISSION_MUOGRAPHY);
    assert_eq!(desc1.muon_tracks, MIN_MUON_TRACKS);
    assert!(desc1.position_fix_precision_mm <= MAX_POSITION_FIX_PRECISION_MM);
    assert_eq!(desc1.magic, MUON_TOMOGRAPHY_MESH_MAGIC);
    let decoded1 = MuonTomographyMeshDescriptor::from_wire_bytes(&wire1).expect("decode 1");
    assert_eq!(decoded1, desc1);

    // Epoch 2: Multiple Coulomb Scattering
    let (desc2, wire2) = engine
        .execute_full_muon_tomography_mesh(
            PROFILE_COULOMB_SCATTERING_DENSITY,
            &tracks,
            1_200,
            &voxels,
            420,
            20,
            1_200,
            600,
            2,
            &surface.0,
            &subterranean.0,
        )
        .expect("epoch 2");
    assert_eq!(desc2.tomography_epoch, 2);
    assert_eq!(desc2.tomography_profile, PROFILE_COULOMB_SCATTERING_DENSITY);
    assert_ne!(
        desc1.latched_post_tomography_state_root,
        desc2.latched_post_tomography_state_root
    );
    let decoded2 = MuonTomographyMeshDescriptor::from_wire_bytes(&wire2).expect("decode 2");
    assert_eq!(decoded2, desc2);

    // Epoch 3: Borehole Scintillator Strip Detector Array
    let (desc3, wire3) = engine
        .execute_full_muon_tomography_mesh(
            PROFILE_BOREHOLE_SCINTILLATOR_ARRAY,
            &tracks,
            2_500,
            &voxels,
            650,
            15,
            800,
            450,
            3,
            &surface.0,
            &subterranean.0,
        )
        .expect("epoch 3");
    assert_eq!(desc3.tomography_epoch, 3);
    assert_eq!(
        desc3.tomography_profile,
        PROFILE_BOREHOLE_SCINTILLATOR_ARRAY
    );
    assert_ne!(
        desc2.latched_post_tomography_state_root,
        desc3.latched_post_tomography_state_root
    );
    let decoded3 = MuonTomographyMeshDescriptor::from_wire_bytes(&wire3).expect("decode 3");
    assert_eq!(decoded3, desc3);

    // Epoch 4: Deep-Ocean Cherenkov Optical Detector Mesh
    let (desc4, wire4) = engine
        .execute_full_muon_tomography_mesh(
            PROFILE_DEEP_OCEAN_CHERENKOV_MUON,
            &tracks,
            5_000,
            &voxels,
            850,
            12,
            500,
            300,
            4,
            &surface.0,
            &subterranean.0,
        )
        .expect("epoch 4");
    assert_eq!(desc4.tomography_epoch, 4);
    assert_eq!(desc4.tomography_profile, PROFILE_DEEP_OCEAN_CHERENKOV_MUON);
    assert_ne!(
        desc3.latched_post_tomography_state_root,
        desc4.latched_post_tomography_state_root
    );
    let decoded4 = MuonTomographyMeshDescriptor::from_wire_bytes(&wire4).expect("decode 4");
    assert_eq!(decoded4, desc4);
}

#[test]
fn integration_stage138_muon_tomography_mesh_tamper_matrix() {
    let mut engine = MuonTomographyMeshEngine::new(10);
    let surface = make_hgei(0x71);
    let subterranean = make_hgei(0x72);
    let tracks = sample_muon_tracks(64);
    let voxels = sample_voxels(2);

    let (desc, wire) = engine
        .execute_full_muon_tomography_mesh(
            PROFILE_TRANSMISSION_MUOGRAPHY,
            &tracks,
            800,
            &voxels,
            200,
            50,
            2_000,
            750,
            11,
            &surface.0,
            &subterranean.0,
        )
        .expect("setup descriptor");

    assert_eq!(wire.len(), MUON_TOMOGRAPHY_MESH_WIRE_LEN);
    assert!(desc.verify_mac().is_ok());

    // 16 critical wire offsets spanning header, telemetry, digests, endpoints, reserved, and MAC
    let critical_offsets = [0, 1, 4, 5, 6, 8, 12, 16, 20, 24, 36, 68, 100, 132, 164, 208];
    for &offset in &critical_offsets {
        let mut tampered = wire;
        tampered[offset] ^= 0x77;
        let res = MuonTomographyMeshDescriptor::from_wire_bytes(&tampered);
        assert!(
            res.is_err(),
            "Tamper at offset {offset} must trigger rejection"
        );
    }
}

#[test]
fn integration_stage138_muon_tomography_mesh_latency_and_regression() {
    let mut engine = MuonTomographyMeshEngine::new(30);
    let surface = make_hgei(0x81);
    let subterranean = make_hgei(0x82);
    let tracks = sample_muon_tracks(64);
    let voxels = sample_voxels(2);

    let (desc, _) = engine
        .execute_full_muon_tomography_mesh(
            PROFILE_TRANSMISSION_MUOGRAPHY,
            &tracks,
            600,
            &voxels,
            180,
            45,
            1_500,
            800,
            31,
            &surface.0,
            &subterranean.0,
        )
        .expect("execute mesh");

    // Latency SLO bounds
    assert!(desc.execution_latency_ns <= MAX_MUON_TOMOGRAPHY_LATENCY_NS);

    // Stale/regressed epoch rejection
    let regressed_err = engine.execute_full_muon_tomography_mesh(
        PROFILE_TRANSMISSION_MUOGRAPHY,
        &tracks,
        600,
        &voxels,
        180,
        45,
        1_500,
        800,
        30, // <= current epoch (31)
        &surface.0,
        &subterranean.0,
    );
    assert!(matches!(
        regressed_err,
        Err(MuonTomographyMeshError::NonMonotonicTomographyEpoch { .. })
    ));

    // Identical endpoints rejection
    let endpoint_err = engine.execute_full_muon_tomography_mesh(
        PROFILE_TRANSMISSION_MUOGRAPHY,
        &tracks,
        600,
        &voxels,
        180,
        45,
        1_500,
        800,
        32,
        &surface.0,
        &surface.0, // Identical
    );
    assert!(matches!(
        endpoint_err,
        Err(MuonTomographyMeshError::IdenticalEndpoints)
    ));

    // Position fix precision threshold violation (> 10,000 mm)
    let precision_err = engine.execute_full_muon_tomography_mesh(
        PROFILE_TRANSMISSION_MUOGRAPHY,
        &tracks,
        600,
        &voxels,
        180,
        45,
        15_000, // 15 m > 10 m threshold
        800,
        32,
        &surface.0,
        &subterranean.0,
    );
    assert!(matches!(
        precision_err,
        Err(MuonTomographyMeshError::PositionFixPrecisionExceeded { .. })
    ));
}
