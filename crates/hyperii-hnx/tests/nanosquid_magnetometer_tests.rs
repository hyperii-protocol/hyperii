#![forbid(unsafe_code)]
//! Integration tests for Stage 154: Micro-Kelvin Superconducting Kinetic Inductance Magnetometer (SQUID-on-Tip / Nano-SQUID) Scanning Mesh Engine.

use hyperii_hnx::{
    make_test_nanosquid_node, NanoscaleMagneticFluxEntry, NanosquidCalibrationEntry,
    NanosquidMagnetometerDescriptor, NanosquidMagnetometerEngine, NanosquidMagnetometerError,
    FLAG_ALL_NANOSQUID_STAGES, MAX_CRITICAL_CURRENT_UA, MAX_FIELD_SENSITIVITY_PT,
    MAX_FLUX_SENSITIVITY_NPHI0, MAX_LOOP_DIAMETER_NM, MAX_NANOSQUID_LATENCY_NS,
    MAX_SCAN_CLEARANCE_NM, MAX_SCAN_PIXELS, MAX_SPIN_SENSITIVITY_BOHR, MIN_CRITICAL_CURRENT_UA,
    MIN_FIELD_SENSITIVITY_PT, MIN_FLUX_SENSITIVITY_NPHI0, MIN_LOOP_DIAMETER_NM,
    MIN_SCAN_CLEARANCE_NM, MIN_SCAN_PIXELS, MIN_SPIN_SENSITIVITY_BOHR,
    NANOSQUID_MAGNETOMETER_MAGIC, NANOSQUID_MAGNETOMETER_WIRE_LEN,
    PROFILE_HIGH_TC_YBCO_GRAIN_BOUNDARY_SQUID, PROFILE_PLANAR_NB_NANOSQUID_ARRAY,
    PROFILE_QUARTZ_CAPILLARY_SQUID_ON_TIP, PROFILE_TOPOLOGICAL_VORTEX_MICROSCOPY_PROBE,
};
use std::time::Instant;

fn sample_calibration_entries(count: usize) -> Vec<NanosquidCalibrationEntry> {
    (0..count)
        .map(|i| NanosquidCalibrationEntry {
            pixel_index: i as u32,
            loop_diameter_nm: 100 + ((i as u32 % 25) * 10),
            critical_current_ua: 60 + ((i as u32 % 20) * 5),
            flux_sensitivity_nphi0: 550 + ((i as u32 % 30) * 50),
            field_sensitivity_pt: 220 + ((i as u32 % 15) * 20),
            calibration_digest: [(((i + 1) * 47) & 0xFF) as u8; 32],
        })
        .collect()
}

fn sample_telemetry_readings(count: usize) -> Vec<NanoscaleMagneticFluxEntry> {
    (0..count)
        .map(|i| NanoscaleMagneticFluxEntry {
            sample_index: i as u32,
            spin_sensitivity_bohr: 6 + ((i as u32 % 15) * 2),
            scan_clearance_nm: 25 + ((i as u32 % 20) * 5),
            local_vortex_vorticity_permille: 520 + ((i as u32 % 12) * 25),
            thermal_dissipation_pw: 120 + (i as u16 % 50),
            hall_potential_uv: 60 + (i as u16 % 20),
        })
        .collect()
}

#[test]
fn integration_stage154_nanosquid_magnetometer_lifecycle() {
    let scanner_node = make_test_nanosquid_node(0x14);
    let target_node = make_test_nanosquid_node(0x24);

    let seed_key = [0x6Fu8; 32];
    let engine = NanosquidMagnetometerEngine::new(&seed_key);

    let profiles = [
        PROFILE_QUARTZ_CAPILLARY_SQUID_ON_TIP,
        PROFILE_PLANAR_NB_NANOSQUID_ARRAY,
        PROFILE_HIGH_TC_YBCO_GRAIN_BOUNDARY_SQUID,
        PROFILE_TOPOLOGICAL_VORTEX_MICROSCOPY_PROBE,
    ];

    let mut prev_root = [0x15u8; 32];
    let mut epoch = 0u32;

    for &profile in &profiles {
        epoch += 1;
        let cals = sample_calibration_entries(48);
        let readings = sample_telemetry_readings(48);

        let desc = engine
            .execute_full_nanosquid_lifecycle(
                epoch - 1,
                epoch,
                profile,
                &cals,
                &readings,
                &scanner_node,
                &target_node,
                &prev_root,
            )
            .expect("Lifecycle execution should succeed");

        assert_eq!(desc.magic, NANOSQUID_MAGNETOMETER_MAGIC);
        assert_eq!(desc.flags, FLAG_ALL_NANOSQUID_STAGES);
        assert_eq!(desc.nanosquid_profile, profile);
        assert_eq!(desc.scan_epoch, epoch);
        assert_eq!(desc.pixel_count, 48);
        assert!(desc.pixel_count >= MIN_SCAN_PIXELS);
        assert!(desc.pixel_count <= MAX_SCAN_PIXELS);
        assert!(desc.loop_diameter_nm >= MIN_LOOP_DIAMETER_NM);
        assert!(desc.loop_diameter_nm <= MAX_LOOP_DIAMETER_NM);
        assert!(desc.critical_current_ua >= MIN_CRITICAL_CURRENT_UA);
        assert!(desc.critical_current_ua <= MAX_CRITICAL_CURRENT_UA);
        assert!(desc.flux_sensitivity_nphi0 >= MIN_FLUX_SENSITIVITY_NPHI0);
        assert!(desc.flux_sensitivity_nphi0 <= MAX_FLUX_SENSITIVITY_NPHI0);
        assert!(desc.field_sensitivity_pt >= MIN_FIELD_SENSITIVITY_PT);
        assert!(desc.field_sensitivity_pt <= MAX_FIELD_SENSITIVITY_PT);
        assert!(desc.spin_sensitivity_bohr >= MIN_SPIN_SENSITIVITY_BOHR);
        assert!(desc.spin_sensitivity_bohr <= MAX_SPIN_SENSITIVITY_BOHR);
        assert!(desc.scan_clearance_nm >= MIN_SCAN_CLEARANCE_NM);
        assert!(desc.scan_clearance_nm <= MAX_SCAN_CLEARANCE_NM);
        assert!(desc.execution_latency_ns <= MAX_NANOSQUID_LATENCY_NS);

        let wire = desc.to_bytes();
        assert_eq!(wire.len(), NANOSQUID_MAGNETOMETER_WIRE_LEN);

        let parsed = NanosquidMagnetometerDescriptor::from_bytes(&wire, engine.mac_key())
            .expect("Wire decoding and MAC verification must pass");
        assert_eq!(desc, parsed);

        prev_root = desc.latched_post_scan_state_root;
    }
}

#[test]
fn integration_stage154_nanosquid_magnetometer_tamper_matrix() {
    let scanner_node = make_test_nanosquid_node(0x34);
    let target_node = make_test_nanosquid_node(0x44);

    let seed_key = [0x8Eu8; 32];
    let engine = NanosquidMagnetometerEngine::new(&seed_key);

    let cals = sample_calibration_entries(32);
    let readings = sample_telemetry_readings(32);
    let prev_root = [0x26u8; 32];

    let desc = engine
        .execute_full_nanosquid_lifecycle(
            0,
            1,
            PROFILE_QUARTZ_CAPILLARY_SQUID_ON_TIP,
            &cals,
            &readings,
            &scanner_node,
            &target_node,
            &prev_root,
        )
        .expect("Nano-SQUID setup should succeed");

    let wire = desc.to_bytes();

    let tamper_offsets: [usize; 16] = [
        0,   // Magic byte 0
        2,   // Magic byte 2
        4,   // Version byte
        5,   // Flags byte
        6,   // Nano-SQUID profile byte
        9,   // Scan epoch byte
        13,  // Pixel count byte
        17,  // Loop diameter byte
        21,  // Critical current byte
        25,  // Flux sensitivity byte
        29,  // Field sensitivity byte
        33,  // Spin sensitivity byte
        37,  // Clearance byte
        49,  // Scanner master HGEI byte
        81,  // Target telemetry HGEI byte
        220, // MAC signature byte
    ];

    for &offset in &tamper_offsets {
        let mut tampered = wire;
        tampered[offset] ^= 0x55;
        let res = NanosquidMagnetometerDescriptor::from_bytes(&tampered, engine.mac_key());
        assert!(
            res.is_err(),
            "Decryption/verification must reject tampered byte at offset {offset}"
        );
    }
}

#[test]
fn integration_stage154_nanosquid_magnetometer_latency_and_regression() {
    let scanner_node = make_test_nanosquid_node(0x74);
    let target_node = make_test_nanosquid_node(0x84);

    let seed_key = [0x9Fu8; 32];
    let engine = NanosquidMagnetometerEngine::new(&seed_key);

    let cals = sample_calibration_entries(32);
    let readings = sample_telemetry_readings(32);
    let prev_root = [0x37u8; 32];

    let start = Instant::now();
    let desc = engine
        .execute_full_nanosquid_lifecycle(
            0,
            1,
            PROFILE_TOPOLOGICAL_VORTEX_MICROSCOPY_PROBE,
            &cals,
            &readings,
            &scanner_node,
            &target_node,
            &prev_root,
        )
        .expect("Nano-SQUID lifecycle must succeed");
    let elapsed = start.elapsed();

    assert!(
        elapsed.as_nanos() as u64 <= MAX_NANOSQUID_LATENCY_NS,
        "Total runtime ({:?}) must be under 10.0ms SLO budget",
        elapsed
    );
    assert!(desc.execution_latency_ns <= MAX_NANOSQUID_LATENCY_NS);

    // Endpoint collision regression
    let collision_err = engine.execute_full_nanosquid_lifecycle(
        0,
        1,
        PROFILE_TOPOLOGICAL_VORTEX_MICROSCOPY_PROBE,
        &cals,
        &readings,
        &scanner_node,
        &scanner_node,
        &prev_root,
    );
    assert!(matches!(
        collision_err,
        Err(NanosquidMagnetometerError::EndpointCollision(_))
    ));

    // Non-monotonic epoch regression
    let epoch_err = engine.execute_full_nanosquid_lifecycle(
        10,
        10,
        PROFILE_TOPOLOGICAL_VORTEX_MICROSCOPY_PROBE,
        &cals,
        &readings,
        &scanner_node,
        &target_node,
        &prev_root,
    );
    assert!(matches!(
        epoch_err,
        Err(NanosquidMagnetometerError::NonMonotonicEpoch { .. })
    ));
}
