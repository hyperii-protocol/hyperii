#![forbid(unsafe_code)]

use hyperii_crypto::HgeiV3;
use hyperii_hcs::differential_privacy::{
    ClientGradientEntry, DifferentialPrivacyDescriptor, DifferentialPrivacyEngine,
    DifferentialPrivacyError, DpNoiseInjectionEntry, DIFFERENTIAL_PRIVACY_MAGIC,
    DIFFERENTIAL_PRIVACY_WIRE_LEN, FLAG_ALL_DIFFERENTIAL_PRIVACY_STAGES,
    MECHANISM_DISCRETE_GEOMETRIC, MECHANISM_RENYI_GAUSSIAN, MECHANISM_TRUNCATED_LAPLACE,
    MECHANISM_ZK_SHUFFLE_LOCAL_DP,
};
use std::time::{Duration, Instant};

fn make_hgei(tag: u8) -> HgeiV3 {
    let mut b = [0u8; 32];
    b[0] = tag;
    b[15] = tag;
    b[31] = tag;
    HgeiV3(b)
}

#[test]
fn integration_stage129_differential_privacy_lifecycle() {
    let aggregator = make_hgei(0x11);
    let coordinator = make_hgei(0x22);
    let mut engine = DifferentialPrivacyEngine::new(0);

    let client_gradients = vec![
        ClientGradientEntry {
            client_index: 101,
            raw_l2_norm_millicents: 850,
            clipped_l2_norm_millicents: 850,
            gradient_shard_digest: [0xAA; 32],
        },
        ClientGradientEntry {
            client_index: 102,
            raw_l2_norm_millicents: 1500,
            clipped_l2_norm_millicents: 1000,
            gradient_shard_digest: [0xBB; 32],
        },
        ClientGradientEntry {
            client_index: 103,
            raw_l2_norm_millicents: 980,
            clipped_l2_norm_millicents: 980,
            gradient_shard_digest: [0xCC; 32],
        },
        ClientGradientEntry {
            client_index: 104,
            raw_l2_norm_millicents: 3200,
            clipped_l2_norm_millicents: 1000,
            gradient_shard_digest: [0xDD; 32],
        },
    ];

    let noise_entries = vec![
        DpNoiseInjectionEntry {
            tensor_layer_index: 1,
            noise_variance_millibps: 1250,
            zk_noise_proof_digest: [0x31; 32],
        },
        DpNoiseInjectionEntry {
            tensor_layer_index: 2,
            noise_variance_millibps: 1800,
            zk_noise_proof_digest: [0x32; 32],
        },
    ];

    // Epoch 1: Rényi Gaussian Mechanism
    let desc1 = engine
        .execute_full_aggregation(
            MECHANISM_RENYI_GAUSSIAN,
            1,
            &client_gradients,
            1000,
            &noise_entries,
            500,
            6,
            12500,
            aggregator,
            coordinator,
        )
        .expect("epoch 1 aggregation should succeed");

    assert_eq!(desc1.aggregation_epoch, 1);
    assert_eq!(desc1.privacy_mechanism, MECHANISM_RENYI_GAUSSIAN);
    assert_eq!(desc1.participating_clients, 4);
    assert_eq!(desc1.stage_flags, FLAG_ALL_DIFFERENTIAL_PRIVACY_STAGES);

    let wire1 = desc1.to_wire_bytes();
    assert_eq!(wire1.len(), DIFFERENTIAL_PRIVACY_WIRE_LEN);
    assert_eq!(&wire1[0..4], &DIFFERENTIAL_PRIVACY_MAGIC);

    let parsed1 = DifferentialPrivacyDescriptor::from_wire_bytes(&wire1).expect("parse wire1");
    assert_eq!(parsed1, desc1);
    assert!(parsed1.verify_mac().is_ok());

    // Epoch 2: Truncated Laplace Mechanism
    let desc2 = engine
        .execute_full_aggregation(
            MECHANISM_TRUNCATED_LAPLACE,
            2,
            &client_gradients,
            1000,
            &noise_entries,
            1000,
            5,
            10000,
            aggregator,
            coordinator,
        )
        .expect("epoch 2 aggregation should succeed");
    assert_eq!(desc2.aggregation_epoch, 2);
    assert_eq!(desc2.privacy_mechanism, MECHANISM_TRUNCATED_LAPLACE);
    assert_ne!(
        desc1.post_aggregation_state_root,
        desc2.post_aggregation_state_root
    );

    // Epoch 3: Discrete Geometric Mechanism
    let desc3 = engine
        .execute_full_aggregation(
            MECHANISM_DISCRETE_GEOMETRIC,
            3,
            &client_gradients,
            1000,
            &noise_entries,
            2000,
            7,
            15000,
            aggregator,
            coordinator,
        )
        .expect("epoch 3 aggregation should succeed");
    assert_eq!(desc3.aggregation_epoch, 3);
    assert_eq!(desc3.privacy_mechanism, MECHANISM_DISCRETE_GEOMETRIC);
    assert_ne!(
        desc2.post_aggregation_state_root,
        desc3.post_aggregation_state_root
    );

    // Epoch 4: Zero-Knowledge Shuffle-Model Local Differential Privacy
    let desc4 = engine
        .execute_full_aggregation(
            MECHANISM_ZK_SHUFFLE_LOCAL_DP,
            4,
            &client_gradients,
            1000,
            &noise_entries,
            4000,
            8,
            20000,
            aggregator,
            coordinator,
        )
        .expect("epoch 4 aggregation should succeed");
    assert_eq!(desc4.aggregation_epoch, 4);
    assert_eq!(desc4.privacy_mechanism, MECHANISM_ZK_SHUFFLE_LOCAL_DP);
    assert_ne!(
        desc3.post_aggregation_state_root,
        desc4.post_aggregation_state_root
    );
}

#[test]
#[allow(clippy::type_complexity)]
fn integration_stage129_differential_privacy_16_point_tamper_matrix() {
    let aggregator = make_hgei(0x33);
    let coordinator = make_hgei(0x44);
    let mut engine = DifferentialPrivacyEngine::new(0);

    let client_gradients = vec![
        ClientGradientEntry {
            client_index: 1,
            raw_l2_norm_millicents: 500,
            clipped_l2_norm_millicents: 500,
            gradient_shard_digest: [0x55; 32],
        },
        ClientGradientEntry {
            client_index: 2,
            raw_l2_norm_millicents: 800,
            clipped_l2_norm_millicents: 800,
            gradient_shard_digest: [0x66; 32],
        },
    ];

    let noise_entries = vec![DpNoiseInjectionEntry {
        tensor_layer_index: 0,
        noise_variance_millibps: 1000,
        zk_noise_proof_digest: [0x77; 32],
    }];

    let base_desc = engine
        .execute_full_aggregation(
            MECHANISM_RENYI_GAUSSIAN,
            1,
            &client_gradients,
            1000,
            &noise_entries,
            1000,
            5,
            10000,
            aggregator,
            coordinator,
        )
        .expect("base descriptor");

    let canonical_wire = base_desc.to_wire_bytes();
    assert_eq!(canonical_wire.len(), DIFFERENTIAL_PRIVACY_WIRE_LEN);

    // 16 distinct tamper vectors
    let tamper_cases: Vec<(&str, Box<dyn Fn(&mut [u8; DIFFERENTIAL_PRIVACY_WIRE_LEN])>)> = vec![
        ("01_magic_corrupted", Box::new(|w| w[0] ^= 0xFF)),
        ("02_version_unsupported", Box::new(|w| w[4] = 99)),
        ("03_stage_flags_invalid", Box::new(|w| w[5] = 0x01)),
        (
            "04_mechanism_unsupported",
            Box::new(|w| {
                w[6] = 0x99;
                w[7] = 0x00;
            }),
        ),
        (
            "05_epoch_zero",
            Box::new(|w| {
                w[8] = 0;
                w[9] = 0;
                w[10] = 0;
                w[11] = 0;
            }),
        ),
        (
            "06_participating_clients_low",
            Box::new(|w| {
                w[12] = 1; // min is 2
                w[13] = 0;
                w[14] = 0;
                w[15] = 0;
            }),
        ),
        (
            "07_l2_clip_norm_zero",
            Box::new(|w| {
                w[16] = 0;
                w[17] = 0;
                w[18] = 0;
                w[19] = 0;
            }),
        ),
        (
            "08_epsilon_zero",
            Box::new(|w| {
                w[20] = 0;
                w[21] = 0;
            }),
        ),
        (
            "09_delta_log10_neg_low",
            Box::new(|w| {
                w[22] = 3; // min is 5
                w[23] = 0;
            }),
        ),
        (
            "10_noise_scale_sigma_zero",
            Box::new(|w| {
                w[24] = 0;
                w[25] = 0;
                w[26] = 0;
                w[27] = 0;
            }),
        ),
        ("11_aggregator_node_mutated", Box::new(|w| w[40] ^= 0x01)),
        ("12_model_coordinator_mutated", Box::new(|w| w[72] ^= 0x02)),
        ("13_clipped_root_mutated", Box::new(|w| w[105] ^= 0x04)),
        ("14_noise_digest_mutated", Box::new(|w| w[140] ^= 0x08)),
        ("15_reserved_padding_non_zero", Box::new(|w| w[198] = 0x01)),
        ("16_mac_signature_corrupted", Box::new(|w| w[239] ^= 0xAA)),
    ];

    assert_eq!(tamper_cases.len(), 16);

    for (name, mutator) in tamper_cases {
        let mut corrupted = canonical_wire;
        mutator(&mut corrupted);
        let result = DifferentialPrivacyDescriptor::from_wire_bytes(&corrupted);
        assert!(
            result.is_err(),
            "Tamper vector '{name}' must be rejected by from_wire_bytes"
        );
    }
}

#[test]
fn integration_stage129_differential_privacy_slo_latency_and_epoch_regression() {
    let aggregator = make_hgei(0x55);
    let coordinator = make_hgei(0x66);
    let mut engine = DifferentialPrivacyEngine::new(10);

    let client_gradients = vec![
        ClientGradientEntry {
            client_index: 0,
            raw_l2_norm_millicents: 400,
            clipped_l2_norm_millicents: 400,
            gradient_shard_digest: [0x11; 32],
        },
        ClientGradientEntry {
            client_index: 1,
            raw_l2_norm_millicents: 600,
            clipped_l2_norm_millicents: 600,
            gradient_shard_digest: [0x22; 32],
        },
    ];

    let noise = vec![DpNoiseInjectionEntry {
        tensor_layer_index: 0,
        noise_variance_millibps: 100,
        zk_noise_proof_digest: [0x33; 32],
    }];

    // Monotonic epoch regression rejection
    let err_regress = engine.execute_full_aggregation(
        MECHANISM_RENYI_GAUSSIAN,
        10, // equal to current
        &client_gradients,
        1000,
        &noise,
        1000,
        5,
        10000,
        aggregator,
        coordinator,
    );
    assert!(matches!(
        err_regress,
        Err(DifferentialPrivacyError::InvalidEpochProgression {
            previous: 10,
            attempted: 10
        })
    ));

    // Latency SLO exceeded simulation
    let root = engine
        .execute_step1_clip_client_gradients(&client_gradients, 1000)
        .expect("step 1");
    let noise_dig = engine
        .execute_step2_inject_calibrated_noise(&noise, MECHANISM_RENYI_GAUSSIAN, 1000, 5, 10000)
        .expect("step 2");

    let simulated_past_instant = Instant::now()
        .checked_sub(Duration::from_millis(15))
        .unwrap_or_else(Instant::now);

    let err_latency = engine.execute_step3_latch_dp_aggregation_state(
        MECHANISM_RENYI_GAUSSIAN,
        11,
        2,
        1000,
        1000,
        5,
        10000,
        aggregator,
        coordinator,
        root,
        noise_dig,
        simulated_past_instant,
    );
    assert!(matches!(
        err_latency,
        Err(DifferentialPrivacyError::LatencySloExceeded { .. })
    ));
}
