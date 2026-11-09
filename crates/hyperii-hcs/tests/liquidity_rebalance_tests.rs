//! Stage 102 Integration Tests: Cross-Sovereign Liquidity Rebalancing & Atomic Multi-Token Clearinghouse
//!
//! Validates:
//! 1. Multi-channel liquidity reservation, closed-loop netting, and settlement lifecycle.
//! 2. 16-point single-bit flip tamper matrix rejecting all corrupted wire descriptors.
//! 3. Latency SLO bound (<10.0 ms) and monotonic epoch progression.

#![forbid(unsafe_code)]

use hyperii_crypto::HgeiV3;
use hyperii_hcs::liquidity_rebalance::{
    ChannelReserveCommitment, LiquidityRebalanceDescriptor, LiquidityRebalanceEngine,
    LiquidityRebalanceError, NettingDelta, FLAG_ALL_COMPLETED as LIQ_FLAG_ALL_COMPLETED,
    LIQUIDITY_REBALANCE_MAGIC, LIQUIDITY_REBALANCE_WIRE_LEN, MAX_REBALANCE_LATENCY_NS,
    MIN_REBALANCE_CHANNELS,
};

#[test]
fn integration_stage102_multi_channel_rebalance_lifecycle() {
    let auth_key = [0x44u8; 32];
    let clearinghouse = HgeiV3([0xC0u8; 32]);
    let mut engine = LiquidityRebalanceEngine::new(clearinghouse, auth_key);

    let ch1 = [0x11u8; 32];
    let ch2 = [0x22u8; 32];
    let ch3 = [0x33u8; 32];
    let ch4 = [0x44u8; 32];

    // Step 1: Reserves commitment (enforcing >= 150% ratio)
    let reserves = vec![
        ChannelReserveCommitment {
            channel_id: ch1,
            collateral_cents: 500_000,
            borrowed_cents: 200_000, // 250%
        },
        ChannelReserveCommitment {
            channel_id: ch2,
            collateral_cents: 300_000,
            borrowed_cents: 150_000, // 200%
        },
        ChannelReserveCommitment {
            channel_id: ch3,
            collateral_cents: 800_000,
            borrowed_cents: 400_000, // 200%
        },
        ChannelReserveCommitment {
            channel_id: ch4,
            collateral_cents: 200_000,
            borrowed_cents: 100_000, // 200%
        },
    ];
    let reserve_root = engine
        .execute_step1_commit_channel_reserves(&reserves)
        .expect("step 1 reserve commitment");
    assert_ne!(reserve_root, [0u8; 32]);

    // Step 2: Multilateral netting (+100k, +50k, -120k, -30k = 0)
    let deltas = vec![
        NettingDelta {
            channel_id: ch1,
            delta_cents: 100_000,
        },
        NettingDelta {
            channel_id: ch2,
            delta_cents: 50_000,
        },
        NettingDelta {
            channel_id: ch3,
            delta_cents: -120_000,
        },
        NettingDelta {
            channel_id: ch4,
            delta_cents: -30_000,
        },
    ];
    let (netting_digest, solvency_root, cleared_volume) = engine
        .execute_step2_multilateral_netting(&deltas, &reserve_root)
        .expect("step 2 multilateral netting");
    assert_eq!(cleared_volume, 150_000);
    assert_ne!(netting_digest, [0u8; 32]);
    assert_ne!(solvency_root, [0u8; 32]);

    // Step 3: Activate settlement
    let batch_uuid = [0x77u8; 16];
    let desc = engine
        .execute_step3_activate_rebalance_settlement(
            10,
            reserves.len() as u16,
            cleared_volume,
            1_700_000_123_456,
            reserve_root,
            netting_digest,
            solvency_root,
            batch_uuid,
        )
        .expect("step 3 settlement");

    assert_eq!(desc.magic, LIQUIDITY_REBALANCE_MAGIC);
    assert_eq!(desc.version, 1);
    assert_eq!(desc.stage_flags, LIQ_FLAG_ALL_COMPLETED);
    assert_eq!(desc.participating_channel_count, 4);
    assert_eq!(desc.rebalance_epoch, 10);
    assert_eq!(desc.cleared_volume_cents, 150_000);
    assert!(desc.execution_latency_ns < MAX_REBALANCE_LATENCY_NS);

    assert!(engine.verify_rebalance_descriptor(&desc).is_ok());
}

#[test]
fn integration_stage102_liquidity_rebalance_16_point_tamper_matrix() {
    let auth_key = [0x55u8; 32];
    let clearinghouse = HgeiV3([0xD0u8; 32]);
    let mut engine = LiquidityRebalanceEngine::new(clearinghouse, auth_key);

    let ch1 = [0x01u8; 32];
    let ch2 = [0x02u8; 32];
    let reserves = vec![
        ChannelReserveCommitment {
            channel_id: ch1,
            collateral_cents: 300_000,
            borrowed_cents: 100_000,
        },
        ChannelReserveCommitment {
            channel_id: ch2,
            collateral_cents: 400_000,
            borrowed_cents: 200_000,
        },
    ];
    let reserve_root = engine
        .execute_step1_commit_channel_reserves(&reserves)
        .unwrap();

    let deltas = vec![
        NettingDelta {
            channel_id: ch1,
            delta_cents: 25_000,
        },
        NettingDelta {
            channel_id: ch2,
            delta_cents: -25_000,
        },
    ];
    let (netting_digest, solvency_root, cleared_volume) = engine
        .execute_step2_multilateral_netting(&deltas, &reserve_root)
        .unwrap();

    let desc = engine
        .execute_step3_activate_rebalance_settlement(
            1,
            reserves.len() as u16,
            cleared_volume,
            1_700_000_000_000,
            reserve_root,
            netting_digest,
            solvency_root,
            [0x88u8; 16],
        )
        .unwrap();

    let canonical_bytes = desc.to_bytes();
    assert_eq!(canonical_bytes.len(), LIQUIDITY_REBALANCE_WIRE_LEN);

    // 16 points across the 240-byte wire frame:
    let tamper_offsets = [
        0,   // magic[0]
        3,   // magic[3]
        4,   // version
        5,   // stage_flags
        7,   // participating_channel_count[1]
        11,  // rebalance_epoch[3]
        15,  // cleared_volume_cents[3]
        23,  // settlement_timestamp_ns[7]
        31,  // execution_latency_ns[7]
        45,  // clearinghouse_node_hgei[13]
        75,  // collateral_reserve_root[11]
        110, // multilateral_netting_digest[14]
        140, // zk_solvency_proof_root[12]
        175, // post_rebalance_state_root[15]
        200, // rebalance_batch_uuid[8]
        239, // mac[31]
    ];

    assert_eq!(tamper_offsets.len(), 16);

    for &offset in &tamper_offsets {
        let mut tampered = canonical_bytes;
        tampered[offset] ^= 0x01; // single-bit flip

        let decode_result = LiquidityRebalanceDescriptor::from_bytes(&tampered);
        match decode_result {
            Ok(tampered_desc) => {
                let verify_result = engine.verify_rebalance_descriptor(&tampered_desc);
                assert!(
                    verify_result.is_err(),
                    "Tampered offset {} should fail verification, but passed!",
                    offset
                );
            }
            Err(_) => {
                // Rejected immediately at wire decoder level (e.g., magic/version/flags)
            }
        }
    }
}

#[test]
fn integration_stage102_liquidity_rebalance_latency_slo_and_regression_enforcement() {
    let auth_key = [0x66u8; 32];
    let clearinghouse = HgeiV3([0xE0u8; 32]);
    let mut engine = LiquidityRebalanceEngine::new(clearinghouse, auth_key);

    let ch1 = [0x10u8; 32];
    let ch2 = [0x20u8; 32];
    let reserves = vec![
        ChannelReserveCommitment {
            channel_id: ch1,
            collateral_cents: 600_000,
            borrowed_cents: 200_000,
        },
        ChannelReserveCommitment {
            channel_id: ch2,
            collateral_cents: 600_000,
            borrowed_cents: 200_000,
        },
    ];
    assert!(reserves.len() >= MIN_REBALANCE_CHANNELS);

    let reserve_root = engine
        .execute_step1_commit_channel_reserves(&reserves)
        .unwrap();
    let deltas = vec![
        NettingDelta {
            channel_id: ch1,
            delta_cents: 10_000,
        },
        NettingDelta {
            channel_id: ch2,
            delta_cents: -10_000,
        },
    ];
    let (netting_digest, solvency_root, cleared_volume) = engine
        .execute_step2_multilateral_netting(&deltas, &reserve_root)
        .unwrap();

    // Monotonic epoch advancement
    for epoch in 1..=10 {
        let desc = engine
            .execute_step3_activate_rebalance_settlement(
                epoch,
                reserves.len() as u16,
                cleared_volume,
                1_700_000_000_000 + (epoch as u64) * 1000,
                reserve_root,
                netting_digest,
                solvency_root,
                [epoch as u8; 16],
            )
            .expect("advancing epoch");
        assert_eq!(desc.rebalance_epoch, epoch);
        assert!(desc.execution_latency_ns < MAX_REBALANCE_LATENCY_NS);
    }

    // Monotonic regression rejection
    assert_eq!(
        engine.execute_step3_activate_rebalance_settlement(
            10, // equal to last
            reserves.len() as u16,
            cleared_volume,
            1_700_000_000_000,
            reserve_root,
            netting_digest,
            solvency_root,
            [0x99u8; 16],
        ),
        Err(LiquidityRebalanceError::InvalidEpochProgression {
            previous: 10,
            attempted: 10,
        })
    );
}
