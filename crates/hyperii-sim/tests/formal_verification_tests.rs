#![forbid(unsafe_code)]
//! Integration Test Suite: CI-Bound TLA+ Trace Equivalence & Formal Verification (Stage 33)

use hyperii_sim::{
    run_deterministic_simulation_with_trace, verify_simulation_trace_against_tlaplus, HlogEvent,
    HlogTrace, TlaTraceValidator, TlaViolation, HLOG_MAGIC, HLOG_VERSION,
};

#[test]
fn integration_tla_trace_wire_codec_and_checksum_integrity() {
    let events = vec![
        HlogEvent::InitState {
            timestamp_us: 1000,
            p0_limit: 65536,
            p1_limit: 1048576,
            p2_limit: 8388608,
            p3_limit: 16777216,
            max_fence: 1000,
        },
        HlogEvent::AcquireCredit {
            step: 0,
            pool: 1,
            amount: 256,
            success: true,
        },
        HlogEvent::ReleaseCredit {
            step: 0,
            pool: 1,
            amount: 256,
            success: true,
        },
        HlogEvent::FlipCommit {
            step: 0,
            idem_key: 42,
            offered_fence: 10,
            current_fence: 9,
            accepted: true,
        },
    ];

    let trace = HlogTrace::new(1337, events.clone());
    assert_eq!(&trace.magic, HLOG_MAGIC);
    assert_eq!(trace.version, HLOG_VERSION);
    assert_eq!(trace.seed, 1337);

    let wire = trace.encode();
    let decoded = HlogTrace::decode(&wire).expect("Decode valid .hlog trace");
    assert_eq!(trace, decoded);

    // Corrupt 1 byte in the wire payload -> must fail with ChecksumMismatch
    let mut corrupted = wire.clone();
    corrupted[15] ^= 0xFF;
    let err = HlogTrace::decode(&corrupted);
    assert!(err.is_err());
}

#[test]
fn integration_simulation_produces_valid_tla_trace() {
    // Run deterministic simulation and obtain execution trace
    let (report, trace) = run_deterministic_simulation_with_trace(42, 1000);
    assert!(report.all_invariants_held);
    assert!(trace.events.len() > 1000);

    // Verify against formal TLA+ model
    let attestation =
        verify_simulation_trace_against_tlaplus(&trace).expect("TLA+ trace validation must pass");
    assert_eq!(attestation.seed, 42);
    assert!(attestation.cpcp_isolation_verified);
    assert!(attestation.flip_strictly_once_verified);
    assert!(attestation.all_invariants_held);
    assert!(attestation.total_events_checked > 1000);
}

#[test]
fn integration_tla_validator_rejects_cpcp_overdraw() {
    let mut validator = TlaTraceValidator::new();

    // Trace that attempts to overdraw P0 pool beyond 64 KiB
    let events = vec![
        HlogEvent::InitState {
            timestamp_us: 0,
            p0_limit: 65536,
            p1_limit: 1048576,
            p2_limit: 8388608,
            p3_limit: 16777216,
            max_fence: 1000,
        },
        HlogEvent::AcquireCredit {
            step: 1,
            pool: 0,
            amount: 70000, // Exceeds P0 limit!
            success: true,
        },
    ];

    let trace = HlogTrace::new(99, events);
    let res = validator.verify_trace(&trace);
    assert!(matches!(
        res,
        Err(TlaViolation::CpcpCapacityOverdraw { .. })
    ));
}

#[test]
fn integration_tla_validator_rejects_stale_zombie_fence() {
    let mut validator = TlaTraceValidator::new();

    // Trace where a zombie replica with fence 5 is accepted after fence 10 has already committed
    let events = vec![
        HlogEvent::InitState {
            timestamp_us: 0,
            p0_limit: 65536,
            p1_limit: 1048576,
            p2_limit: 8388608,
            p3_limit: 16777216,
            max_fence: 1000,
        },
        HlogEvent::FlipCommit {
            step: 1,
            idem_key: 100,
            offered_fence: 10,
            current_fence: 0,
            accepted: true,
        },
        HlogEvent::FlipCommit {
            step: 2,
            idem_key: 100,
            offered_fence: 5, // Stale zombie fence!
            current_fence: 10,
            accepted: true, // Illegal acceptance!
        },
    ];

    let trace = HlogTrace::new(100, events);
    let res = validator.verify_trace(&trace);
    assert!(matches!(
        res,
        Err(TlaViolation::StaleZombieFenceCommitted { .. })
    ));
}
