#![forbid(unsafe_code)]
//! Integration Test Suite: `hyperii-sim` Deterministic Chaos Reproducibility

use hyperii_sim::{run_deterministic_simulation, run_in_process_fuzz_campaign};

#[test]
fn integration_chaos_simulator_deterministic_across_runs() {
    let r1 = run_deterministic_simulation(1337, 1000);
    let r2 = run_deterministic_simulation(1337, 1000);
    assert_eq!(r1.seed, r2.seed);
    assert_eq!(r1.total_packets_simulated, r2.total_packets_simulated);
    assert_eq!(r1.forged_mahe_chunks_blocked, r2.forged_mahe_chunks_blocked);
    assert_eq!(r1.vm_rollbacks_healed, r2.vm_rollbacks_healed);
    assert!(r1.all_invariants_held);
}

#[test]
fn integration_in_process_fuzz_campaign_zero_panics() {
    let f = run_in_process_fuzz_campaign(2026, 2_500);
    assert_eq!(f.total_fuzz_inputs, 10_000);
    assert_eq!(f.panics_or_violations, 0);
}

#[test]
fn integration_xdp_line_rate_chaos_invariants() {
    let res = hyperii_xdp::XdpLineRateBenchmark::run(10_000);
    assert!(res.xdp_latency_ns > 0.0);
    assert!(res.xdp_throughput_mpps > 0.5);
    assert!(res.speedup_factor > 0.0);
}
