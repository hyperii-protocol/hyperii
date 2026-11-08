#![forbid(unsafe_code)]
//! Integration Test Suite: Stage 81 Automated Multi-Cloud Kubernetes & Edge Ingress Orchestration (CONF-063)

use hyperii_bridge::cloud_orchestration::{
    CloudOrchestrationDescriptor, CloudOrchestrationEngine, ALL_CLOUD_PROVIDERS,
    CLOUD_ORCHESTRATION_MAGIC, CLOUD_PROVIDER_AWS, CLOUD_PROVIDER_AZURE, CLOUD_PROVIDER_CLOUDFLARE,
    CLOUD_PROVIDER_GCP, FLAG_EBPF_XDP_ATTACHED, FLAG_HPA_AUTOSCALING_ENGAGED,
    FLAG_K8S_HELM_PROVISIONED, FLAG_TERRAFORM_ANYCAST_ACTIVE, WIRE_LEN,
};
use hyperii_crypto::HgeiV3;

#[test]
fn integration_stage81_cloud_orchestration_descriptor_codec_and_tamper() {
    let auth_key = [0x5Au8; 32];
    let authority = HgeiV3([0xAAu8; 32]);
    let engine = CloudOrchestrationEngine::new(auth_key, authority);

    let desc = engine
        .run_full_cloud_orchestration(
            64,
            ALL_CLOUD_PROVIDERS,
            10_000_000,
            1_450_000,
            1_720_000_000_000_000_000,
        )
        .expect("orchestration walkthrough succeeds");

    assert_eq!(desc.magic, CLOUD_ORCHESTRATION_MAGIC);
    assert_eq!(desc.version, 1);
    assert_eq!(
        desc.stage_flags,
        FLAG_K8S_HELM_PROVISIONED
            | FLAG_TERRAFORM_ANYCAST_ACTIVE
            | FLAG_EBPF_XDP_ATTACHED
            | FLAG_HPA_AUTOSCALING_ENGAGED
    );
    assert_eq!(desc.cluster_pod_replicas, 64);
    assert_eq!(desc.active_cloud_providers_bitmask, ALL_CLOUD_PROVIDERS);
    assert_eq!(desc.container_cve_count, 0);
    assert_eq!(desc.anycast_pop_count, 16);
    assert_eq!(desc.ingress_p99_latency_ns, 1_450_000);

    let wire = desc.encode();
    assert_eq!(wire.len(), WIRE_LEN);

    let decoded = CloudOrchestrationDescriptor::decode(&wire).expect("decoding succeeds");
    assert_eq!(decoded, desc);
    assert!(decoded.verify_mac(&auth_key));

    // Wrong auth key must fail verification
    let wrong_key = [0x5Bu8; 32];
    assert!(!decoded.verify_mac(&wrong_key));

    // Tamper with magic bytes
    let mut bad_magic = wire;
    bad_magic[0] ^= 0xFF;
    assert!(CloudOrchestrationDescriptor::decode(&bad_magic).is_err());

    // Tamper with payload field: cluster_pod_replicas
    let mut tampered_replicas = wire;
    tampered_replicas[8] ^= 0x01;
    let decoded_tampered =
        CloudOrchestrationDescriptor::decode(&tampered_replicas).expect("wire length matches");
    assert!(!decoded_tampered.verify_mac(&auth_key));

    // Tamper with MAC
    let mut bad_mac = wire;
    bad_mac[200] ^= 0xFF;
    let decoded_bad_mac =
        CloudOrchestrationDescriptor::decode(&bad_mac).expect("wire length matches");
    assert!(!decoded_bad_mac.verify_mac(&auth_key));
}

#[test]
fn integration_stage81_multi_cloud_helm_terraform_failover_audit() {
    let auth_key = [0x5Cu8; 32];
    let authority = HgeiV3([0xBBu8; 32]);
    let engine = CloudOrchestrationEngine::new(auth_key, authority);

    // Verify cloud provider flag composition
    assert_eq!(
        ALL_CLOUD_PROVIDERS,
        CLOUD_PROVIDER_AWS | CLOUD_PROVIDER_GCP | CLOUD_PROVIDER_AZURE | CLOUD_PROVIDER_CLOUDFLARE
    );

    // Test individual Helm provisioning step
    let (helm_digest, cve_count) = engine
        .execute_step1_helm_k8s_provisioning(128)
        .expect("helm provisioning succeeds");
    assert_eq!(cve_count, 0);
    assert_ne!(helm_digest, [0u8; 32]);

    // Test Terraform multi-cloud routing with all 4 providers
    let (tf_digest, pop_count) = engine
        .execute_step2_terraform_anycast_routing(ALL_CLOUD_PROVIDERS)
        .expect("all providers present");
    assert_eq!(pop_count, 16);
    assert_ne!(tf_digest, [0u8; 32]);

    // Incomplete cloud coverage: missing Cloudflare must fail
    let incomplete_mask = CLOUD_PROVIDER_AWS | CLOUD_PROVIDER_GCP | CLOUD_PROVIDER_AZURE;
    assert!(engine
        .execute_step2_terraform_anycast_routing(incomplete_mask)
        .is_err());

    // Incomplete cloud coverage: only AWS must fail
    assert!(engine
        .execute_step2_terraform_anycast_routing(CLOUD_PROVIDER_AWS)
        .is_err());
}

#[test]
fn integration_stage81_ebpf_xdp_line_rate_latency_slo_enforcement() {
    let auth_key = [0x5Du8; 32];
    let authority = HgeiV3([0xCCu8; 32]);
    let engine = CloudOrchestrationEngine::new(auth_key, authority);

    // Line-rate processing with sub-5ms latency: 850 microseconds
    let root_fast = engine
        .execute_step3_ebpf_xdp_line_rate_attachment(25_000_000, 850_000)
        .expect("sub-5ms latency SLO met");
    assert_ne!(root_fast, [0u8; 32]);

    // Right on the boundary: exactly 5.0ms (5,000,000 ns)
    let root_boundary = engine
        .execute_step3_ebpf_xdp_line_rate_attachment(25_000_000, 5_000_000)
        .expect("boundary latency SLO met");
    assert_ne!(root_boundary, [0u8; 32]);

    // Latency SLO violation: 5,000,001 ns
    let err_over = engine.execute_step3_ebpf_xdp_line_rate_attachment(25_000_000, 5_000_001);
    assert!(err_over.is_err());

    // Latency SLO violation: 12ms (12,000,000 ns)
    let err_severe = engine.execute_step3_ebpf_xdp_line_rate_attachment(25_000_000, 12_000_000);
    assert!(err_severe.is_err());
}
