#![forbid(unsafe_code)]
//! Integration Test Suite: `hyperii-hds-hnr` Stage 38 Multi-Cloud Edge Mesh Federation (`ADR-324`)

use hyperii_hds_hnr::{AnycastPoP, CloudProvider, FederatedEdgeMesh, GeoCoordinate, RouteType};

fn create_production_test_mesh(auth_key: [u8; 32]) -> FederatedEdgeMesh {
    let mut mesh = FederatedEdgeMesh::new("hyperii-global-mesh-test", auth_key);

    // 1. AWS US-East (Ashburn, VA)
    mesh.register_pop(AnycastPoP {
        pop_id: *b"IAD-AWS1",
        asn: 16509,
        provider: CloudProvider::Aws,
        region: "us-east-1".to_string(),
        geo: GeoCoordinate::new(39.0438, -77.4874).unwrap(),
        ipv4: [52, 23, 1, 1],
        port: 8080,
        healthy: true,
        measured_rtt_us: 12_000,
        jitter_us: 350,
        load_pct: 42,
    })
    .unwrap();

    // 2. Cloudflare Europe (London Heathrow)
    mesh.register_pop(AnycastPoP {
        pop_id: *b"LHR-CF01",
        asn: 13335,
        provider: CloudProvider::Cloudflare,
        region: "lhr".to_string(),
        geo: GeoCoordinate::new(51.4700, -0.4543).unwrap(),
        ipv4: [104, 18, 1, 1],
        port: 8080,
        healthy: true,
        measured_rtt_us: 14_000,
        jitter_us: 200,
        load_pct: 38,
    })
    .unwrap();

    // 3. GCP Europe (Frankfurt)
    mesh.register_pop(AnycastPoP {
        pop_id: *b"FRA-GCP1",
        asn: 15169,
        provider: CloudProvider::Gcp,
        region: "europe-west3".to_string(),
        geo: GeoCoordinate::new(50.1109, 8.6821).unwrap(),
        ipv4: [34, 89, 1, 1],
        port: 8080,
        healthy: true,
        measured_rtt_us: 16_500,
        jitter_us: 450,
        load_pct: 50,
    })
    .unwrap();

    // 4. Azure Asia-East (Tokyo)
    mesh.register_pop(AnycastPoP {
        pop_id: *b"NRT-AZ01",
        asn: 8075,
        provider: CloudProvider::Azure,
        region: "japaneast".to_string(),
        geo: GeoCoordinate::new(35.6762, 139.6503).unwrap(),
        ipv4: [20, 48, 1, 1],
        port: 8080,
        healthy: true,
        measured_rtt_us: 18_000,
        jitter_us: 550,
        load_pct: 35,
    })
    .unwrap();

    // 5. Equinix Southeast Asia (Singapore)
    mesh.register_pop(AnycastPoP {
        pop_id: *b"SIN-EQ01",
        asn: 24115,
        provider: CloudProvider::Equinix,
        region: "sg1".to_string(),
        geo: GeoCoordinate::new(1.3521, 103.8198).unwrap(),
        ipv4: [198, 51, 100, 1],
        port: 8080,
        healthy: true,
        measured_rtt_us: 22_000,
        jitter_us: 600,
        load_pct: 28,
    })
    .unwrap();

    // 6. OnPremise Australia (Sydney)
    mesh.register_pop(AnycastPoP {
        pop_id: *b"SYD-OP01",
        asn: 64512,
        provider: CloudProvider::OnPremise,
        region: "syd-dc1".to_string(),
        geo: GeoCoordinate::new(-33.8688, 151.2093).unwrap(),
        ipv4: [203, 0, 113, 1],
        port: 8080,
        healthy: true,
        measured_rtt_us: 25_000,
        jitter_us: 700,
        load_pct: 20,
    })
    .unwrap();

    mesh
}

#[test]
fn integration_stage38_multi_cloud_global_topology() {
    let auth_key = [0x77u8; 32];
    let mut mesh = create_production_test_mesh(auth_key);

    // Test Point 1: Client in Dublin, Ireland (53.3498 N, 6.2603 W) -> Should steer to London (LHR-CF01)
    let dublin = GeoCoordinate::new(53.3498, -6.2603).unwrap();
    let r_dublin = mesh
        .resolve_anycast_route(&dublin)
        .expect("Route from Dublin");
    assert_eq!(r_dublin.primary_pop.pop_id, *b"LHR-CF01");
    assert_eq!(r_dublin.primary_pop.provider, CloudProvider::Cloudflare);
    assert_eq!(r_dublin.route_type, RouteType::DirectAnycast);

    // Test Point 2: Client in Seoul, South Korea (37.5665 N, 126.9780 E) -> Should steer to Tokyo (NRT-AZ01)
    let seoul = GeoCoordinate::new(37.5665, 126.9780).unwrap();
    let r_seoul = mesh
        .resolve_anycast_route(&seoul)
        .expect("Route from Seoul");
    assert_eq!(r_seoul.primary_pop.pop_id, *b"NRT-AZ01");
    assert_eq!(r_seoul.primary_pop.provider, CloudProvider::Azure);
    assert_eq!(r_seoul.route_type, RouteType::DirectAnycast);

    // Test Point 3: Client in Toronto, Canada (43.6532 N, 79.3832 W) -> Should steer to Ashburn (IAD-AWS1)
    let toronto = GeoCoordinate::new(43.6532, -79.3832).unwrap();
    let r_toronto = mesh
        .resolve_anycast_route(&toronto)
        .expect("Route from Toronto");
    assert_eq!(r_toronto.primary_pop.pop_id, *b"IAD-AWS1");
    assert_eq!(r_toronto.primary_pop.provider, CloudProvider::Aws);
    assert_eq!(r_toronto.route_type, RouteType::DirectAnycast);
}

#[test]
fn integration_stage38_cross_cloud_lease_fencing_and_pruning() {
    let auth_key = [0x55u8; 32];
    let mut mesh = create_production_test_mesh(auth_key);

    // Establish cross-cloud peering leases
    let l1 = mesh
        .create_peering_lease(*b"IAD-AWS1", *b"LHR-CF01", 10_000, 10, 5000)
        .expect("AWS to CF lease");
    let l2 = mesh
        .create_peering_lease(*b"LHR-CF01", *b"FRA-GCP1", 40_000, 12, 5000)
        .expect("CF to GCP lease");
    let l3 = mesh
        .create_peering_lease(*b"NRT-AZ01", *b"SIN-EQ01", 20_000, 5, 2000) // Lower epoch & early expiry
        .expect("Azure to Equinix lease");

    assert_eq!(mesh.telemetry().active_peering_leases, 3);

    // Verify all leases are valid at time 1000 with min_epoch 5
    assert!(l1.verify(1000, 5, &auth_key).is_ok());
    assert!(l2.verify(1000, 5, &auth_key).is_ok());
    assert!(l3.verify(1000, 5, &auth_key).is_ok());

    // Advance epoch threshold to 10 (invalidating l3 whose epoch is 5)
    mesh.advance_epoch(10);
    assert_eq!(mesh.current_min_epoch(), 10);

    // Pruning at time 1500 removes l3 due to stale epoch
    let pruned = mesh.prune_stale_leases(1500);
    assert_eq!(pruned, 1);
    assert_eq!(mesh.telemetry().active_peering_leases, 2);

    // Pruning at time 6000 removes remaining leases due to timestamp expiry
    let pruned_all = mesh.prune_stale_leases(6000);
    assert_eq!(pruned_all, 2);
    assert_eq!(mesh.telemetry().active_peering_leases, 0);
}

#[test]
fn integration_stage38_catastrophic_multi_cloud_partition_and_recovery() {
    let auth_key = [0x88u8; 32];
    let mut mesh = create_production_test_mesh(auth_key);

    let dublin = GeoCoordinate::new(53.3498, -6.2603).unwrap();
    let initial_root = mesh.attest_state_root();

    // 1. Initial route steers to Cloudflare London
    let r1 = mesh.resolve_anycast_route(&dublin).unwrap();
    assert_eq!(r1.primary_pop.pop_id, *b"LHR-CF01");
    assert_eq!(r1.route_type, RouteType::DirectAnycast);

    // 2. Simulate catastrophic outage of Cloudflare
    let dropped_cf = mesh.simulate_cloud_provider_outage(CloudProvider::Cloudflare);
    assert_eq!(dropped_cf, 1);

    // Traffic should fail over to GCP Frankfurt (FRA-GCP1)
    let r2 = mesh.resolve_anycast_route(&dublin).unwrap();
    assert_eq!(r2.primary_pop.pop_id, *b"FRA-GCP1");
    assert_eq!(r2.primary_pop.provider, CloudProvider::Gcp);
    assert_eq!(r2.route_type, RouteType::CrossCloudFailover);

    // 3. Simulate compounding outage of GCP as well!
    let dropped_gcp = mesh.simulate_cloud_provider_outage(CloudProvider::Gcp);
    assert_eq!(dropped_gcp, 1);

    // Traffic must route across transatlantic backbone to AWS US-East (IAD-AWS1)
    let r3 = mesh.resolve_anycast_route(&dublin).unwrap();
    assert_eq!(r3.primary_pop.pop_id, *b"IAD-AWS1");
    assert_eq!(r3.primary_pop.provider, CloudProvider::Aws);
    assert_eq!(r3.route_type, RouteType::CrossCloudFailover);

    // State root changed during outages
    let degraded_root = mesh.attest_state_root();
    assert_ne!(initial_root, degraded_root);

    // 4. Restore both Cloudflare and GCP
    mesh.restore_cloud_provider(CloudProvider::Cloudflare);
    mesh.restore_cloud_provider(CloudProvider::Gcp);

    // Traffic immediately reconverges back to Cloudflare London
    let r4 = mesh.resolve_anycast_route(&dublin).unwrap();
    assert_eq!(r4.primary_pop.pop_id, *b"LHR-CF01");
    assert_eq!(r4.route_type, RouteType::DirectAnycast);

    // State root restored to bit-exact initial state
    let restored_root = mesh.attest_state_root();
    assert_eq!(initial_root, restored_root);
}
