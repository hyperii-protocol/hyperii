//! HyperII v3.0 Stage 57 Integration Tests: Normative Conformance Profiles & Negotiated Substrate Dialects (`ADR-343`)

#![forbid(unsafe_code)]

use hyperii_crypto::HgeiV3;
use hyperii_hnx::profiles::{
    ConformanceProfile, ProfileBitmask, ProfileError, ProfileNegotiationDescriptor,
    ProfileNegotiationEngine, PROFILE_MAGIC,
};

#[test]
fn integration_stage57_end_to_end_profile_negotiation_lifecycle() {
    let auth_key = [0x57u8; 32];
    let client_hgei = HgeiV3([0x11; 32]);
    let server_hgei = HgeiV3([0x22; 32]);

    // Server A: General Dual-Mode Server (Supports Standard and EdgeDc)
    let mut server_a_mask = ProfileBitmask::default();
    server_a_mask.insert(ConformanceProfile::Standard);
    server_a_mask.insert(ConformanceProfile::EdgeDc);
    let server_a = ProfileNegotiationEngine::new(server_a_mask, auth_key);

    // Client 1: Web / Mobile Client (Supports Standard only)
    let client_1_mask = ProfileBitmask::single(ConformanceProfile::Standard);
    let negotiated_1 = server_a.negotiate_profile(client_1_mask).unwrap();
    assert_eq!(negotiated_1, ConformanceProfile::Standard);
    assert_eq!(negotiated_1.name(), "HyperII-Standard");

    // Client 2: High-Performance Gateway (Offers Standard, EdgeDc)
    let mut client_2_mask = ProfileBitmask::default();
    client_2_mask.insert(ConformanceProfile::Standard);
    client_2_mask.insert(ConformanceProfile::EdgeDc);
    let negotiated_2 = server_a.negotiate_profile(client_2_mask).unwrap();
    // Prioritizes EdgeDc
    assert_eq!(negotiated_2, ConformanceProfile::EdgeDc);
    assert_eq!(negotiated_2.name(), "HyperII-Edge-DC");

    // Client 3: Embedded IoT Sensor (Offers Micro only)
    let client_3_mask = ProfileBitmask::single(ConformanceProfile::Micro);
    let err_3 = server_a.negotiate_profile(client_3_mask).unwrap_err();
    assert!(matches!(err_3, ProfileError::IncompatibleProfiles { .. }));

    // Server B: IoT Gateway (Supports Micro and Standard)
    let mut server_b_mask = ProfileBitmask::default();
    server_b_mask.insert(ConformanceProfile::Micro);
    server_b_mask.insert(ConformanceProfile::Standard);
    let server_b = ProfileNegotiationEngine::new(server_b_mask, auth_key);
    let negotiated_3 = server_b.negotiate_profile(client_3_mask).unwrap();
    assert_eq!(negotiated_3, ConformanceProfile::Micro);

    // Server C: High-Assurance Sovereign Cloud Server (Supports Regulated only)
    let server_c_mask = ProfileBitmask::single(ConformanceProfile::Regulated);
    let server_c = ProfileNegotiationEngine::new(server_c_mask, auth_key);

    // Client offering Micro cannot connect to Regulated
    assert!(server_c.negotiate_profile(client_3_mask).is_err());

    // Client offering Regulated negotiates Regulated successfully
    let mut client_reg = ProfileBitmask::default();
    client_reg.insert(ConformanceProfile::Standard);
    client_reg.insert(ConformanceProfile::Regulated);
    let negotiated_c = server_c.negotiate_profile(client_reg).unwrap();
    assert_eq!(negotiated_c, ConformanceProfile::Regulated);

    // Create and verify signed descriptor for session
    let desc = server_a.create_negotiation_descriptor(
        [0xA1; 32],
        client_hgei,
        server_hgei,
        client_2_mask,
        negotiated_2,
        1_234_567,
        0x01,
    );
    assert_eq!(desc.selected_profile, ConformanceProfile::EdgeDc as u16);
    assert!(desc.verify_mac(&auth_key));
}

#[test]
fn integration_stage57_profile_resource_budgets_and_enforcement() {
    // 1. HyperII-Micro: 48 KiB RAM, 1200 B packet size
    let micro_budget = ConformanceProfile::Micro.resource_budget();
    assert_eq!(micro_budget.max_ram_bytes, 48 * 1024);
    assert_eq!(micro_budget.max_packet_bytes, 1200);
    assert!(micro_budget.allows_delegated_pq);
    assert!(!micro_budget.requires_hw_enclave);
    assert!(!micro_budget.supports_zero_copy_aligned);

    // Micro bounds check: Valid
    assert!(ProfileNegotiationEngine::validate_resources(
        ConformanceProfile::Micro,
        40 * 1024,
        1000
    )
    .is_ok());

    // Micro bounds check: RAM exceeded
    let err_ram =
        ProfileNegotiationEngine::validate_resources(ConformanceProfile::Micro, 50 * 1024, 1000)
            .unwrap_err();
    assert!(matches!(
        err_ram,
        ProfileError::ResourceBudgetExceeded {
            resource: "RAM",
            ..
        }
    ));

    // Micro bounds check: Packet exceeded
    let err_pkt =
        ProfileNegotiationEngine::validate_resources(ConformanceProfile::Micro, 40 * 1024, 1400)
            .unwrap_err();
    assert!(matches!(
        err_pkt,
        ProfileError::ResourceBudgetExceeded {
            resource: "PacketSize",
            ..
        }
    ));

    // 2. HyperII-Standard: 64 MiB RAM, 64 KiB packet size
    let std_budget = ConformanceProfile::Standard.resource_budget();
    assert_eq!(std_budget.max_ram_bytes, 64 * 1024 * 1024);
    assert_eq!(std_budget.max_packet_bytes, 65535);
    assert!(!std_budget.allows_delegated_pq);
    assert!(std_budget.supports_zero_copy_aligned);

    // 3. HyperII-Edge-DC: 4 GiB RAM, 1 MiB jumbo packet size
    let edge_budget = ConformanceProfile::EdgeDc.resource_budget();
    assert_eq!(edge_budget.max_ram_bytes, 4 * 1024 * 1024 * 1024);
    assert_eq!(edge_budget.max_packet_bytes, 1048576);

    // 4. HyperII-Regulated: 2 GiB RAM, strict hardware enclave and signed receipts
    let reg_budget = ConformanceProfile::Regulated.resource_budget();
    assert!(reg_budget.requires_hw_enclave);
    assert!(reg_budget.requires_signed_receipts);
}

#[test]
fn integration_stage57_canonical_160_byte_wire_codec_and_tamper_rejection() {
    let auth_key = [0x77u8; 32];
    let session_id = [0x33; 32];
    let client_hgei = HgeiV3([0x44; 32]);
    let server_hgei = HgeiV3([0x55; 32]);

    let desc = ProfileNegotiationDescriptor::new_signed(
        session_id,
        client_hgei,
        server_hgei,
        ConformanceProfile::Micro as u16 | ConformanceProfile::Standard as u16,
        ConformanceProfile::Standard as u16,
        5_000_000,
        65535,
        0x01 | 0x02,
        [0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08],
        &auth_key,
    );

    // Serialization
    let wire = desc.to_wire_bytes();
    assert_eq!(wire.len(), ProfileNegotiationDescriptor::WIRE_LEN);
    assert_eq!(wire.len(), 160);
    assert_eq!(&wire[0..4], &PROFILE_MAGIC);

    // Deserialization & Authentication
    let decoded = ProfileNegotiationDescriptor::from_wire_bytes(&wire)
        .expect("canonical 160B wire frame must parse");
    assert_eq!(decoded.session_id, session_id);
    assert_eq!(decoded.client_hgei, client_hgei);
    assert_eq!(decoded.server_hgei, server_hgei);
    assert_eq!(
        decoded.client_offered_bitmask,
        ConformanceProfile::Micro as u16 | ConformanceProfile::Standard as u16
    );
    assert_eq!(
        decoded.selected_profile,
        ConformanceProfile::Standard as u16
    );
    assert_eq!(decoded.negotiation_hlc, 5_000_000);
    assert_eq!(decoded.max_payload_bytes, 65535);
    assert_eq!(decoded.feature_flags, 0x01 | 0x02);
    assert_eq!(
        decoded.reserved,
        [0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08]
    );
    assert!(decoded.verify_mac(&auth_key));

    // Wrong secret verification fails
    let wrong_key = [0x00u8; 32];
    assert!(!decoded.verify_mac(&wrong_key));

    // Tamper each logical zone:
    // 1. Session ID (byte 10)
    let mut tampered = wire;
    tampered[10] ^= 0x01;
    let d1 = ProfileNegotiationDescriptor::from_wire_bytes(&tampered).unwrap();
    assert!(!d1.verify_mac(&auth_key));

    // 2. Client HGEI (byte 40)
    let mut tampered = wire;
    tampered[40] ^= 0x01;
    let d2 = ProfileNegotiationDescriptor::from_wire_bytes(&tampered).unwrap();
    assert!(!d2.verify_mac(&auth_key));

    // 3. Server HGEI (byte 70)
    let mut tampered = wire;
    tampered[70] ^= 0x01;
    let d3 = ProfileNegotiationDescriptor::from_wire_bytes(&tampered).unwrap();
    assert!(!d3.verify_mac(&auth_key));

    // 4. Offered bitmask (byte 101)
    let mut tampered = wire;
    tampered[101] ^= 0x01;
    let d4 = ProfileNegotiationDescriptor::from_wire_bytes(&tampered).unwrap();
    assert!(!d4.verify_mac(&auth_key));

    // 5. Selected profile (byte 103)
    let mut tampered = wire;
    tampered[103] ^= 0x01;
    let d5 = ProfileNegotiationDescriptor::from_wire_bytes(&tampered).unwrap();
    assert!(!d5.verify_mac(&auth_key));

    // 6. Negotiation HLC (byte 110)
    let mut tampered = wire;
    tampered[110] ^= 0x01;
    let d6 = ProfileNegotiationDescriptor::from_wire_bytes(&tampered).unwrap();
    assert!(!d6.verify_mac(&auth_key));

    // 7. Max payload bytes (byte 115)
    let mut tampered = wire;
    tampered[115] ^= 0x01;
    let d7 = ProfileNegotiationDescriptor::from_wire_bytes(&tampered).unwrap();
    assert!(!d7.verify_mac(&auth_key));

    // 8. Feature flags (byte 119)
    let mut tampered = wire;
    tampered[119] ^= 0x01;
    let d8 = ProfileNegotiationDescriptor::from_wire_bytes(&tampered).unwrap();
    assert!(!d8.verify_mac(&auth_key));

    // 9. Reserved (byte 124)
    let mut tampered = wire;
    tampered[124] ^= 0x01;
    let d9 = ProfileNegotiationDescriptor::from_wire_bytes(&tampered).unwrap();
    assert!(!d9.verify_mac(&auth_key));

    // 10. Auth MAC itself (byte 140)
    let mut tampered = wire;
    tampered[140] ^= 0x01;
    let d10 = ProfileNegotiationDescriptor::from_wire_bytes(&tampered).unwrap();
    assert!(!d10.verify_mac(&auth_key));

    // Frame length mismatch
    assert_eq!(
        ProfileNegotiationDescriptor::from_wire_bytes(&wire[0..159]),
        Err(ProfileError::InvalidWireLength {
            expected: 160,
            received: 159,
        })
    );

    // Magic mismatch
    let mut bad_magic = wire;
    bad_magic[0] = 0x00;
    assert_eq!(
        ProfileNegotiationDescriptor::from_wire_bytes(&bad_magic),
        Err(ProfileError::InvalidMagic)
    );
}
