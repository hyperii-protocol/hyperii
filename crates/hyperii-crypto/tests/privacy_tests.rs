#![forbid(unsafe_code)]
//! Integration Test Suite: `hyperii-crypto` Stage 53 Cryptographic Privacy Profile, Blinded Discovery & Constant-Rate Traffic-Shaping Engine (`ADR-339`)

use hyperii_crypto::privacy::{
    BlindedHgei, PaddingTier, PrivacyError, PrivacySessionDescriptor, TrafficShaper, PRIVACY_MAGIC,
};
use hyperii_crypto::HgeiV3;

#[test]
fn integration_stage53_epoch_identity_blinding_forward_unlinkability() {
    let alice_root = HgeiV3::from_inception_bytes(b"hyperii:sovereign:agent:alice:master_key");
    let bob_root = HgeiV3::from_inception_bytes(b"hyperii:sovereign:agent:bob:master_key");

    // 1. Cross-Epoch Unlinkability: Verify 100 consecutive epochs generate unique, uncorrelatable blinded IDs
    let mut observed_ids = std::collections::HashSet::new();
    for epoch in 1..=100 {
        let blinded = BlindedHgei::derive(&alice_root, epoch, "global_discovery_directory");
        assert!(
            observed_ids.insert(blinded.0),
            "Epoch {} must produce a unique, previously unseen blinded identifier",
            epoch
        );
    }

    // 2. Cross-Domain Separation: Same agent and epoch under different contexts must yield distinct IDs
    let discovery_id = BlindedHgei::derive(&alice_root, 42, "discovery");
    let onion_id = BlindedHgei::derive(&alice_root, 42, "onion_relay");
    let telemetry_id = BlindedHgei::derive(&alice_root, 42, "telemetry");
    assert_ne!(discovery_id, onion_id);
    assert_ne!(discovery_id, telemetry_id);
    assert_ne!(onion_id, telemetry_id);

    // 3. Independent Sovereign Identities: Alice and Bob must never collide
    let alice_blinded = BlindedHgei::derive(&alice_root, 42, "discovery");
    let bob_blinded = BlindedHgei::derive(&bob_root, 42, "discovery");
    assert_ne!(alice_blinded, bob_blinded);

    // 4. Exact Derivation Determinism
    let alice_rederived = BlindedHgei::derive(&alice_root, 42, "discovery");
    assert_eq!(alice_blinded, alice_rederived);
}

#[test]
fn integration_stage53_constant_rate_padding_tiers_and_sidechannel_defense() {
    let pad_key = [0x42u8; 32];

    // 1. Zero-byte payload (empty keepalive signal)
    let empty = b"";
    let tier_empty = PaddingTier::select_for_len(empty.len()).expect("tier selection succeeds");
    assert_eq!(tier_empty, PaddingTier::Tier256);
    let padded_empty = TrafficShaper::pad(empty, tier_empty, &pad_key).unwrap();
    assert_eq!(padded_empty.len(), 256);
    let recovered_empty = TrafficShaper::unpad(&padded_empty, tier_empty).unwrap();
    assert_eq!(recovered_empty, empty);

    // 2. Exact boundary payload for Tier256 (254 bytes payload + 2 bytes header = 256 bytes)
    let payload_254 = vec![0x33u8; 254];
    let tier_254 = PaddingTier::select_for_len(payload_254.len()).unwrap();
    assert_eq!(tier_254, PaddingTier::Tier256);
    let padded_254 = TrafficShaper::pad(&payload_254, tier_254, &pad_key).unwrap();
    assert_eq!(padded_254.len(), 256);
    let recovered_254 = TrafficShaper::unpad(&padded_254, tier_254).unwrap();
    assert_eq!(recovered_254, payload_254);

    // 3. Payload crossing into Tier1024 (255 bytes payload -> requires Tier1024)
    let payload_255 = vec![0x77u8; 255];
    let tier_255 = PaddingTier::select_for_len(payload_255.len()).unwrap();
    assert_eq!(tier_255, PaddingTier::Tier1024);
    let padded_255 = TrafficShaper::pad(&payload_255, tier_255, &pad_key).unwrap();
    assert_eq!(padded_255.len(), 1024);
    let recovered_255 = TrafficShaper::unpad(&padded_255, tier_255).unwrap();
    assert_eq!(recovered_255, payload_255);

    // 4. Exact boundary payload for Tier1024 (1022 bytes payload + 2 bytes header = 1024 bytes)
    let payload_1022 = vec![0x88u8; 1022];
    let tier_1022 = PaddingTier::select_for_len(payload_1022.len()).unwrap();
    assert_eq!(tier_1022, PaddingTier::Tier1024);
    let padded_1022 = TrafficShaper::pad(&payload_1022, tier_1022, &pad_key).unwrap();
    assert_eq!(padded_1022.len(), 1024);
    let recovered_1022 = TrafficShaper::unpad(&padded_1022, tier_1022).unwrap();
    assert_eq!(recovered_1022, payload_1022);

    // 5. Payload crossing into Tier4096 (1023 bytes payload -> requires Tier4096)
    let payload_1023 = vec![0x99u8; 1023];
    let tier_1023 = PaddingTier::select_for_len(payload_1023.len()).unwrap();
    assert_eq!(tier_1023, PaddingTier::Tier4096);
    let padded_1023 = TrafficShaper::pad(&payload_1023, tier_1023, &pad_key).unwrap();
    assert_eq!(padded_1023.len(), 4096);
    let recovered_1023 = TrafficShaper::unpad(&padded_1023, tier_1023).unwrap();
    assert_eq!(recovered_1023, payload_1023);

    // 6. Max capacity payload for Tier4096 (4094 bytes payload + 2 bytes header = 4096 bytes)
    let payload_4094 = vec![0xAAu8; 4094];
    let tier_4094 = PaddingTier::select_for_len(payload_4094.len()).unwrap();
    assert_eq!(tier_4094, PaddingTier::Tier4096);
    let padded_4094 = TrafficShaper::pad(&payload_4094, tier_4094, &pad_key).unwrap();
    assert_eq!(padded_4094.len(), 4096);
    let recovered_4094 = TrafficShaper::unpad(&padded_4094, tier_4094).unwrap();
    assert_eq!(recovered_4094, payload_4094);

    // 7. Oversized payload exceeding max tier capacity (> 4094 bytes)
    let payload_oversized = vec![0xBBu8; 4095];
    let err = PaddingTier::select_for_len(payload_oversized.len()).unwrap_err();
    assert_eq!(
        err,
        PrivacyError::PayloadExceedsTier {
            payload_len: 4095,
            tier_capacity: 4094,
        }
    );
}

#[test]
fn integration_stage53_canonical_224b_wire_codec_and_mac_tamper_rejection() {
    let auth_key = [0x99u8; 32];
    let root_src = HgeiV3::from_inception_bytes(b"node:src");
    let root_dst = HgeiV3::from_inception_bytes(b"node:dst");

    let blinded_src = BlindedHgei::derive(&root_src, 12, "routing");
    let blinded_dst = BlindedHgei::derive(&root_dst, 12, "routing");

    let descriptor = PrivacySessionDescriptor::new_signed(
        [0xAB; 32],
        blinded_src,
        blinded_dst,
        12,
        987654321,
        PaddingTier::Tier4096,
        4,
        [0x10, 0x20, 0x30, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01],
        [0xEE; 32],
        [0xFF; 32],
        &auth_key,
    );

    // 1. Wire Encoding length
    let wire = descriptor.to_wire_bytes();
    assert_eq!(wire.len(), 224);
    assert_eq!(&wire[0..4], &PRIVACY_MAGIC);

    // 2. Decode and verify valid descriptor
    let decoded = PrivacySessionDescriptor::from_wire_bytes(&wire).expect("decoding wire succeeds");
    assert_eq!(decoded.session_id, [0xAB; 32]);
    assert_eq!(decoded.epoch, 12);
    assert_eq!(decoded.hlc_timestamp, 987654321);
    assert_eq!(decoded.padding_tier, PaddingTier::Tier4096);
    assert_eq!(decoded.circuit_hops, 4);
    assert!(decoded.verify_mac(&auth_key));

    // 3. Corrupt Auth Key (Verification with wrong secret must fail)
    let wrong_key = [0x88u8; 32];
    assert!(!decoded.verify_mac(&wrong_key));

    // 4. In-flight bit-tampering checks across multiple regions
    // Tamper Epoch byte
    let mut tampered_epoch = wire;
    tampered_epoch[100] ^= 0x01;
    let decoded_tampered_epoch =
        PrivacySessionDescriptor::from_wire_bytes(&tampered_epoch).unwrap();
    assert!(!decoded_tampered_epoch.verify_mac(&auth_key));

    // Tamper Padding Tier byte
    let mut tampered_tier = wire;
    tampered_tier[116] = 0x02; // Change Tier4096 to Tier1024
    let decoded_tampered_tier = PrivacySessionDescriptor::from_wire_bytes(&tampered_tier).unwrap();
    assert!(!decoded_tampered_tier.verify_mac(&auth_key));

    // Tamper Payload Digest
    let mut tampered_digest = wire;
    tampered_digest[135] ^= 0xFF;
    let decoded_tampered_digest =
        PrivacySessionDescriptor::from_wire_bytes(&tampered_digest).unwrap();
    assert!(!decoded_tampered_digest.verify_mac(&auth_key));

    // Tamper MAC itself
    let mut tampered_mac = wire;
    tampered_mac[223] ^= 0x80;
    let decoded_tampered_mac = PrivacySessionDescriptor::from_wire_bytes(&tampered_mac).unwrap();
    assert!(!decoded_tampered_mac.verify_mac(&auth_key));

    // 5. Short/Truncated wire format rejection
    assert_eq!(
        PrivacySessionDescriptor::from_wire_bytes(&wire[0..200]),
        Err(PrivacyError::InvalidWireLength {
            expected: 224,
            received: 200,
        })
    );
}
