//! Integration Tests for HyperII v3.0 Stage 61: WebAssembly Component Model SDK, WIT Interfaces & Sandboxed Plugins (`ADR-347`)

#![forbid(unsafe_code)]

use hyperii_crypto::HgeiV3;
use hyperii_wasm::plugin::{
    PluginError, PluginFuelLimiter, PluginMemorySandbox, WasmPluginDescriptor, WasmPluginEngine,
    CAP_AUDIT_LOG, CAP_FILTER_INGRESS, CAP_TRANSFORM_PAYLOAD, CAP_VALIDATE_CONTRACT,
    MAX_WASM_MEMORY_PAGES, WASM_PAGE_SIZE_BYTES, WASM_PLUGIN_MAGIC, WIRE_LEN,
};

#[test]
fn integration_stage61_wasm_plugin_component_fuel_metering() {
    let auth_key = [0x42u8; 32];
    let mut engine = WasmPluginEngine::new(auth_key);

    let publisher = HgeiV3([0xAA; 32]);
    let schema_id = [0x55; 32];
    let bytecode = b"(component (import \"hyperii:protocol/types\" ...))".to_vec();

    // Register plugin with 5,000 fuel units budget
    let desc = engine
        .register_plugin(
            publisher,
            schema_id,
            bytecode,
            5_000,
            16,
            CAP_VALIDATE_CONTRACT,
            1_700_000_500,
        )
        .expect("Plugin registration succeeds");

    // 1. Moderate payload within budget
    let payload = vec![0xAB; 256];
    let res = engine
        .execute_validator(&desc.module_digest, &payload, 10)
        .expect("Execution within fuel budget succeeds");

    assert!(res.status_ok);
    // Base 100 + (256 * 10) = 2,660 fuel units
    assert_eq!(res.fuel_consumed, 2_660);
    assert_ne!(res.output_digest, [0u8; 32]);

    // 2. High instruction cost leading to deterministic fuel exhaustion trap
    let heavy_cost_err = engine
        .execute_validator(&desc.module_digest, &payload, 25)
        .expect_err("Execution exceeding fuel budget must trap");

    match heavy_cost_err {
        PluginError::FuelExhausted { budget, attempted } => {
            assert_eq!(budget, 5_000);
            assert_eq!(attempted, 100 + (256 * 25)); // 6,500
        }
        other => panic!("Expected FuelExhausted, got {other:?}"),
    }

    // 3. Direct fuel limiter unit verification
    let mut limiter = PluginFuelLimiter::new(1_000);
    assert_eq!(limiter.remaining(), 1_000);
    assert!(limiter.consume(400).is_ok());
    assert_eq!(limiter.remaining(), 600);
    assert!(limiter.consume(601).is_err());
    assert_eq!(limiter.remaining(), 600);
}

#[test]
fn integration_stage61_wasm_plugin_memory_sandbox_bounds() {
    // 1. Test memory sandbox page allocation ceiling
    let max_pages = 8; // 8 pages = 512 KiB
    let mut sandbox = PluginMemorySandbox::new(max_pages);

    assert_eq!(sandbox.allocated_pages, 1);
    assert_eq!(sandbox.allocated_bytes(), WASM_PAGE_SIZE_BYTES);

    // Grow safely by 3 pages (total 4 pages)
    let prev = sandbox.grow_pages(3).expect("Grow pages within limit");
    assert_eq!(prev, 1);
    assert_eq!(sandbox.allocated_pages, 4);
    assert_eq!(sandbox.allocated_bytes(), 4 * WASM_PAGE_SIZE_BYTES);

    // Grow to exact limit (delta 4 -> total 8 pages)
    assert!(sandbox.grow_pages(4).is_ok());
    assert_eq!(sandbox.allocated_pages, 8);

    // Grow beyond limit by 1 page -> MemoryLimitExceeded
    let err = sandbox
        .grow_pages(1)
        .expect_err("Over-allocation must trap");
    match err {
        PluginError::MemoryLimitExceeded {
            max_pages: max,
            requested_pages: req,
        } => {
            assert_eq!(max, 8);
            assert_eq!(req, 9);
        }
        other => panic!("Expected MemoryLimitExceeded, got {other:?}"),
    }

    // 2. Maximum memory clamping invariant (MAX_WASM_MEMORY_PAGES = 256 = 16 MiB)
    let clamped_sandbox = PluginMemorySandbox::new(999_999);
    assert_eq!(clamped_sandbox.max_pages, MAX_WASM_MEMORY_PAGES);
}

#[test]
fn integration_stage61_wasm_plugin_wire_descriptor_and_security_tamper_sweep() {
    let auth_key = [0x77u8; 32];
    let publisher = HgeiV3([0x33; 32]);
    let schema_id = [0x44; 32];
    let module_digest = [0x55; 32];
    let inception_hlc = 1_700_123_456;
    let fuel_budget = 250_000;
    let max_pages = 64;
    let caps = CAP_VALIDATE_CONTRACT | CAP_FILTER_INGRESS | CAP_TRANSFORM_PAYLOAD | CAP_AUDIT_LOG;

    let desc = WasmPluginDescriptor::new_signed(
        module_digest,
        publisher,
        schema_id,
        inception_hlc,
        fuel_budget,
        max_pages,
        caps,
        &auth_key,
    );

    let wire = desc.to_wire_bytes();
    assert_eq!(wire.len(), WIRE_LEN);
    assert_eq!(&wire[0..4], &WASM_PLUGIN_MAGIC);

    // Decode and verify MAC
    let decoded = WasmPluginDescriptor::from_wire_bytes(&wire).expect("Decodes valid wire format");
    assert_eq!(decoded, desc);
    assert!(decoded.verify_mac(&auth_key));

    // Wrong auth key must fail verification
    let wrong_key = [0x99u8; 32];
    assert!(!decoded.verify_mac(&wrong_key));

    // Tamper sweep across all critical byte regions
    // Byte 0-3: Magic
    let mut tampered_magic = wire;
    tampered_magic[0] ^= 0x01;
    let magic_err = WasmPluginDescriptor::from_wire_bytes(&tampered_magic);
    assert!(matches!(magic_err, Err(PluginError::InvalidMagic(_))));

    // Byte 4-35: Module digest
    let mut tampered_digest = wire;
    tampered_digest[15] ^= 0xFF;
    let parsed_digest = WasmPluginDescriptor::from_wire_bytes(&tampered_digest).unwrap();
    assert!(!parsed_digest.verify_mac(&auth_key));

    // Byte 36-67: Publisher HGEI
    let mut tampered_hgei = wire;
    tampered_hgei[40] ^= 0xFF;
    let parsed_hgei = WasmPluginDescriptor::from_wire_bytes(&tampered_hgei).unwrap();
    assert!(!parsed_hgei.verify_mac(&auth_key));

    // Byte 124-131: Capability flags
    let mut tampered_caps = wire;
    tampered_caps[127] ^= 0x01;
    let parsed_caps = WasmPluginDescriptor::from_wire_bytes(&tampered_caps).unwrap();
    assert!(!parsed_caps.verify_mac(&auth_key));

    // Byte 176-207: Auth MAC
    let mut tampered_mac = wire;
    tampered_mac[180] ^= 0xAA;
    let parsed_mac = WasmPluginDescriptor::from_wire_bytes(&tampered_mac).unwrap();
    assert!(!parsed_mac.verify_mac(&auth_key));

    // Wire length validation
    let truncated = &wire[0..100];
    assert!(matches!(
        WasmPluginDescriptor::from_wire_bytes(truncated),
        Err(PluginError::InvalidWireLength {
            expected: 208,
            found: 100
        })
    ));
}
