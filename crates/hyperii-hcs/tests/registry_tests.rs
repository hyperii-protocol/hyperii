//! HyperII v3.0 Stage 56 Integration Tests: Verifiable Contract Registry & Schema Evolution Engine (`ADR-342`)

#![forbid(unsafe_code)]

use hyperii_crypto::HgeiV3;
use hyperii_hcs::parse_hcs_contract;
use hyperii_hcs::registry::{
    ContractRegistry, ContractRegistryDescriptor, HcsContractHash, RegistryError, SchemaConverter,
    REGISTRY_MAGIC,
};

const CONTRACT_V1_SRC: &str = r#"
contract com.enterprise.billing @version("1.0.0")

type Invoice struct {
    1: invoice_id u64;
    2: customer_id u64;
    3: amount_cents u64;
    4: is_settled bool;
    reserved 5, 6;
}

entity BillingGateway {
    get GetInvoice(id: u64) -> Invoice;
    act SettleInvoice(id: u64) -> Invoice;
}
"#;

const CONTRACT_V1_1_SRC: &str = r#"
contract com.enterprise.billing @version("1.1.0")

type Invoice struct {
    1: invoice_id u64;
    2: customer_id u64;
    3: amount_cents u64;
    4: is_settled bool;
    7: payment_reference string;
    reserved 5, 6;
}

entity BillingGateway {
    get GetInvoice(id: u64) -> Invoice;
    act SettleInvoice(id: u64) -> Invoice;
}
"#;

const CONTRACT_V2_SRC_BREAKING: &str = r#"
contract com.enterprise.billing @version("2.0.0")

type Invoice struct {
    1: invoice_id u64;
    // Missing customer_id (tag 2) without reserving it!
    3: amount_cents u64;
    4: is_settled bool;
    reserved 5, 6;
}

entity BillingGateway {
    get GetInvoice(id: u64) -> Invoice;
}
"#;

const INVALID_SYNTAX_CONTRACT: &str = r#"
// Missing contract header completely!
type Invoice struct {
    1: invoice_id u64;
}
"#;

const INVALID_LINT_CONTRACT: &str = r#"
contract com.enterprise.badlint @version("1.0.0")

type BadOrder struct {
    2: second u32;
    1: first u32; // Tag 1 after 2 violates ascending order lint rule
}
"#;

#[test]
fn integration_stage56_contract_publishing_and_version_lineage() {
    let secret = [0x77u8; 32];
    let publisher = HgeiV3([0xAA; 32]);
    let mut registry = ContractRegistry::new(secret);

    // 1. Publish V1
    let desc_v1 = registry
        .publish_contract(publisher, CONTRACT_V1_SRC, 1_000_000, false)
        .expect("v1 publication must succeed");

    assert_eq!(desc_v1.log_sequence, 0);
    assert_eq!(desc_v1.publication_hlc, 1_000_000);
    assert!(desc_v1.verify_mac(&secret));
    let v1_hash = desc_v1.contract_hash;

    // 2. Publish V1.1 (Additive Compatible)
    let desc_v1_1 = registry
        .publish_contract(publisher, CONTRACT_V1_1_SRC, 1_100_000, false)
        .expect("v1.1 publication must succeed");

    assert_eq!(desc_v1_1.log_sequence, 1);
    assert_eq!(desc_v1_1.publication_hlc, 1_100_000);
    assert_ne!(desc_v1_1.contract_hash, v1_hash);
    assert_ne!(
        desc_v1_1.transparency_merkle_root,
        desc_v1.transparency_merkle_root
    );
    assert_eq!(desc_v1_1.contract_flags & 0x01, 0x01); // ADDITIVE_COMPATIBLE
    assert!(desc_v1_1.verify_mac(&secret));
    let v1_1_hash = desc_v1_1.contract_hash;

    // 3. Duplicate version publication rejection
    let dup_err = registry
        .publish_contract(publisher, CONTRACT_V1_SRC, 1_200_000, false)
        .unwrap_err();
    assert!(matches!(dup_err, RegistryError::VersionConflict { .. }));

    // 4. Publish V2.0 Breaking Change with explicit opt-in
    let desc_v2 = registry
        .publish_contract(publisher, CONTRACT_V2_SRC_BREAKING, 2_000_000, true)
        .expect("v2 breaking publication with allow_breaking=true must succeed");

    assert_eq!(desc_v2.log_sequence, 2);
    assert_eq!(desc_v2.contract_flags & 0x02, 0x02); // BREAKING_ALLOWED
    assert!(desc_v2.verify_mac(&secret));

    // 5. Verify Content-Addressed Retrieval
    let retrieved_v1 = registry
        .get_by_hash(&v1_hash)
        .expect("must retrieve by v1 hash");
    assert_eq!(retrieved_v1.ast.version, "1.0.0");
    assert_eq!(retrieved_v1.log_sequence, 0);

    let retrieved_v1_1 = registry
        .get_by_hash(&v1_1_hash)
        .expect("must retrieve by v1.1 hash");
    assert_eq!(retrieved_v1_1.ast.version, "1.1.0");
    assert_eq!(retrieved_v1_1.log_sequence, 1);

    // 6. Verify Latest Pointer
    let latest = registry
        .get_latest("com.enterprise.billing")
        .expect("must retrieve latest");
    assert_eq!(latest.ast.version, "2.0.0");
    assert_eq!(latest.log_sequence, 2);

    // 7. Verify Specific Version Lookup
    let v1_by_name = registry
        .get_version("com.enterprise.billing", "1.0.0")
        .expect("must retrieve v1.0.0");
    assert_eq!(v1_by_name.contract_hash, v1_hash);

    // 8. Verify Transparency Log Checkpoint Integrity
    assert_eq!(registry.transparency_log.entries.len(), 3);
    assert_eq!(registry.transparency_log.entries[0].sequence, 0);
    assert_eq!(registry.transparency_log.entries[1].sequence, 1);
    assert_eq!(registry.transparency_log.entries[2].sequence, 2);
    assert_ne!(registry.transparency_log.compute_merkle_root(), [0u8; 32]);
}

#[test]
fn integration_stage56_breaking_change_safeguards_and_linting() {
    let secret = [0x88u8; 32];
    let publisher = HgeiV3([0xBB; 32]);
    let mut registry = ContractRegistry::new(secret);

    // Publish baseline V1
    registry
        .publish_contract(publisher, CONTRACT_V1_SRC, 500_000, false)
        .expect("baseline publication must succeed");

    // Case A: Breaking change without allow_breaking flag must be rejected
    let breaking_err = registry
        .publish_contract(publisher, CONTRACT_V2_SRC_BREAKING, 600_000, false)
        .unwrap_err();

    match breaking_err {
        RegistryError::BreakingChangeDetected(issues) => {
            assert!(!issues.is_empty());
            assert!(issues
                .iter()
                .any(|msg| msg.contains("removed field `customer_id`")));
        }
        other => panic!("expected BreakingChangeDetected, got {:?}", other),
    }

    // Case B: Syntax error rejection (missing contract header)
    let parse_err = registry
        .publish_contract(publisher, INVALID_SYNTAX_CONTRACT, 700_000, false)
        .unwrap_err();
    assert!(matches!(parse_err, RegistryError::ParseError(_)));

    // Case C: Lint error rejection (non-ascending field tags)
    let lint_err = registry
        .publish_contract(publisher, INVALID_LINT_CONTRACT, 800_000, false)
        .unwrap_err();
    assert!(matches!(lint_err, RegistryError::LintError(_)));

    // Verify registry state remained untainted
    assert_eq!(registry.transparency_log.entries.len(), 1);
    let latest = registry.get_latest("com.enterprise.billing").unwrap();
    assert_eq!(latest.ast.version, "1.0.0");
}

#[test]
fn integration_stage56_poly_schema_export_converters() {
    let ast = parse_hcs_contract(CONTRACT_V1_1_SRC).expect("AST parsing must succeed");

    // 1. OpenAPI 3.1 JSON conversion
    let openapi = SchemaConverter::to_openapi_3_1(&ast);
    assert!(openapi.contains("\"openapi\": \"3.1.0\""));
    assert!(openapi.contains("\"title\": \"com.enterprise.billing\""));
    assert!(openapi.contains("\"version\": \"1.1.0\""));
    assert!(openapi.contains("\"Invoice\": {"));
    assert!(openapi.contains("\"invoice_id\": { \"type\": \"integer\" }"));
    assert!(openapi.contains("\"customer_id\": { \"type\": \"integer\" }"));
    assert!(openapi.contains("\"is_settled\": { \"type\": \"boolean\" }"));
    assert!(openapi.contains("\"payment_reference\": { \"type\": \"string\" }"));

    // 2. Protobuf v3 conversion
    let proto = SchemaConverter::to_protobuf_v3(&ast);
    assert!(proto.contains("syntax = \"proto3\";"));
    assert!(proto.contains("package com_enterprise_billing;"));
    assert!(proto.contains("message Invoice {"));
    assert!(proto.contains("uint64 invoice_id = 1;"));
    assert!(proto.contains("uint64 customer_id = 2;"));
    assert!(proto.contains("bool is_settled = 4;"));
    assert!(proto.contains("string payment_reference = 7;"));
    assert!(proto.contains("service BillingGatewayService {"));
    assert!(proto.contains("rpc GetInvoice(Empty) returns (Empty);"));
    assert!(proto.contains("rpc SettleInvoice(Empty) returns (Empty);"));

    // 3. GraphQL SDL conversion
    let gql = SchemaConverter::to_graphql_sdl(&ast);
    assert!(gql.contains("type Invoice {"));
    assert!(gql.contains("invoice_id: Int"));
    assert!(gql.contains("is_settled: Boolean"));
    assert!(gql.contains("payment_reference: String"));
    assert!(gql.contains("type Query {"));
    assert!(gql.contains("GetInvoice: String"));
    assert!(gql.contains("type Mutation {"));
    assert!(gql.contains("SettleInvoice: String"));
}

#[test]
fn integration_stage56_canonical_208_byte_wire_codec_and_tamper_rejection() {
    let secret = [0x99u8; 32];
    let publisher = HgeiV3([0x12; 32]);
    let hash = HcsContractHash([0x34; 32]);
    let merkle_root = [0x56; 32];

    let desc = ContractRegistryDescriptor::new_signed(
        [0x78; 32],
        publisher,
        hash,
        42,
        9_999_999,
        "4.1.2",
        0x01 | 0x04,
        "com.corp.auth",
        merkle_root,
        [0x00, 0x01, 0x02, 0x03],
        &secret,
    );

    // Serialization
    let wire = desc.to_wire_bytes();
    assert_eq!(wire.len(), 208);
    assert_eq!(&wire[0..4], &REGISTRY_MAGIC);

    // Deserialization & Authentication
    let decoded = ContractRegistryDescriptor::from_wire_bytes(&wire)
        .expect("canonical wire frame must parse");
    assert_eq!(decoded.registration_id, [0x78; 32]);
    assert_eq!(decoded.publisher_hgei, publisher);
    assert_eq!(decoded.contract_hash, hash);
    assert_eq!(decoded.log_sequence, 42);
    assert_eq!(decoded.publication_hlc, 9_999_999);
    assert_eq!(decoded.version_packed, (4 << 16) | (1 << 8) | 2);
    assert_eq!(decoded.transparency_merkle_root, merkle_root);
    assert_eq!(decoded.reserved, [0x00, 0x01, 0x02, 0x03]);
    assert!(decoded.verify_mac(&secret));

    // Wrong secret verification fails
    let wrong_secret = [0x00u8; 32];
    assert!(!decoded.verify_mac(&wrong_secret));

    // Tamper each logical zone:
    // 1. Tamper registration_id (byte 10)
    let mut tampered = wire;
    tampered[10] ^= 0xFF;
    let dec_t1 = ContractRegistryDescriptor::from_wire_bytes(&tampered).unwrap();
    assert!(!dec_t1.verify_mac(&secret));

    // 2. Tamper publisher (byte 40)
    let mut tampered = wire;
    tampered[40] ^= 0x01;
    let dec_t2 = ContractRegistryDescriptor::from_wire_bytes(&tampered).unwrap();
    assert!(!dec_t2.verify_mac(&secret));

    // 3. Tamper contract_hash (byte 70)
    let mut tampered = wire;
    tampered[70] ^= 0x80;
    let dec_t3 = ContractRegistryDescriptor::from_wire_bytes(&tampered).unwrap();
    assert!(!dec_t3.verify_mac(&secret));

    // 4. Tamper sequence (byte 107)
    let mut tampered = wire;
    tampered[107] ^= 0x01;
    let dec_t4 = ContractRegistryDescriptor::from_wire_bytes(&tampered).unwrap();
    assert!(!dec_t4.verify_mac(&secret));

    // 5. Tamper publication HLC (byte 115)
    let mut tampered = wire;
    tampered[115] ^= 0x01;
    let dec_t5 = ContractRegistryDescriptor::from_wire_bytes(&tampered).unwrap();
    assert!(!dec_t5.verify_mac(&secret));

    // 6. Tamper packed version (byte 119)
    let mut tampered = wire;
    tampered[119] ^= 0x01;
    let dec_t6 = ContractRegistryDescriptor::from_wire_bytes(&tampered).unwrap();
    assert!(!dec_t6.verify_mac(&secret));

    // 7. Tamper contract flags (byte 123)
    let mut tampered = wire;
    tampered[123] ^= 0x01;
    let dec_t7 = ContractRegistryDescriptor::from_wire_bytes(&tampered).unwrap();
    assert!(!dec_t7.verify_mac(&secret));

    // 8. Tamper short tag (byte 130)
    let mut tampered = wire;
    tampered[130] ^= 0x01;
    let dec_t8 = ContractRegistryDescriptor::from_wire_bytes(&tampered).unwrap();
    assert!(!dec_t8.verify_mac(&secret));

    // 9. Tamper Merkle root (byte 150)
    let mut tampered = wire;
    tampered[150] ^= 0x01;
    let dec_t9 = ContractRegistryDescriptor::from_wire_bytes(&tampered).unwrap();
    assert!(!dec_t9.verify_mac(&secret));

    // 10. Tamper reserved (byte 174)
    let mut tampered = wire;
    tampered[174] ^= 0x01;
    let dec_t10 = ContractRegistryDescriptor::from_wire_bytes(&tampered).unwrap();
    assert!(!dec_t10.verify_mac(&secret));

    // 11. Tamper auth MAC itself (byte 190)
    let mut tampered = wire;
    tampered[190] ^= 0x01;
    let dec_t11 = ContractRegistryDescriptor::from_wire_bytes(&tampered).unwrap();
    assert!(!dec_t11.verify_mac(&secret));

    // 12. Invalid wire length
    assert_eq!(
        ContractRegistryDescriptor::from_wire_bytes(&wire[0..207]),
        Err(RegistryError::InvalidWireLength {
            expected: 208,
            received: 207,
        })
    );

    // 13. Corrupted magic
    let mut bad_magic = wire;
    bad_magic[0] = 0x00;
    assert_eq!(
        ContractRegistryDescriptor::from_wire_bytes(&bad_magic),
        Err(RegistryError::InvalidMagic)
    );
}
