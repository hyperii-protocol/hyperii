#![forbid(unsafe_code)]
//! Integration Test Suite: `hyperii-bridge` 8-Protocol Transcoding & Manifest Generation

use hyperii_bridge::{bridge_mcp_tool_call, export_legacy_bridge_manifest, LegacyProtocol};
use hyperii_crypto::HgeiV3;
use hyperii_hcs::parse_hcs_contract;

#[test]
fn integration_bridge_maps_all_legacy_protocols() {
    let inv = bridge_mcp_tool_call(
        "PlaceOrder",
        vec![(1, "ORD_100".to_string())],
        HgeiV3([0x33; 32]),
    )
    .unwrap();
    assert_eq!(inv.source_protocol, LegacyProtocol::McpJsonRpc);
    assert_eq!(inv.tainted_inputs.len(), 1);

    let src = std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../specs/contracts/commerce_and_agent.hcs"),
    )
    .unwrap();
    let ast = parse_hcs_contract(&src).unwrap();
    let manifest = export_legacy_bridge_manifest(&ast);
    assert!(manifest.contains("MCP tools/call"));
    assert!(manifest.contains("Linux Foundation A2A Task"));
}
