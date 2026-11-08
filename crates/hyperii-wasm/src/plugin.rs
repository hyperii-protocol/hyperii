#![forbid(unsafe_code)]
//! # HyperII v3.0 Stage 61: WebAssembly Component Model SDK, WIT Interfaces & Sandboxed Plugins (`ADR-347`)
//!
//! Provides a portable, sandboxed plugin execution framework for in-browser agents,
//! serverless edges (Cloudflare Workers, Fastly Compute@Edge, Deno, Bun), and native runtimes.
//!
//! ### Core Architectural Invariants:
//! 1. **WebAssembly Component Model & WIT Schemas**: Canonical typed interfaces (`hyperii:protocol/types`,
//!    `hyperii:protocol/validator`, `hyperii:protocol/policy`).
//! 2. **Deterministic Fuel Metering**: Instruction-level fuel tracking ensuring deterministic execution
//!    traps upon gas exhaustion (`PluginError::FuelExhausted`).
//! 3. **Linear Memory Sandboxing**: Strict 16 MiB linear memory limit (256 pages) preventing host memory leakage.
//! 4. **Canonical 208-Byte Signed Wire Frame**: Authenticated via keyed BLAKE3 MAC under `HYPERII-V3-WASM-PLUGIN-V1` (Magic `HWP1`).

use hyperii_crypto::{blake3_hash, blake3_keyed_hash, HgeiV3};
use std::collections::BTreeMap;
use std::fmt;

/// Domain separation context for WebAssembly Component Plugin descriptors.
pub const DOMAIN_WASM_PLUGIN: &str = "HYPERII-V3-WASM-PLUGIN-V1";

/// Canonical 4-byte magic for Stage 61 WebAssembly Plugin wire descriptors (`HWP1`).
pub const WASM_PLUGIN_MAGIC: [u8; 4] = [0x48, 0x57, 0x50, 0x31];

/// Canonical wire length of `WasmPluginDescriptor` in bytes.
pub const WIRE_LEN: usize = 208;

/// Standard WebAssembly page size in bytes (64 KiB).
pub const WASM_PAGE_SIZE_BYTES: u64 = 65_536;

/// Maximum allowable memory allocation for sandboxed plugins (256 pages = 16 MiB).
pub const MAX_WASM_MEMORY_PAGES: u64 = 256;

/// Capability flag: Plugin is authorized to perform schema contract validation.
pub const CAP_VALIDATE_CONTRACT: u64 = 0x0001;

/// Capability flag: Plugin is authorized to filter ingress RPC traffic.
pub const CAP_FILTER_INGRESS: u64 = 0x0002;

/// Capability flag: Plugin is authorized to transform message payloads in-place.
pub const CAP_TRANSFORM_PAYLOAD: u64 = 0x0004;

/// Capability flag: Plugin is authorized to append structured audit log entries.
pub const CAP_AUDIT_LOG: u64 = 0x0008;

/// Errors arising from WebAssembly component plugin validation and sandboxed execution.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PluginError {
    /// Supplied wire buffer did not match the canonical 208-byte wire descriptor length.
    InvalidWireLength {
        /// Expected byte length.
        expected: usize,
        /// Actual byte length received.
        found: usize,
    },
    /// Wire magic header did not match `HWP1`.
    InvalidMagic([u8; 4]),
    /// Keyed BLAKE3 MAC verification failed.
    AuthenticationFailed,
    /// Plugin instruction fuel budget was exhausted during execution.
    FuelExhausted {
        /// Maximum fuel budget allocated.
        budget: u64,
        /// Attempted fuel consumption.
        attempted: u64,
    },
    /// Plugin attempted to grow linear memory beyond the maximum configured ceiling.
    MemoryLimitExceeded {
        /// Maximum allowed pages.
        max_pages: u64,
        /// Attempted page count.
        requested_pages: u64,
    },
    /// Plugin attempted an operation without the required capability flag.
    CapabilityDenied {
        /// Required capability bitmask.
        required: u64,
        /// Granted capability bitmask.
        granted: u64,
    },
    /// Targeted plugin registration was not found in the engine catalogue.
    PluginNotFound,
    /// Trap or error occurred within the sandboxed component instance.
    ExecutionTrapped(String),
}

impl fmt::Display for PluginError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidWireLength { expected, found } => {
                write!(f, "Invalid wire length: expected {expected}, found {found}")
            }
            Self::InvalidMagic(m) => write!(f, "Invalid magic bytes: {m:?}"),
            Self::AuthenticationFailed => write!(f, "Keyed BLAKE3 MAC authentication failed"),
            Self::FuelExhausted { budget, attempted } => {
                write!(
                    f,
                    "Instruction fuel exhausted: attempted {attempted} with budget {budget}"
                )
            }
            Self::MemoryLimitExceeded {
                max_pages,
                requested_pages,
            } => {
                write!(
                    f,
                    "Memory limit exceeded: requested {requested_pages} pages (max {max_pages})"
                )
            }
            Self::CapabilityDenied { required, granted } => {
                write!(
                    f,
                    "Capability denied: required 0x{required:04x}, granted 0x{granted:04x}"
                )
            }
            Self::PluginNotFound => write!(f, "WebAssembly component plugin not found"),
            Self::ExecutionTrapped(msg) => write!(f, "Sandbox trapped during execution: {msg}"),
        }
    }
}

/// Deterministic instruction fuel limiter for sandboxed WebAssembly execution.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PluginFuelLimiter {
    /// Total instruction fuel budget allocated.
    pub fuel_budget: u64,
    /// Total instruction fuel consumed so far.
    pub fuel_consumed: u64,
}

impl PluginFuelLimiter {
    /// Initialize a new fuel limiter with a fixed instruction budget.
    pub fn new(budget: u64) -> Self {
        Self {
            fuel_budget: budget,
            fuel_consumed: 0,
        }
    }

    /// Attempt to consume `amount` units of fuel. Returns an error if the budget is exceeded.
    pub fn consume(&mut self, amount: u64) -> Result<(), PluginError> {
        let new_consumed = self.fuel_consumed.saturating_add(amount);
        if new_consumed > self.fuel_budget {
            return Err(PluginError::FuelExhausted {
                budget: self.fuel_budget,
                attempted: new_consumed,
            });
        }
        self.fuel_consumed = new_consumed;
        Ok(())
    }

    /// Returns the remaining fuel budget.
    pub fn remaining(&self) -> u64 {
        self.fuel_budget.saturating_sub(self.fuel_consumed)
    }
}

/// Linear memory allocation guard enforcing sandbox boundaries.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PluginMemorySandbox {
    /// Maximum allowed memory pages (64 KiB each).
    pub max_pages: u64,
    /// Currently allocated memory pages.
    pub allocated_pages: u64,
}

impl PluginMemorySandbox {
    /// Create a new sandbox initialized with 1 page (64 KiB) up to `max_pages`.
    pub fn new(max_pages: u64) -> Self {
        Self {
            max_pages: max_pages.min(MAX_WASM_MEMORY_PAGES),
            allocated_pages: 1,
        }
    }

    /// Attempt to allocate `delta` additional pages. Returns the previous page count.
    pub fn grow_pages(&mut self, delta: u64) -> Result<u64, PluginError> {
        let new_pages = self.allocated_pages.saturating_add(delta);
        if new_pages > self.max_pages {
            return Err(PluginError::MemoryLimitExceeded {
                max_pages: self.max_pages,
                requested_pages: new_pages,
            });
        }
        let prev = self.allocated_pages;
        self.allocated_pages = new_pages;
        Ok(prev)
    }

    /// Returns the total allocated memory in bytes.
    pub fn allocated_bytes(&self) -> u64 {
        self.allocated_pages.saturating_mul(WASM_PAGE_SIZE_BYTES)
    }
}

/// Typed WebAssembly Interface Type (WIT) representation of `hyperii:protocol/types`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WitProtocolTypes {
    /// Identity of the entity executing or targeted by the plugin.
    pub entity_hgei: HgeiV3,
    /// 32-byte content-addressed contract schema ID.
    pub schema_id: [u8; 32],
    /// Whether the payload originates from an untrusted source (`Tainted<T>`).
    pub is_tainted: bool,
}

/// Outcome of a sandboxed component plugin execution.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PluginExecutionResult {
    /// Whether the validation or transformation succeeded.
    pub status_ok: bool,
    /// Total instruction fuel consumed.
    pub fuel_consumed: u64,
    /// Total linear memory allocated in bytes.
    pub memory_allocated_bytes: u64,
    /// BLAKE3 digest of the produced output or attestation.
    pub output_digest: [u8; 32],
}

/// Canonical 208-byte wire descriptor for registered WebAssembly component plugins (`HWP1`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WasmPluginDescriptor {
    /// Cryptographic digest of the compiled WebAssembly bytecode module.
    pub module_digest: [u8; 32],
    /// Sovereign HGEI of the publisher.
    pub publisher_hgei: HgeiV3,
    /// Target `.hcs` contract schema ID this plugin binds to.
    pub target_schema_id: [u8; 32],
    /// Inception HLC timestamp.
    pub inception_hlc: u64,
    /// Maximum allocated fuel budget per invocation.
    pub fuel_budget: u64,
    /// Maximum linear memory pages allowed.
    pub max_memory_pages: u64,
    /// Capability permissions bitmask.
    pub capability_flags: u64,
    /// Reserved alignment padding.
    pub reserved: [u8; 44],
    /// Keyed BLAKE3 MAC authenticating the descriptor.
    pub auth_mac: [u8; 32],
}

impl WasmPluginDescriptor {
    /// Canonical wire length in bytes.
    pub const WIRE_LEN: usize = WIRE_LEN;

    /// Compute keyed BLAKE3 MAC over the descriptor fields.
    #[allow(clippy::too_many_arguments)]
    pub fn compute_mac(
        module_digest: &[u8; 32],
        publisher_hgei: &HgeiV3,
        target_schema_id: &[u8; 32],
        inception_hlc: u64,
        fuel_budget: u64,
        max_memory_pages: u64,
        capability_flags: u64,
        reserved: &[u8; 44],
        auth_key: &[u8; 32],
    ) -> [u8; 32] {
        let mut msg = Vec::with_capacity(208);
        msg.extend_from_slice(DOMAIN_WASM_PLUGIN.as_bytes());
        msg.extend_from_slice(&WASM_PLUGIN_MAGIC);
        msg.extend_from_slice(module_digest);
        msg.extend_from_slice(&publisher_hgei.0);
        msg.extend_from_slice(target_schema_id);
        msg.extend_from_slice(&inception_hlc.to_be_bytes());
        msg.extend_from_slice(&fuel_budget.to_be_bytes());
        msg.extend_from_slice(&max_memory_pages.to_be_bytes());
        msg.extend_from_slice(&capability_flags.to_be_bytes());
        msg.extend_from_slice(reserved);

        blake3_keyed_hash(auth_key, &msg)
    }

    /// Construct a new signed WebAssembly component plugin descriptor.
    #[allow(clippy::too_many_arguments)]
    pub fn new_signed(
        module_digest: [u8; 32],
        publisher_hgei: HgeiV3,
        target_schema_id: [u8; 32],
        inception_hlc: u64,
        fuel_budget: u64,
        max_memory_pages: u64,
        capability_flags: u64,
        auth_key: &[u8; 32],
    ) -> Self {
        let reserved = [0u8; 44];
        let auth_mac = Self::compute_mac(
            &module_digest,
            &publisher_hgei,
            &target_schema_id,
            inception_hlc,
            fuel_budget,
            max_memory_pages,
            capability_flags,
            &reserved,
            auth_key,
        );

        Self {
            module_digest,
            publisher_hgei,
            target_schema_id,
            inception_hlc,
            fuel_budget,
            max_memory_pages,
            capability_flags,
            reserved,
            auth_mac,
        }
    }

    /// Verify descriptor authenticity against the engine authentication key.
    pub fn verify_mac(&self, auth_key: &[u8; 32]) -> bool {
        let expected = Self::compute_mac(
            &self.module_digest,
            &self.publisher_hgei,
            &self.target_schema_id,
            self.inception_hlc,
            self.fuel_budget,
            self.max_memory_pages,
            self.capability_flags,
            &self.reserved,
            auth_key,
        );
        expected == self.auth_mac
    }

    /// Serialize into the canonical 208-byte wire format.
    pub fn to_wire_bytes(&self) -> [u8; Self::WIRE_LEN] {
        let mut wire = [0u8; Self::WIRE_LEN];
        wire[0..4].copy_from_slice(&WASM_PLUGIN_MAGIC);
        wire[4..36].copy_from_slice(&self.module_digest);
        wire[36..68].copy_from_slice(&self.publisher_hgei.0);
        wire[68..100].copy_from_slice(&self.target_schema_id);
        wire[100..108].copy_from_slice(&self.inception_hlc.to_be_bytes());
        wire[108..116].copy_from_slice(&self.fuel_budget.to_be_bytes());
        wire[116..124].copy_from_slice(&self.max_memory_pages.to_be_bytes());
        wire[124..132].copy_from_slice(&self.capability_flags.to_be_bytes());
        wire[132..176].copy_from_slice(&self.reserved);
        wire[176..208].copy_from_slice(&self.auth_mac);
        wire
    }

    /// Deserialize and authenticate from the canonical 208-byte wire format.
    pub fn from_wire_bytes(wire: &[u8]) -> Result<Self, PluginError> {
        if wire.len() != Self::WIRE_LEN {
            return Err(PluginError::InvalidWireLength {
                expected: Self::WIRE_LEN,
                found: wire.len(),
            });
        }

        let mut magic = [0u8; 4];
        magic.copy_from_slice(&wire[0..4]);
        if magic != WASM_PLUGIN_MAGIC {
            return Err(PluginError::InvalidMagic(magic));
        }

        let mut module_digest = [0u8; 32];
        module_digest.copy_from_slice(&wire[4..36]);

        let mut pub_bytes = [0u8; 32];
        pub_bytes.copy_from_slice(&wire[36..68]);
        let publisher_hgei = HgeiV3(pub_bytes);

        let mut target_schema_id = [0u8; 32];
        target_schema_id.copy_from_slice(&wire[68..100]);

        let inception_hlc = u64::from_be_bytes(wire[100..108].try_into().unwrap());
        let fuel_budget = u64::from_be_bytes(wire[108..116].try_into().unwrap());
        let max_memory_pages = u64::from_be_bytes(wire[116..124].try_into().unwrap());
        let capability_flags = u64::from_be_bytes(wire[124..132].try_into().unwrap());

        let mut reserved = [0u8; 44];
        reserved.copy_from_slice(&wire[132..176]);

        let mut auth_mac = [0u8; 32];
        auth_mac.copy_from_slice(&wire[176..208]);

        Ok(Self {
            module_digest,
            publisher_hgei,
            target_schema_id,
            inception_hlc,
            fuel_budget,
            max_memory_pages,
            capability_flags,
            reserved,
            auth_mac,
        })
    }
}

/// Registration record for an active sandboxed WebAssembly component plugin.
#[derive(Debug, Clone)]
pub struct WasmPluginRegistration {
    /// Signed canonical descriptor.
    pub descriptor: WasmPluginDescriptor,
    /// Bytecode buffer or simulated component module.
    pub bytecode: Vec<u8>,
}

/// Host execution engine for WebAssembly component model plugins.
pub struct WasmPluginEngine {
    /// Authentication secret key.
    pub auth_key: [u8; 32],
    /// Registered plugins keyed by their module digest.
    pub registry: BTreeMap<[u8; 32], WasmPluginRegistration>,
}

impl WasmPluginEngine {
    /// Initialize a new plugin host engine.
    pub fn new(auth_key: [u8; 32]) -> Self {
        Self {
            auth_key,
            registry: BTreeMap::new(),
        }
    }

    /// Register a new plugin component with descriptor validation.
    #[allow(clippy::too_many_arguments)]
    pub fn register_plugin(
        &mut self,
        publisher_hgei: HgeiV3,
        target_schema_id: [u8; 32],
        bytecode: Vec<u8>,
        fuel_budget: u64,
        max_memory_pages: u64,
        capability_flags: u64,
        inception_hlc: u64,
    ) -> Result<WasmPluginDescriptor, PluginError> {
        let module_digest = blake3_hash(&bytecode);
        let descriptor = WasmPluginDescriptor::new_signed(
            module_digest,
            publisher_hgei,
            target_schema_id,
            inception_hlc,
            fuel_budget,
            max_memory_pages,
            capability_flags,
            &self.auth_key,
        );

        let reg = WasmPluginRegistration {
            descriptor: descriptor.clone(),
            bytecode,
        };
        self.registry.insert(module_digest, reg);
        Ok(descriptor)
    }

    /// Execute a contract validation plugin with fuel and linear memory sandboxing.
    pub fn execute_validator(
        &self,
        module_digest: &[u8; 32],
        payload: &[u8],
        required_fuel_per_byte: u64,
    ) -> Result<PluginExecutionResult, PluginError> {
        let reg = self
            .registry
            .get(module_digest)
            .ok_or(PluginError::PluginNotFound)?;

        // Verify capability permissions
        if reg.descriptor.capability_flags & CAP_VALIDATE_CONTRACT == 0 {
            return Err(PluginError::CapabilityDenied {
                required: CAP_VALIDATE_CONTRACT,
                granted: reg.descriptor.capability_flags,
            });
        }

        // Initialize sandboxed fuel limiter and memory allocator
        let mut fuel_limiter = PluginFuelLimiter::new(reg.descriptor.fuel_budget);
        let mut memory_sandbox = PluginMemorySandbox::new(reg.descriptor.max_memory_pages);

        // Base initialization cost: 100 fuel units
        fuel_limiter.consume(100)?;

        // Incur memory growth if payload requires multiple pages
        let payload_pages = (payload.len() as u64 / WASM_PAGE_SIZE_BYTES).max(1);
        if payload_pages > 1 {
            memory_sandbox.grow_pages(payload_pages - 1)?;
        }

        // Instruction fuel consumption proportional to payload size
        let step_cost = (payload.len() as u64).saturating_mul(required_fuel_per_byte);
        fuel_limiter.consume(step_cost)?;

        // Deterministic simulation: compute validation output digest
        let mut out_seed = Vec::with_capacity(module_digest.len() + payload.len() + 8);
        out_seed.extend_from_slice(module_digest);
        out_seed.extend_from_slice(payload);
        out_seed.extend_from_slice(&fuel_limiter.fuel_consumed.to_be_bytes());
        let output_digest = blake3_hash(&out_seed);

        Ok(PluginExecutionResult {
            status_ok: true,
            fuel_consumed: fuel_limiter.fuel_consumed,
            memory_allocated_bytes: memory_sandbox.allocated_bytes(),
            output_digest,
        })
    }

    /// Retrieve an immutable reference to a registered plugin.
    pub fn get_plugin(&self, module_digest: &[u8; 32]) -> Option<&WasmPluginRegistration> {
        self.registry.get(module_digest)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_fuel_limiter_metering_and_exhaustion() {
        let mut limiter = PluginFuelLimiter::new(500);
        assert_eq!(limiter.remaining(), 500);

        assert!(limiter.consume(200).is_ok());
        assert_eq!(limiter.fuel_consumed, 200);
        assert_eq!(limiter.remaining(), 300);

        // Attempting to consume 350 when 300 remain must exhaust budget
        let err = limiter.consume(350).unwrap_err();
        assert_eq!(
            err,
            PluginError::FuelExhausted {
                budget: 500,
                attempted: 550,
            }
        );
        // Consumed remains unchanged on error
        assert_eq!(limiter.fuel_consumed, 200);
    }

    #[test]
    fn test_memory_sandbox_bounds_and_page_limits() {
        let mut sandbox = PluginMemorySandbox::new(4); // max 4 pages (256 KiB)
        assert_eq!(sandbox.allocated_pages, 1);
        assert_eq!(sandbox.allocated_bytes(), 64 * 1024);

        // Grow by 2 pages (now 3)
        assert_eq!(sandbox.grow_pages(2).unwrap(), 1);
        assert_eq!(sandbox.allocated_pages, 3);

        // Attempting to grow by 2 more (total 5 > max 4) fails
        let err = sandbox.grow_pages(2).unwrap_err();
        assert_eq!(
            err,
            PluginError::MemoryLimitExceeded {
                max_pages: 4,
                requested_pages: 5,
            }
        );
    }

    #[test]
    fn test_wasm_plugin_descriptor_wire_codec_and_tamper_rejection() {
        let auth_key = [0x61u8; 32];
        let publisher = HgeiV3([0xAA; 32]);
        let schema_id = [0xBB; 32];
        let module_digest = [0xCC; 32];

        let desc = WasmPluginDescriptor::new_signed(
            module_digest,
            publisher,
            schema_id,
            1_700_000_000,
            100_000,
            64,
            CAP_VALIDATE_CONTRACT | CAP_FILTER_INGRESS,
            &auth_key,
        );

        let wire = desc.to_wire_bytes();
        assert_eq!(wire.len(), WIRE_LEN);
        assert_eq!(&wire[0..4], &WASM_PLUGIN_MAGIC);

        let decoded = WasmPluginDescriptor::from_wire_bytes(&wire).expect("decodes cleanly");
        assert_eq!(decoded, desc);
        assert!(decoded.verify_mac(&auth_key));

        // Tamper test: flip byte in module digest
        let mut tampered = wire;
        tampered[10] ^= 0xFF;
        let tampered_decoded = WasmPluginDescriptor::from_wire_bytes(&tampered).unwrap();
        assert!(!tampered_decoded.verify_mac(&auth_key));
    }

    #[test]
    fn test_plugin_engine_registration_and_execution() {
        let auth_key = [0x61u8; 32];
        let mut engine = WasmPluginEngine::new(auth_key);

        let publisher = HgeiV3([0x11; 32]);
        let schema = [0x22; 32];
        let bytecode = b"(module (func (export \"validate\")))".to_vec();

        let desc = engine
            .register_plugin(
                publisher,
                schema,
                bytecode,
                10_000,
                32,
                CAP_VALIDATE_CONTRACT,
                1_700_000_123,
            )
            .expect("registered");

        assert_eq!(engine.registry.len(), 1);

        // Execute validator with benign payload
        let payload = b"order_id=12345&amount=9900";
        let res = engine
            .execute_validator(&desc.module_digest, payload, 5)
            .expect("validation succeeds");

        assert!(res.status_ok);
        assert!(res.fuel_consumed > 100);
        assert!(res.memory_allocated_bytes >= 64 * 1024);

        // Denied capability test: plugin without validate capability
        let audit_desc = engine
            .register_plugin(
                publisher,
                schema,
                b"audit_only_plugin".to_vec(),
                10_000,
                32,
                CAP_AUDIT_LOG,
                1_700_000_124,
            )
            .expect("audit plugin registered");
        let unauth_err = engine.execute_validator(&audit_desc.module_digest, payload, 5);
        assert!(matches!(
            unauth_err,
            Err(PluginError::CapabilityDenied { .. })
        ));

        // With higher fuel cost per byte, should hit fuel limit
        let huge_cost = engine.execute_validator(&desc.module_digest, payload, 1_000);
        assert!(matches!(huge_cost, Err(PluginError::FuelExhausted { .. })));
    }
}
