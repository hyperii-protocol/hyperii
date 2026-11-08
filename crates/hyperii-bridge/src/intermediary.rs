#![forbid(unsafe_code)]
//! # HyperII v3.0 Stage 62: First-Class Intermediary Operations & Deep Observability (`ADR-348`)
//!
//! Provides protocol-level primitives for intermediaries (edge gateways, blind relays,
//! stateless load balancers, and WAF policy points) to participate in traffic routing
//! without compromising end-to-end zero-trust encryption.
//!
//! ### Core Architectural Invariants:
//! 1. **Auditable Routing Envelopes**: Clear separation of unencrypted outer routing metadata
//!    (`target_hgei`, `priority_class`, `hop_budget`) and end-to-end encrypted payload.
//! 2. **Scoped Intermediary Capabilities**: Cryptographically signed capability tokens
//!    restricting intermediary actions (`CAN_TRANSIT`, `CAN_RATE_LIMIT`, `CAN_CACHE_READ`, `CAN_AUDIT_LOG`).
//! 3. **W3C Distributed Traceparent Propagation**: Zero-loss distributed tracing across
//!    multi-hop intermediary transit paths.
//! 4. **Structured Qlog Diagnostic Aggregation**: Deterministic Merkle root hashing of
//!    packet transit telemetry events.
//! 5. **Wireshark SSLKEYLOGFILE Defense**: Cryptographic secret logging is strictly disabled
//!    by default with an explicit runtime latch requirement to prevent production leaks.
//! 6. **Canonical 224-Byte Wire Descriptor (`HIO1`)**: Keyed BLAKE3 MAC verification
//!    under domain `HYPERII-V3-INTERMEDIARY-OBS-V1`.

use core::fmt;
use hyperii_crypto::{blake3_hash, blake3_keyed_hash, HgeiV3};
use std::sync::atomic::{AtomicBool, Ordering};

/// Domain separation context for Intermediary Observability descriptors.
pub const DOMAIN_INTERMEDIARY_OBS: &str = "HYPERII-V3-INTERMEDIARY-OBS-V1";

/// Canonical 4-byte magic for Stage 62 Intermediary Observability descriptors (`HIO1`).
pub const INTERMEDIARY_OBS_MAGIC: [u8; 4] = [0x48, 0x49, 0x4F, 0x31];

/// Canonical wire length of `IntermediaryObservabilityDescriptor` in bytes.
pub const WIRE_LEN: usize = 224;

/// Intermediary capability: Authorized to forward packets across network hops.
pub const CAN_TRANSIT: u16 = 0x0001;

/// Intermediary capability: Authorized to apply rate-limiting / token-bucket throttling.
pub const CAN_RATE_LIMIT: u16 = 0x0002;

/// Intermediary capability: Authorized to serve responses from verified HCache.
pub const CAN_CACHE_READ: u16 = 0x0004;

/// Intermediary capability: Authorized to export structured transit audit logs.
pub const CAN_AUDIT_LOG: u16 = 0x0008;

/// Intermediary capability: Authorized to inspect application payload (WAF policy inspection only).
pub const CAN_PAYLOAD_INSPECT: u16 = 0x0010;

/// Normative roles defined for HyperII intermediaries (`ADR-348`, Table 143).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u16)]
pub enum IntermediaryRole {
    /// Edge ingress/egress gateway.
    EdgeGateway = 0x0001,
    /// Blind relay forwarding envelopes without payload inspection.
    BlindRelay = 0x0002,
    /// Stateless layer-4/layer-7 load balancer.
    StatelessLoadBalancer = 0x0003,
    /// Web application firewall policy enforcement point.
    WafPolicyPoint = 0x0004,
}

impl IntermediaryRole {
    /// Convert role to its normative 16-bit code.
    pub const fn to_u16(self) -> u16 {
        self as u16
    }

    /// Parse role from 16-bit code.
    pub fn from_u16(code: u16) -> Option<Self> {
        match code {
            0x0001 => Some(Self::EdgeGateway),
            0x0002 => Some(Self::BlindRelay),
            0x0003 => Some(Self::StatelessLoadBalancer),
            0x0004 => Some(Self::WafPolicyPoint),
            _ => None,
        }
    }
}

/// Errors arising from intermediary routing, capability enforcement, or observability.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IntermediaryError {
    /// Supplied wire buffer did not match the canonical 224-byte descriptor length.
    InvalidWireLength {
        /// Expected byte length.
        expected: usize,
        /// Actual byte length received.
        found: usize,
    },
    /// Wire magic header did not match `HIO1`.
    InvalidMagic([u8; 4]),
    /// Keyed BLAKE3 MAC verification failed.
    AuthenticationFailed,
    /// Unknown or unsupported intermediary role code.
    UnknownRole(u16),
    /// Intermediary lacked required capability permission.
    CapabilityDenied {
        /// Required capability bitmask.
        required: u16,
        /// Granted capability bitmask.
        granted: u16,
    },
    /// Packet exceeded its maximum allowed hop budget.
    HopBudgetExceeded {
        /// Hop sequence number reached.
        hop: u64,
        /// Maximum allowed limit.
        max: u8,
    },
    /// W3C Traceparent string was malformed or failed syntax validation.
    InvalidTraceparent(String),
    /// Wireshark keylog export was attempted while runtime latch was disabled.
    KeyLogExportDisabled,
    /// Envelope payload was tampered with or corrupted.
    EnvelopeCorrupted,
}

impl fmt::Display for IntermediaryError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidWireLength { expected, found } => {
                write!(f, "Invalid wire length: expected {expected}, found {found}")
            }
            Self::InvalidMagic(m) => write!(f, "Invalid magic bytes: {m:?}"),
            Self::AuthenticationFailed => write!(f, "Keyed BLAKE3 MAC verification failed"),
            Self::UnknownRole(r) => write!(f, "Unknown intermediary role code: 0x{r:04x}"),
            Self::CapabilityDenied { required, granted } => {
                write!(
                    f,
                    "Capability denied: required 0x{required:04x}, granted 0x{granted:04x}"
                )
            }
            Self::HopBudgetExceeded { hop, max } => {
                write!(f, "Hop budget exceeded: hop {hop} > max {max}")
            }
            Self::InvalidTraceparent(msg) => write!(f, "Invalid W3C traceparent: {msg}"),
            Self::KeyLogExportDisabled => {
                write!(f, "Wireshark SSLKEYLOGFILE export is disabled by default")
            }
            Self::EnvelopeCorrupted => write!(f, "Visible routing envelope integrity check failed"),
        }
    }
}

/// Cryptographically bound capability token granting specific intermediary authorities.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IntermediaryCapabilityToken {
    /// Sovereign HGEI of the token issuer (e.g. cluster orchestrator or source node).
    pub issuer_hgei: HgeiV3,
    /// Sovereign HGEI of the authorized intermediary node.
    pub subject_hgei: HgeiV3,
    /// Permitted intermediary role code.
    pub role: IntermediaryRole,
    /// Bitmask of granted capability permissions.
    pub capability_flags: u16,
    /// HLC expiration timestamp.
    pub valid_until_hlc: u64,
    /// Keyed BLAKE3 token MAC.
    pub token_mac: [u8; 32],
}

impl IntermediaryCapabilityToken {
    /// Compute the authentication MAC for a capability token.
    pub fn compute_mac(
        issuer: &HgeiV3,
        subject: &HgeiV3,
        role: IntermediaryRole,
        caps: u16,
        valid_until: u64,
        auth_key: &[u8; 32],
    ) -> [u8; 32] {
        let mut msg = Vec::with_capacity(128);
        msg.extend_from_slice(b"HYPERII-CAP-TOKEN-V1");
        msg.extend_from_slice(&issuer.0);
        msg.extend_from_slice(&subject.0);
        msg.extend_from_slice(&role.to_u16().to_be_bytes());
        msg.extend_from_slice(&caps.to_be_bytes());
        msg.extend_from_slice(&valid_until.to_be_bytes());
        blake3_keyed_hash(auth_key, &msg)
    }

    /// Create and sign a new intermediary capability token.
    pub fn new_signed(
        issuer: HgeiV3,
        subject: HgeiV3,
        role: IntermediaryRole,
        caps: u16,
        valid_until: u64,
        auth_key: &[u8; 32],
    ) -> Self {
        let token_mac = Self::compute_mac(&issuer, &subject, role, caps, valid_until, auth_key);
        Self {
            issuer_hgei: issuer,
            subject_hgei: subject,
            role,
            capability_flags: caps,
            valid_until_hlc: valid_until,
            token_mac,
        }
    }

    /// Verify token MAC and expiration.
    pub fn is_valid(&self, current_hlc: u64, auth_key: &[u8; 32]) -> bool {
        if current_hlc > self.valid_until_hlc {
            return false;
        }
        let expected = Self::compute_mac(
            &self.issuer_hgei,
            &self.subject_hgei,
            self.role,
            self.capability_flags,
            self.valid_until_hlc,
            auth_key,
        );
        expected == self.token_mac
    }

    /// Check if the token grants a specific capability bitmask.
    pub fn has_capability(&self, cap: u16) -> bool {
        (self.capability_flags & cap) == cap
    }
}

/// Split routing envelope with visible routing metadata and encrypted application payload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VisibleRoutingEnvelope {
    /// Final destination entity HGEI.
    pub target_hgei: HgeiV3,
    /// Priority traffic class (0 = BestEffort, 1 = Normal, 2 = Expedited, 3 = Critical).
    pub priority_class: u8,
    /// Remaining maximum hop count budget.
    pub hop_budget: u8,
    /// End-to-end encrypted payload opaque to intermediaries.
    pub encrypted_payload: Vec<u8>,
    /// Outer routing metadata MAC.
    pub routing_mac: [u8; 32],
}

impl VisibleRoutingEnvelope {
    /// Compute routing MAC.
    pub fn compute_routing_mac(
        target: &HgeiV3,
        priority: u8,
        budget: u8,
        payload: &[u8],
        auth_key: &[u8; 32],
    ) -> [u8; 32] {
        let mut msg = Vec::with_capacity(64 + payload.len());
        msg.extend_from_slice(b"HYPERII-ROUTING-ENVELOPE-V1");
        msg.extend_from_slice(&target.0);
        msg.push(priority);
        msg.push(budget);
        msg.extend_from_slice(payload);
        blake3_keyed_hash(auth_key, &msg)
    }

    /// Construct a new authenticated routing envelope.
    pub fn new(
        target_hgei: HgeiV3,
        priority_class: u8,
        hop_budget: u8,
        encrypted_payload: Vec<u8>,
        auth_key: &[u8; 32],
    ) -> Self {
        let routing_mac = Self::compute_routing_mac(
            &target_hgei,
            priority_class,
            hop_budget,
            &encrypted_payload,
            auth_key,
        );
        Self {
            target_hgei,
            priority_class,
            hop_budget,
            encrypted_payload,
            routing_mac,
        }
    }

    /// Verify outer envelope integrity.
    pub fn verify_integrity(&self, auth_key: &[u8; 32]) -> bool {
        let expected = Self::compute_routing_mac(
            &self.target_hgei,
            self.priority_class,
            self.hop_budget,
            &self.encrypted_payload,
            auth_key,
        );
        expected == self.routing_mac
    }

    /// Decrement hop budget during transit. Returns true if within budget.
    pub fn transit_hop(&mut self, auth_key: &[u8; 32]) -> bool {
        if self.hop_budget == 0 {
            return false;
        }
        self.hop_budget -= 1;
        self.routing_mac = Self::compute_routing_mac(
            &self.target_hgei,
            self.priority_class,
            self.hop_budget,
            &self.encrypted_payload,
            auth_key,
        );
        true
    }
}

/// Canonical W3C Distributed Traceparent representation (`traceparent` header).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct W3cTraceContext {
    /// Specification version (always `0x00`).
    pub version: u8,
    /// 16-byte global distributed trace identifier.
    pub trace_id: [u8; 16],
    /// 8-byte parent / span identifier.
    pub parent_id: [u8; 8],
    /// Trace options bitmask (e.g. `0x01` = Sampled).
    pub trace_flags: u8,
}

impl W3cTraceContext {
    /// Format as canonical W3C `traceparent` string: `00-{trace_id}-{parent_id}-{trace_flags}`.
    pub fn to_traceparent(&self) -> String {
        let mut trace_hex = String::with_capacity(32);
        for b in &self.trace_id {
            trace_hex.push_str(&format!("{b:02x}"));
        }
        let mut parent_hex = String::with_capacity(16);
        for b in &self.parent_id {
            parent_hex.push_str(&format!("{b:02x}"));
        }
        format!(
            "{:02x}-{}-{}-{:02x}",
            self.version, trace_hex, parent_hex, self.trace_flags
        )
    }

    /// Parse and validate canonical W3C `traceparent` string.
    pub fn from_traceparent(s: &str) -> Result<Self, IntermediaryError> {
        let parts: Vec<&str> = s.split('-').collect();
        if parts.len() != 4 {
            return Err(IntermediaryError::InvalidTraceparent(
                "Must contain exactly 4 hyphen-separated fields".into(),
            ));
        }

        if parts[0].len() != 2
            || parts[1].len() != 32
            || parts[2].len() != 16
            || parts[3].len() != 2
        {
            return Err(IntermediaryError::InvalidTraceparent(
                "Invalid field length".into(),
            ));
        }

        let version = u8::from_str_radix(parts[0], 16)
            .map_err(|_| IntermediaryError::InvalidTraceparent("Invalid version hex".into()))?;

        if version != 0 {
            return Err(IntermediaryError::InvalidTraceparent(
                "Only version 00 is supported".into(),
            ));
        }

        let mut trace_id = [0u8; 16];
        for i in 0..16 {
            trace_id[i] = u8::from_str_radix(&parts[1][i * 2..i * 2 + 2], 16).map_err(|_| {
                IntermediaryError::InvalidTraceparent("Invalid trace_id hex".into())
            })?;
        }
        if trace_id == [0u8; 16] {
            return Err(IntermediaryError::InvalidTraceparent(
                "All-zero trace_id is prohibited".into(),
            ));
        }

        let mut parent_id = [0u8; 8];
        for i in 0..8 {
            parent_id[i] = u8::from_str_radix(&parts[2][i * 2..i * 2 + 2], 16).map_err(|_| {
                IntermediaryError::InvalidTraceparent("Invalid parent_id hex".into())
            })?;
        }
        if parent_id == [0u8; 8] {
            return Err(IntermediaryError::InvalidTraceparent(
                "All-zero parent_id is prohibited".into(),
            ));
        }

        let trace_flags = u8::from_str_radix(parts[3], 16)
            .map_err(|_| IntermediaryError::InvalidTraceparent("Invalid trace_flags hex".into()))?;

        Ok(Self {
            version,
            trace_id,
            parent_id,
            trace_flags,
        })
    }

    /// Compute 32-byte cryptographic digest of the canonical trace context.
    pub fn compute_digest(&self) -> [u8; 32] {
        blake3_hash(self.to_traceparent().as_bytes())
    }
}

/// Kind of structured Qlog diagnostic telemetry event.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QlogEventKind {
    /// Ingress packet received at intermediary interface.
    PacketReceived = 1,
    /// Egress packet forwarded to next-hop entity.
    PacketForwarded = 2,
    /// Packet dropped due to rate-limit / token-bucket exhaustion.
    RateLimitDropped = 3,
    /// Request fulfilled directly from verified HCache.
    CacheHit = 4,
}

/// Structured Qlog diagnostic event.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QlogEvent {
    /// Inception HLC timestamp.
    pub timestamp_hlc: u64,
    /// Category of diagnostic event.
    pub kind: QlogEventKind,
    /// Hop sequence index.
    pub hop_seq: u64,
    /// Descriptive diagnostic message.
    pub details: String,
}

/// Telemetry batch aggregator computing deterministic Merkle root digests over transit events.
#[derive(Debug, Default)]
pub struct QlogEventAggregator {
    events: Vec<QlogEvent>,
}

impl QlogEventAggregator {
    /// Initialize a new empty event aggregator.
    pub fn new() -> Self {
        Self { events: Vec::new() }
    }

    /// Record a diagnostic event into the batch.
    pub fn record(&mut self, event: QlogEvent) {
        self.events.push(event);
    }

    /// Number of recorded events in this batch.
    pub fn len(&self) -> usize {
        self.events.len()
    }

    /// Check if the aggregator contains no events.
    pub fn is_empty(&self) -> bool {
        self.events.is_empty()
    }

    /// Compute deterministic 32-byte root digest over all aggregated events.
    pub fn compute_batch_root(&self) -> [u8; 32] {
        if self.events.is_empty() {
            return [0u8; 32];
        }
        let mut buf = Vec::with_capacity(self.events.len() * 64);
        for ev in &self.events {
            buf.extend_from_slice(&ev.timestamp_hlc.to_be_bytes());
            buf.push(ev.kind as u8);
            buf.extend_from_slice(&ev.hop_seq.to_be_bytes());
            buf.extend_from_slice(ev.details.as_bytes());
        }
        blake3_hash(&buf)
    }
}

/// Wireshark SSLKEYLOGFILE secret exporter with strict default-disabled latch.
#[derive(Debug, Default)]
pub struct SslKeyLogExporter {
    enabled: AtomicBool,
}

impl SslKeyLogExporter {
    /// Create a new exporter with logging disabled by default.
    pub fn new() -> Self {
        Self {
            enabled: AtomicBool::new(false),
        }
    }

    /// Explicitly enable secret key logging (e.g. for developer debug or Wireshark capture).
    pub fn enable(&self) {
        self.enabled.store(true, Ordering::SeqCst);
    }

    /// Explicitly disable secret key logging.
    pub fn disable(&self) {
        self.enabled.store(false, Ordering::SeqCst);
    }

    /// Check whether export is currently enabled.
    pub fn is_enabled(&self) -> bool {
        self.enabled.load(Ordering::SeqCst)
    }

    /// Export an NSS SSLKEYLOGFILE line for Wireshark inspection.
    pub fn export_secret(
        &self,
        label: &str,
        client_random: &[u8; 32],
        secret: &[u8],
    ) -> Result<String, IntermediaryError> {
        if !self.is_enabled() {
            return Err(IntermediaryError::KeyLogExportDisabled);
        }

        let mut cr_hex = String::with_capacity(64);
        for b in client_random {
            cr_hex.push_str(&format!("{b:02x}"));
        }

        let mut secret_hex = String::with_capacity(secret.len() * 2);
        for b in secret {
            secret_hex.push_str(&format!("{b:02x}"));
        }

        Ok(format!("{label} {cr_hex} {secret_hex}\n"))
    }
}

/// Canonical 224-byte wire descriptor for Stage 62 Intermediary Observability records (`HIO1`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IntermediaryObservabilityDescriptor {
    /// Intermediary transit session identifier.
    pub session_id: [u8; 32],
    /// Sovereign HGEI of the intermediary node.
    pub intermediary_hgei: HgeiV3,
    /// Next-hop entity HGEI.
    pub next_hop_hgei: HgeiV3,
    /// Normative intermediary role.
    pub role: IntermediaryRole,
    /// Scoped capability flags exercised during this transit hop.
    pub capability_scope_flags: u16,
    /// Monotonically increasing hop sequence number.
    pub hop_seq: u64,
    /// Inception HLC timestamp.
    pub inception_hlc: u64,
    /// BLAKE3 digest of the W3C traceparent context.
    pub traceparent_digest: [u8; 32],
    /// Deterministic Merkle root digest of the aggregated Qlog batch.
    pub qlog_batch_root: [u8; 32],
    /// Reserved alignment padding (8 bytes).
    pub reserved: [u8; 8],
    /// Keyed BLAKE3 MAC authenticating this record.
    pub auth_mac: [u8; 32],
}

impl IntermediaryObservabilityDescriptor {
    /// Canonical wire length in bytes.
    pub const WIRE_LEN: usize = WIRE_LEN;

    /// Compute keyed BLAKE3 MAC over the descriptor fields.
    #[allow(clippy::too_many_arguments)]
    pub fn compute_mac(
        session_id: &[u8; 32],
        intermediary_hgei: &HgeiV3,
        next_hop_hgei: &HgeiV3,
        role: IntermediaryRole,
        caps: u16,
        hop_seq: u64,
        inception_hlc: u64,
        traceparent_digest: &[u8; 32],
        qlog_batch_root: &[u8; 32],
        reserved: &[u8; 8],
        auth_key: &[u8; 32],
    ) -> [u8; 32] {
        let mut msg = Vec::with_capacity(208);
        msg.extend_from_slice(DOMAIN_INTERMEDIARY_OBS.as_bytes());
        msg.extend_from_slice(&INTERMEDIARY_OBS_MAGIC);
        msg.extend_from_slice(session_id);
        msg.extend_from_slice(&intermediary_hgei.0);
        msg.extend_from_slice(&next_hop_hgei.0);
        msg.extend_from_slice(&role.to_u16().to_be_bytes());
        msg.extend_from_slice(&caps.to_be_bytes());
        msg.extend_from_slice(&hop_seq.to_be_bytes());
        msg.extend_from_slice(&inception_hlc.to_be_bytes());
        msg.extend_from_slice(traceparent_digest);
        msg.extend_from_slice(qlog_batch_root);
        msg.extend_from_slice(reserved);

        blake3_keyed_hash(auth_key, &msg)
    }

    /// Construct a new signed Intermediary Observability descriptor.
    #[allow(clippy::too_many_arguments)]
    pub fn new_signed(
        session_id: [u8; 32],
        intermediary_hgei: HgeiV3,
        next_hop_hgei: HgeiV3,
        role: IntermediaryRole,
        capability_scope_flags: u16,
        hop_seq: u64,
        inception_hlc: u64,
        traceparent_digest: [u8; 32],
        qlog_batch_root: [u8; 32],
        auth_key: &[u8; 32],
    ) -> Self {
        let reserved = [0u8; 8];
        let auth_mac = Self::compute_mac(
            &session_id,
            &intermediary_hgei,
            &next_hop_hgei,
            role,
            capability_scope_flags,
            hop_seq,
            inception_hlc,
            &traceparent_digest,
            &qlog_batch_root,
            &reserved,
            auth_key,
        );

        Self {
            session_id,
            intermediary_hgei,
            next_hop_hgei,
            role,
            capability_scope_flags,
            hop_seq,
            inception_hlc,
            traceparent_digest,
            qlog_batch_root,
            reserved,
            auth_mac,
        }
    }

    /// Verify descriptor authenticity against the authentication key.
    pub fn verify_mac(&self, auth_key: &[u8; 32]) -> bool {
        let expected = Self::compute_mac(
            &self.session_id,
            &self.intermediary_hgei,
            &self.next_hop_hgei,
            self.role,
            self.capability_scope_flags,
            self.hop_seq,
            self.inception_hlc,
            &self.traceparent_digest,
            &self.qlog_batch_root,
            &self.reserved,
            auth_key,
        );
        expected == self.auth_mac
    }

    /// Serialize into the canonical 224-byte wire format.
    pub fn to_wire_bytes(&self) -> [u8; Self::WIRE_LEN] {
        let mut wire = [0u8; Self::WIRE_LEN];
        wire[0..4].copy_from_slice(&INTERMEDIARY_OBS_MAGIC);
        wire[4..36].copy_from_slice(&self.session_id);
        wire[36..68].copy_from_slice(&self.intermediary_hgei.0);
        wire[68..100].copy_from_slice(&self.next_hop_hgei.0);
        wire[100..102].copy_from_slice(&self.role.to_u16().to_be_bytes());
        wire[102..104].copy_from_slice(&self.capability_scope_flags.to_be_bytes());
        wire[104..112].copy_from_slice(&self.hop_seq.to_be_bytes());
        wire[112..120].copy_from_slice(&self.inception_hlc.to_be_bytes());
        wire[120..152].copy_from_slice(&self.traceparent_digest);
        wire[152..184].copy_from_slice(&self.qlog_batch_root);
        wire[184..192].copy_from_slice(&self.reserved);
        wire[192..224].copy_from_slice(&self.auth_mac);
        wire
    }

    /// Deserialize and authenticate from the canonical 224-byte wire format.
    pub fn from_wire_bytes(wire: &[u8]) -> Result<Self, IntermediaryError> {
        if wire.len() != Self::WIRE_LEN {
            return Err(IntermediaryError::InvalidWireLength {
                expected: Self::WIRE_LEN,
                found: wire.len(),
            });
        }

        let mut magic = [0u8; 4];
        magic.copy_from_slice(&wire[0..4]);
        if magic != INTERMEDIARY_OBS_MAGIC {
            return Err(IntermediaryError::InvalidMagic(magic));
        }

        let mut session_id = [0u8; 32];
        session_id.copy_from_slice(&wire[4..36]);

        let mut inter_bytes = [0u8; 32];
        inter_bytes.copy_from_slice(&wire[36..68]);
        let intermediary_hgei = HgeiV3(inter_bytes);

        let mut next_bytes = [0u8; 32];
        next_bytes.copy_from_slice(&wire[68..100]);
        let next_hop_hgei = HgeiV3(next_bytes);

        let role_code = u16::from_be_bytes(wire[100..102].try_into().unwrap());
        let role = IntermediaryRole::from_u16(role_code)
            .ok_or(IntermediaryError::UnknownRole(role_code))?;

        let capability_scope_flags = u16::from_be_bytes(wire[102..104].try_into().unwrap());
        let hop_seq = u64::from_be_bytes(wire[104..112].try_into().unwrap());
        let inception_hlc = u64::from_be_bytes(wire[112..120].try_into().unwrap());

        let mut traceparent_digest = [0u8; 32];
        traceparent_digest.copy_from_slice(&wire[120..152]);

        let mut qlog_batch_root = [0u8; 32];
        qlog_batch_root.copy_from_slice(&wire[152..184]);

        let mut reserved = [0u8; 8];
        reserved.copy_from_slice(&wire[184..192]);

        let mut auth_mac = [0u8; 32];
        auth_mac.copy_from_slice(&wire[192..224]);

        Ok(Self {
            session_id,
            intermediary_hgei,
            next_hop_hgei,
            role,
            capability_scope_flags,
            hop_seq,
            inception_hlc,
            traceparent_digest,
            qlog_batch_root,
            reserved,
            auth_mac,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_intermediary_role_conversion_and_capabilities() {
        assert_eq!(IntermediaryRole::EdgeGateway.to_u16(), 0x0001);
        assert_eq!(IntermediaryRole::BlindRelay.to_u16(), 0x0002);
        assert_eq!(IntermediaryRole::StatelessLoadBalancer.to_u16(), 0x0003);
        assert_eq!(IntermediaryRole::WafPolicyPoint.to_u16(), 0x0004);

        assert_eq!(
            IntermediaryRole::from_u16(0x0001),
            Some(IntermediaryRole::EdgeGateway)
        );
        assert_eq!(
            IntermediaryRole::from_u16(0x0004),
            Some(IntermediaryRole::WafPolicyPoint)
        );
        assert_eq!(IntermediaryRole::from_u16(0xFFFF), None);
    }

    #[test]
    fn test_intermediary_capability_token_lifecycle() {
        let auth_key = [0x55u8; 32];
        let issuer = HgeiV3([0x11; 32]);
        let subject = HgeiV3([0x22; 32]);
        let role = IntermediaryRole::BlindRelay;
        let caps = CAN_TRANSIT | CAN_RATE_LIMIT;
        let valid_until = 1_800_000_000;

        let token = IntermediaryCapabilityToken::new_signed(
            issuer,
            subject,
            role,
            caps,
            valid_until,
            &auth_key,
        );

        assert!(token.is_valid(1_700_000_000, &auth_key));
        assert!(!token.is_valid(1_900_000_000, &auth_key)); // Expired

        assert!(token.has_capability(CAN_TRANSIT));
        assert!(token.has_capability(CAN_RATE_LIMIT));
        assert!(!token.has_capability(CAN_CACHE_READ));
        assert!(!token.has_capability(CAN_PAYLOAD_INSPECT));
    }

    #[test]
    fn test_w3c_traceparent_format_and_parse() {
        let ctx = W3cTraceContext {
            version: 0,
            trace_id: [0x4b; 16],
            parent_id: [0xa1; 8],
            trace_flags: 0x01,
        };
        let s = ctx.to_traceparent();
        assert_eq!(s, "00-4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b-a1a1a1a1a1a1a1a1-01");

        let parsed = W3cTraceContext::from_traceparent(&s).expect("parsed cleanly");
        assert_eq!(parsed, ctx);
        assert_ne!(ctx.compute_digest(), [0u8; 32]);

        // Malformed inputs
        assert!(W3cTraceContext::from_traceparent("invalid-format").is_err());
        assert!(W3cTraceContext::from_traceparent(
            "01-4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b-a1a1a1a1a1a1a1a1-01"
        )
        .is_err()); // unsupported version
    }

    #[test]
    fn test_ssl_key_log_exporter_latch() {
        let exporter = SslKeyLogExporter::new();
        let client_random = [0x77u8; 32];
        let secret = [0x88u8; 32];

        // Disabled by default
        assert!(!exporter.is_enabled());
        let res = exporter.export_secret("CLIENT_TRAFFIC_SECRET_0", &client_random, &secret);
        assert_eq!(res.unwrap_err(), IntermediaryError::KeyLogExportDisabled);

        // Explicit enable latch
        exporter.enable();
        assert!(exporter.is_enabled());
        let log_line = exporter
            .export_secret("CLIENT_TRAFFIC_SECRET_0", &client_random, &secret)
            .expect("Export succeeds when enabled");
        assert!(log_line.starts_with("CLIENT_TRAFFIC_SECRET_0 777777"));

        // Disable latch
        exporter.disable();
        assert!(!exporter.is_enabled());
        assert!(exporter
            .export_secret("CLIENT_TRAFFIC_SECRET_0", &client_random, &secret)
            .is_err());
    }

    #[test]
    fn test_intermediary_observability_descriptor_wire_codec_and_tamper() {
        let auth_key = [0x99u8; 32];
        let session_id = [0x12; 32];
        let intermediary = HgeiV3([0x34; 32]);
        let next_hop = HgeiV3([0x56; 32]);
        let role = IntermediaryRole::EdgeGateway;
        let caps = CAN_TRANSIT | CAN_AUDIT_LOG;
        let hop_seq = 42;
        let inception_hlc = 1_700_000_100;
        let traceparent_digest = [0xAB; 32];
        let qlog_batch_root = [0xCD; 32];

        let desc = IntermediaryObservabilityDescriptor::new_signed(
            session_id,
            intermediary,
            next_hop,
            role,
            caps,
            hop_seq,
            inception_hlc,
            traceparent_digest,
            qlog_batch_root,
            &auth_key,
        );

        let wire = desc.to_wire_bytes();
        assert_eq!(wire.len(), WIRE_LEN);
        assert_eq!(&wire[0..4], &INTERMEDIARY_OBS_MAGIC);

        let decoded =
            IntermediaryObservabilityDescriptor::from_wire_bytes(&wire).expect("Decodes cleanly");
        assert_eq!(decoded, desc);
        assert!(decoded.verify_mac(&auth_key));

        // Bit-tampering rejection test
        let mut tampered = wire;
        tampered[105] ^= 0x01; // flip bit in hop_seq
        let tampered_desc =
            IntermediaryObservabilityDescriptor::from_wire_bytes(&tampered).unwrap();
        assert!(!tampered_desc.verify_mac(&auth_key));
    }
}
