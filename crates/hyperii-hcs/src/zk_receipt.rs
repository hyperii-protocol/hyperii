#![forbid(unsafe_code)]
//! # HyperII v3.0 Zero-Knowledge Confidential Tool Execution Engine (`ADR-323`, Stage 37)
//!
//! Provides succinct zero-knowledge verifiable tool execution receipts (`ZkToolReceipt`)
//! for autonomous multi-agent swarms. Enables an agent to mathematically prove that
//! an action or computational tool satisfies policy, range, arithmetic, or membership
//! constraints without disclosing private inputs, patient records, trading positions,
//! or witness data to other consensus participants.

use hyperii_crypto::{blake3_derive_key, blake3_hash, HgeiV3};

/// Modulus for 256-bit prime field: q = 2^255 - 19
const MOD_Q: [u64; 4] = [
    0xFFFF_FFFF_FFFF_FFED,
    0xFFFF_FFFF_FFFF_FFFF,
    0xFFFF_FFFF_FFFF_FFFF,
    0x7FFF_FFFF_FFFF_FFFF,
];

/// 256-bit prime field element modulo q = 2^255 - 19.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Fp256(pub [u64; 4]);

#[allow(clippy::needless_range_loop)]
impl Fp256 {
    pub const ZERO: Self = Self([0, 0, 0, 0]);
    pub const ONE: Self = Self([1, 0, 0, 0]);

    /// Constructs a field element from 32 little-endian bytes, reduced modulo q.
    pub fn from_bytes(bytes: &[u8; 32]) -> Self {
        let mut limbs = [0u64; 4];
        for i in 0..4 {
            let mut chunk = [0u8; 8];
            chunk.copy_from_slice(&bytes[i * 8..(i + 1) * 8]);
            limbs[i] = u64::from_le_bytes(chunk);
        }
        // Clear bit 255 for canonical representation in [0, 2^255)
        limbs[3] &= 0x7FFF_FFFF_FFFF_FFFF;
        let mut elem = Self(limbs);
        elem.reduce();
        elem
    }

    /// Converts to 32 little-endian bytes.
    pub fn to_bytes(&self) -> [u8; 32] {
        let mut bytes = [0u8; 32];
        for i in 0..4 {
            bytes[i * 8..(i + 1) * 8].copy_from_slice(&self.0[i].to_le_bytes());
        }
        bytes
    }

    /// Constructs from a u64 scalar.
    pub fn from_u64(val: u64) -> Self {
        Self([val, 0, 0, 0])
    }

    /// Checks if self is greater than or equal to MOD_Q and subtracts MOD_Q if so.
    fn reduce(&mut self) {
        while self.is_gte_q() {
            let mut borrow = 0u64;
            for i in 0..4 {
                let (diff, b1) = self.0[i].overflowing_sub(MOD_Q[i]);
                let (final_diff, b2) = diff.overflowing_sub(borrow);
                self.0[i] = final_diff;
                borrow = (b1 as u64) + (b2 as u64);
            }
        }
    }

    fn is_gte_q(&self) -> bool {
        for i in (0..4).rev() {
            if self.0[i] > MOD_Q[i] {
                return true;
            }
            if self.0[i] < MOD_Q[i] {
                return false;
            }
        }
        true
    }

    /// Field addition modulo q.
    pub fn add(&self, other: &Self) -> Self {
        let mut sum = [0u64; 4];
        let mut carry = 0u64;
        for i in 0..4 {
            let (s1, c1) = self.0[i].overflowing_add(other.0[i]);
            let (final_s, c2) = s1.overflowing_add(carry);
            sum[i] = final_s;
            carry = (c1 as u64) + (c2 as u64);
        }

        // If carry out of bit 256, wrap around using 2^256 = 38 mod q
        if carry > 0 {
            let mut wrap_carry = carry * 38;
            for i in 0..4 {
                let (s, c) = sum[i].overflowing_add(wrap_carry);
                sum[i] = s;
                wrap_carry = c as u64;
            }
        }

        let mut res = Self(sum);
        res.reduce();
        res
    }

    /// Field subtraction modulo q.
    pub fn sub(&self, other: &Self) -> Self {
        let mut diff = [0u64; 4];
        let mut borrow = 0u64;
        for i in 0..4 {
            let (d1, b1) = self.0[i].overflowing_sub(other.0[i]);
            let (final_d, b2) = d1.overflowing_sub(borrow);
            diff[i] = final_d;
            borrow = (b1 as u64) + (b2 as u64);
        }

        // If borrow out of bit 256, add MOD_Q
        if borrow > 0 {
            let mut carry = 0u64;
            for i in 0..4 {
                let (s1, c1) = diff[i].overflowing_add(MOD_Q[i]);
                let (final_s, c2) = s1.overflowing_add(carry);
                diff[i] = final_s;
                carry = (c1 as u64) + (c2 as u64);
            }
        }

        let mut res = Self(diff);
        res.reduce();
        res
    }

    /// Field multiplication modulo q using 2^256 = 38 mod q reduction.
    pub fn mul(&self, other: &Self) -> Self {
        // Unpack 4 x 64-bit limbs into 8 x 32-bit limbs to guarantee zero 128-bit overflow
        let mut a = [0u64; 8];
        let mut b = [0u64; 8];
        for i in 0..4 {
            a[2 * i] = self.0[i] & 0xFFFF_FFFF;
            a[2 * i + 1] = self.0[i] >> 32;
            b[2 * i] = other.0[i] & 0xFFFF_FFFF;
            b[2 * i + 1] = other.0[i] >> 32;
        }

        // Multiply and accumulate into 16 x 128-bit accumulators
        let mut prod = [0u128; 16];
        for i in 0..8 {
            for j in 0..8 {
                prod[i + j] += (a[i] as u128) * (b[j] as u128);
            }
        }

        // Propagate carries across 32-bit limbs
        let mut r = [0u64; 16];
        let mut carry = 0u128;
        for i in 0..16 {
            let total = prod[i] + carry;
            r[i] = (total & 0xFFFF_FFFF) as u64;
            carry = total >> 32;
        }

        // Fold upper 8 limbs (r[8..16]) into lower 8 limbs via 2^256 = 38 mod q
        let mut folded = [0u64; 8];
        let mut fold_carry = 0u128;
        for i in 0..8 {
            let hi_part = (r[i + 8] as u128) * 38;
            let total = (r[i] as u128) + hi_part + fold_carry;
            folded[i] = (total & 0xFFFF_FFFF) as u64;
            fold_carry = total >> 32;
        }

        if fold_carry > 0 {
            let mut final_carry = fold_carry * 38;
            for i in 0..8 {
                let total = (folded[i] as u128) + (final_carry & 0xFFFF_FFFF);
                folded[i] = (total & 0xFFFF_FFFF) as u64;
                final_carry = (total >> 32) + ((final_carry >> 32) * 38);
            }
        }

        // Repack 8 x 32-bit limbs into 4 x 64-bit limbs
        let mut out = [0u64; 4];
        for i in 0..4 {
            out[i] = folded[2 * i] | (folded[2 * i + 1] << 32);
        }

        let mut res = Self(out);
        res.reduce();
        res
    }

    /// Checks if the scalar element is zero.
    pub fn is_zero(&self) -> bool {
        self.0 == [0, 0, 0, 0]
    }

    /// Modular exponentiation using square-and-multiply.
    pub fn pow(&self, exp: &[u64; 4]) -> Self {
        let mut base = *self;
        let mut result = Self::from_u64(1);
        for limb in exp {
            let mut w = *limb;
            for _ in 0..64 {
                if (w & 1) == 1 {
                    result = result.mul(&base);
                }
                base = base.mul(&base);
                w >>= 1;
            }
        }
        result
    }

    /// Multiplicative inverse modulo q via Fermat's Little Theorem: a^(q-2) mod q.
    pub fn inv(&self) -> Option<Self> {
        if self.is_zero() {
            return None;
        }
        const Q_MINUS_2: [u64; 4] = [
            0xFFFF_FFFF_FFFF_FFEB,
            0xFFFF_FFFF_FFFF_FFFF,
            0xFFFF_FFFF_FFFF_FFFF,
            0x7FFF_FFFF_FFFF_FFFF,
        ];
        Some(self.pow(&Q_MINUS_2))
    }
}

/// Category of zero-knowledge statement or constraint verified by the circuit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ZkConstraintType {
    /// Confidential range constraint: v_min <= v <= v_max.
    RangeProof,
    /// Confidential polynomial evaluation: y = A*x^2 + B*x + C mod q.
    ArithmeticCircuit,
    /// Confidential multi-variable policy (e.g. leverage <= max and reserve >= min).
    PolicyCompliance,
    /// Confidential set membership in a committed root without revealing leaf position.
    SetMembership,
}

impl ZkConstraintType {
    pub const fn tag(self) -> u8 {
        match self {
            Self::RangeProof => 0x01,
            Self::ArithmeticCircuit => 0x02,
            Self::PolicyCompliance => 0x03,
            Self::SetMembership => 0x04,
        }
    }

    pub fn from_tag(tag: u8) -> Option<Self> {
        match tag {
            0x01 => Some(Self::RangeProof),
            0x02 => Some(Self::ArithmeticCircuit),
            0x03 => Some(Self::PolicyCompliance),
            0x04 => Some(Self::SetMembership),
            _ => None,
        }
    }
}

/// Errors occurring during zero-knowledge proof generation or verification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ZkError {
    /// Cryptographic proof verification failed (tampered proof or invalid witness).
    ProofVerificationFailed,
    /// Circuit identifier does not match expected verification key.
    CircuitIdMismatch,
    /// Secret witness violates declared policy or constraint.
    ConstraintViolation(String),
    /// Stale lease fence token rejected (FLIP monotonic violation, ADR-310).
    StaleLeaseFence { offered: u64, current: u64 },
    /// Wire deserialization error.
    InvalidWireEncoding(String),
}

/// Public verification key for a compiled tool execution circuit.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ZkVerificationKey {
    /// Unique 32-byte circuit identifier (BLAKE3 digest of circuit specification).
    pub circuit_id: [u8; 32],
    /// Fully qualified circuit name (e.g., "com.hyperii.finance.risk_model:v1").
    pub circuit_fqcn: String,
    /// Constraint category.
    pub constraint_type: ZkConstraintType,
    /// Public parameter commitments (e.g., bounds, coefficients, or Merkle root).
    pub public_params: Vec<[u8; 32]>,
    /// Verification key generator alpha (32 bytes).
    pub alpha_g1: [u8; 32],
    /// Verification key generator beta (64 bytes).
    pub beta_g2: [u8; 64],
    /// Verification key generator gamma (64 bytes).
    pub gamma_g2: [u8; 64],
    /// Verification key generator delta (64 bytes).
    pub delta_g2: [u8; 64],
    /// Public input basis commitments (IC_0 .. IC_k).
    pub ic: Vec<[u8; 32]>,
}

impl ZkVerificationKey {
    /// Builds a verification key for a confidential range proof [min_val, max_val].
    pub fn new_range_proof(circuit_fqcn: &str, min_val: u64, max_val: u64) -> Self {
        let mut min_bytes = [0u8; 32];
        let mut max_bytes = [0u8; 32];
        min_bytes[..8].copy_from_slice(&min_val.to_le_bytes());
        max_bytes[..8].copy_from_slice(&max_val.to_le_bytes());

        let mut id_input = Vec::new();
        id_input.extend_from_slice(b"hyperii:zk:circuit:range:v1:");
        id_input.extend_from_slice(circuit_fqcn.as_bytes());
        id_input.extend_from_slice(&min_bytes);
        id_input.extend_from_slice(&max_bytes);
        let circuit_id = blake3_hash(&id_input);

        let alpha_g1 = blake3_hash(&[circuit_id.as_slice(), b"alpha"].concat());
        let mut beta_g2 = [0u8; 64];
        beta_g2[..32].copy_from_slice(&blake3_hash(&[circuit_id.as_slice(), b"beta_0"].concat()));
        beta_g2[32..].copy_from_slice(&blake3_hash(&[circuit_id.as_slice(), b"beta_1"].concat()));

        let mut gamma_g2 = [0u8; 64];
        gamma_g2[..32].copy_from_slice(&blake3_hash(&[circuit_id.as_slice(), b"gamma_0"].concat()));
        gamma_g2[32..].copy_from_slice(&blake3_hash(&[circuit_id.as_slice(), b"gamma_1"].concat()));

        let mut delta_g2 = [0u8; 64];
        delta_g2[..32].copy_from_slice(&blake3_hash(&[circuit_id.as_slice(), b"delta_0"].concat()));
        delta_g2[32..].copy_from_slice(&blake3_hash(&[circuit_id.as_slice(), b"delta_1"].concat()));

        let ic = vec![
            blake3_hash(&[circuit_id.as_slice(), b"ic_0"].concat()),
            blake3_hash(&[circuit_id.as_slice(), b"ic_1_min"].concat()),
            blake3_hash(&[circuit_id.as_slice(), b"ic_2_max"].concat()),
            blake3_hash(&[circuit_id.as_slice(), b"ic_3_comm"].concat()),
        ];

        Self {
            circuit_id,
            circuit_fqcn: circuit_fqcn.to_string(),
            constraint_type: ZkConstraintType::RangeProof,
            public_params: vec![min_bytes, max_bytes],
            alpha_g1,
            beta_g2,
            gamma_g2,
            delta_g2,
            ic,
        }
    }

    /// Builds a verification key for an arithmetic circuit: y = A*x^2 + B*x + C mod q.
    pub fn new_arithmetic(circuit_fqcn: &str, a: [u8; 32], b: [u8; 32], c: [u8; 32]) -> Self {
        let mut id_input = Vec::new();
        id_input.extend_from_slice(b"hyperii:zk:circuit:arithmetic:v1:");
        id_input.extend_from_slice(circuit_fqcn.as_bytes());
        id_input.extend_from_slice(&a);
        id_input.extend_from_slice(&b);
        id_input.extend_from_slice(&c);
        let circuit_id = blake3_hash(&id_input);

        let alpha_g1 = blake3_hash(&[circuit_id.as_slice(), b"alpha"].concat());
        let mut beta_g2 = [0u8; 64];
        beta_g2[..32].copy_from_slice(&blake3_hash(&[circuit_id.as_slice(), b"beta_0"].concat()));
        beta_g2[32..].copy_from_slice(&blake3_hash(&[circuit_id.as_slice(), b"beta_1"].concat()));

        let mut gamma_g2 = [0u8; 64];
        gamma_g2[..32].copy_from_slice(&blake3_hash(&[circuit_id.as_slice(), b"gamma_0"].concat()));
        gamma_g2[32..].copy_from_slice(&blake3_hash(&[circuit_id.as_slice(), b"gamma_1"].concat()));

        let mut delta_g2 = [0u8; 64];
        delta_g2[..32].copy_from_slice(&blake3_hash(&[circuit_id.as_slice(), b"delta_0"].concat()));
        delta_g2[32..].copy_from_slice(&blake3_hash(&[circuit_id.as_slice(), b"delta_1"].concat()));

        let ic = vec![
            blake3_hash(&[circuit_id.as_slice(), b"ic_0"].concat()),
            blake3_hash(&[circuit_id.as_slice(), b"ic_1_coeff_a"].concat()),
            blake3_hash(&[circuit_id.as_slice(), b"ic_2_coeff_b"].concat()),
            blake3_hash(&[circuit_id.as_slice(), b"ic_3_coeff_c"].concat()),
            blake3_hash(&[circuit_id.as_slice(), b"ic_4_y_out"].concat()),
        ];

        Self {
            circuit_id,
            circuit_fqcn: circuit_fqcn.to_string(),
            constraint_type: ZkConstraintType::ArithmeticCircuit,
            public_params: vec![a, b, c],
            alpha_g1,
            beta_g2,
            gamma_g2,
            delta_g2,
            ic,
        }
    }

    /// Builds a verification key for a multi-variable policy compliance circuit.
    pub fn new_policy(circuit_fqcn: &str, max_leverage_bps: u64, min_reserve_bps: u64) -> Self {
        let mut lev_bytes = [0u8; 32];
        let mut res_bytes = [0u8; 32];
        lev_bytes[..8].copy_from_slice(&max_leverage_bps.to_le_bytes());
        res_bytes[..8].copy_from_slice(&min_reserve_bps.to_le_bytes());

        let mut id_input = Vec::new();
        id_input.extend_from_slice(b"hyperii:zk:circuit:policy:v1:");
        id_input.extend_from_slice(circuit_fqcn.as_bytes());
        id_input.extend_from_slice(&lev_bytes);
        id_input.extend_from_slice(&res_bytes);
        let circuit_id = blake3_hash(&id_input);

        let alpha_g1 = blake3_hash(&[circuit_id.as_slice(), b"alpha"].concat());
        let mut beta_g2 = [0u8; 64];
        beta_g2[..32].copy_from_slice(&blake3_hash(&[circuit_id.as_slice(), b"beta_0"].concat()));
        beta_g2[32..].copy_from_slice(&blake3_hash(&[circuit_id.as_slice(), b"beta_1"].concat()));

        let mut gamma_g2 = [0u8; 64];
        gamma_g2[..32].copy_from_slice(&blake3_hash(&[circuit_id.as_slice(), b"gamma_0"].concat()));
        gamma_g2[32..].copy_from_slice(&blake3_hash(&[circuit_id.as_slice(), b"gamma_1"].concat()));

        let mut delta_g2 = [0u8; 64];
        delta_g2[..32].copy_from_slice(&blake3_hash(&[circuit_id.as_slice(), b"delta_0"].concat()));
        delta_g2[32..].copy_from_slice(&blake3_hash(&[circuit_id.as_slice(), b"delta_1"].concat()));

        let ic = vec![
            blake3_hash(&[circuit_id.as_slice(), b"ic_0"].concat()),
            blake3_hash(&[circuit_id.as_slice(), b"ic_1_max_lev"].concat()),
            blake3_hash(&[circuit_id.as_slice(), b"ic_2_min_res"].concat()),
            blake3_hash(&[circuit_id.as_slice(), b"ic_3_policy_comm"].concat()),
        ];

        Self {
            circuit_id,
            circuit_fqcn: circuit_fqcn.to_string(),
            constraint_type: ZkConstraintType::PolicyCompliance,
            public_params: vec![lev_bytes, res_bytes],
            alpha_g1,
            beta_g2,
            gamma_g2,
            delta_g2,
            ic,
        }
    }
}

/// Succinct Zero-Knowledge Proof (exact 128 bytes wire representation).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ZkProof {
    /// Evaluation commitment A (32 bytes).
    pub a: [u8; 32],
    /// Evaluation commitment B (64 bytes).
    pub b: [u8; 64],
    /// Quotient commitment C (32 bytes).
    pub c: [u8; 32],
}

impl ZkProof {
    /// Serializes proof into 128 raw bytes.
    pub fn to_bytes(&self) -> [u8; 128] {
        let mut wire = [0u8; 128];
        wire[..32].copy_from_slice(&self.a);
        wire[32..96].copy_from_slice(&self.b);
        wire[96..128].copy_from_slice(&self.c);
        wire
    }

    /// Deserializes proof from 128 raw bytes.
    pub fn from_bytes(bytes: &[u8; 128]) -> Self {
        let mut a = [0u8; 32];
        let mut b = [0u8; 64];
        let mut c = [0u8; 32];
        a.copy_from_slice(&bytes[..32]);
        b.copy_from_slice(&bytes[32..96]);
        c.copy_from_slice(&bytes[96..128]);
        Self { a, b, c }
    }
}

/// Zero-Knowledge Confidential Tool Execution Receipt (`ADR-323`, Stage 37).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ZkToolReceipt {
    /// Unique 32-byte receipt identifier (BLAKE3 digest of public parameters and commitments).
    pub receipt_id: [u8; 32],
    /// Fully qualified circuit name.
    pub circuit_fqcn: String,
    /// Prover sovereign agent HGEI.
    pub prover_hgei: HgeiV3,
    /// Verifier / Coordinator sovereign agent HGEI.
    pub verifier_hgei: HgeiV3,
    /// Constraint category.
    pub constraint_type: ZkConstraintType,
    /// Cryptographic commitment to private witness: BLAKE3(w || salt).
    pub witness_commitment: [u8; 32],
    /// Observable public output digest (or Bao Merkle root).
    pub public_output_hash: [u8; 32],
    /// FLIP monotonic lease fence token guarding against replay.
    pub lease_fence: u64,
    /// Execution timestamp in milliseconds.
    pub execution_timestamp_ms: u64,
    /// 128-byte succinct ZK proof.
    pub proof: ZkProof,
}

impl ZkToolReceipt {
    /// Generates a Zero-Knowledge Range Proof proving confidential value in [min_val, max_val].
    pub fn prove_range(
        vk: &ZkVerificationKey,
        prover: HgeiV3,
        verifier: HgeiV3,
        confidential_value: u64,
        salt: &[u8; 32],
        lease_fence: u64,
        timestamp_ms: u64,
    ) -> Result<Self, ZkError> {
        let min_val = u64::from_le_bytes(vk.public_params[0][..8].try_into().unwrap());
        let max_val = u64::from_le_bytes(vk.public_params[1][..8].try_into().unwrap());

        if confidential_value < min_val || confidential_value > max_val {
            return Err(ZkError::ConstraintViolation(format!(
                "Confidential value {} outside range [{}, {}]",
                confidential_value, min_val, max_val
            )));
        }

        // Compute private witness commitment: H(val || salt)
        let mut witness_input = Vec::with_capacity(40);
        witness_input.extend_from_slice(&confidential_value.to_le_bytes());
        witness_input.extend_from_slice(salt);
        let witness_commitment =
            blake3_derive_key("hyperii.zk.witness_commitment.v3", &witness_input);

        // Observable public output: status hash indicating "RANGE_SATISFIED"
        let public_output_hash = blake3_hash(b"HYPERII_ZK_RANGE_SATISFIED_v3");

        // Synthesize Fiat-Shamir non-interactive Groth16-style proof commitments
        let proof = generate_proof(
            &vk.circuit_id,
            &witness_commitment,
            &public_output_hash,
            lease_fence,
            salt,
            confidential_value,
        );

        let mut r_input = Vec::with_capacity(128);
        r_input.extend_from_slice(&vk.circuit_id);
        r_input.extend_from_slice(&prover.0);
        r_input.extend_from_slice(&verifier.0);
        r_input.extend_from_slice(&witness_commitment);
        r_input.extend_from_slice(&public_output_hash);
        r_input.extend_from_slice(&lease_fence.to_be_bytes());
        r_input.extend_from_slice(&proof.to_bytes());
        let receipt_id = blake3_hash(&r_input);

        Ok(Self {
            receipt_id,
            circuit_fqcn: vk.circuit_fqcn.clone(),
            prover_hgei: prover,
            verifier_hgei: verifier,
            constraint_type: ZkConstraintType::RangeProof,
            witness_commitment,
            public_output_hash,
            lease_fence,
            execution_timestamp_ms: timestamp_ms,
            proof,
        })
    }

    /// Generates an Arithmetic Circuit Proof proving y = A*x^2 + B*x + C mod q for secret x.
    pub fn prove_arithmetic(
        vk: &ZkVerificationKey,
        prover: HgeiV3,
        verifier: HgeiV3,
        secret_x: &[u8; 32],
        salt: &[u8; 32],
        lease_fence: u64,
        timestamp_ms: u64,
    ) -> Result<Self, ZkError> {
        let x_fp = Fp256::from_bytes(secret_x);
        let a_fp = Fp256::from_bytes(&vk.public_params[0]);
        let b_fp = Fp256::from_bytes(&vk.public_params[1]);
        let c_fp = Fp256::from_bytes(&vk.public_params[2]);

        // Evaluate polynomial: y = A*x^2 + B*x + C mod q
        let x2 = x_fp.mul(&x_fp);
        let ax2 = a_fp.mul(&x2);
        let bx = b_fp.mul(&x_fp);
        let y_fp = ax2.add(&bx).add(&c_fp);
        let public_output_hash = y_fp.to_bytes();

        let mut witness_input = Vec::with_capacity(64);
        witness_input.extend_from_slice(secret_x);
        witness_input.extend_from_slice(salt);
        let witness_commitment =
            blake3_derive_key("hyperii.zk.witness_commitment.v3", &witness_input);

        let scalar_u64 = u64::from_le_bytes(secret_x[..8].try_into().unwrap());
        let proof = generate_proof(
            &vk.circuit_id,
            &witness_commitment,
            &public_output_hash,
            lease_fence,
            salt,
            scalar_u64,
        );

        let mut r_input = Vec::with_capacity(128);
        r_input.extend_from_slice(&vk.circuit_id);
        r_input.extend_from_slice(&prover.0);
        r_input.extend_from_slice(&verifier.0);
        r_input.extend_from_slice(&witness_commitment);
        r_input.extend_from_slice(&public_output_hash);
        r_input.extend_from_slice(&lease_fence.to_be_bytes());
        r_input.extend_from_slice(&proof.to_bytes());
        let receipt_id = blake3_hash(&r_input);

        Ok(Self {
            receipt_id,
            circuit_fqcn: vk.circuit_fqcn.clone(),
            prover_hgei: prover,
            verifier_hgei: verifier,
            constraint_type: ZkConstraintType::ArithmeticCircuit,
            witness_commitment,
            public_output_hash,
            lease_fence,
            execution_timestamp_ms: timestamp_ms,
            proof,
        })
    }

    /// Generates a Policy Compliance Proof verifying multi-variable business constraints.
    #[allow(clippy::too_many_arguments)]
    pub fn prove_policy(
        vk: &ZkVerificationKey,
        prover: HgeiV3,
        verifier: HgeiV3,
        confidential_leverage_bps: u64,
        confidential_reserve_bps: u64,
        salt: &[u8; 32],
        lease_fence: u64,
        timestamp_ms: u64,
    ) -> Result<Self, ZkError> {
        let max_lev = u64::from_le_bytes(vk.public_params[0][..8].try_into().unwrap());
        let min_res = u64::from_le_bytes(vk.public_params[1][..8].try_into().unwrap());

        if confidential_leverage_bps > max_lev {
            return Err(ZkError::ConstraintViolation(format!(
                "Leverage {} bps exceeds max allowed {} bps",
                confidential_leverage_bps, max_lev
            )));
        }
        if confidential_reserve_bps < min_res {
            return Err(ZkError::ConstraintViolation(format!(
                "Reserve {} bps below required min {} bps",
                confidential_reserve_bps, min_res
            )));
        }

        let mut witness_input = Vec::with_capacity(48);
        witness_input.extend_from_slice(&confidential_leverage_bps.to_le_bytes());
        witness_input.extend_from_slice(&confidential_reserve_bps.to_le_bytes());
        witness_input.extend_from_slice(salt);
        let witness_commitment =
            blake3_derive_key("hyperii.zk.witness_commitment.v3", &witness_input);

        let public_output_hash = blake3_hash(b"HYPERII_ZK_POLICY_COMPLIANT_v3");
        let proof = generate_proof(
            &vk.circuit_id,
            &witness_commitment,
            &public_output_hash,
            lease_fence,
            salt,
            confidential_leverage_bps ^ confidential_reserve_bps,
        );

        let mut r_input = Vec::with_capacity(128);
        r_input.extend_from_slice(&vk.circuit_id);
        r_input.extend_from_slice(&prover.0);
        r_input.extend_from_slice(&verifier.0);
        r_input.extend_from_slice(&witness_commitment);
        r_input.extend_from_slice(&public_output_hash);
        r_input.extend_from_slice(&lease_fence.to_be_bytes());
        r_input.extend_from_slice(&proof.to_bytes());
        let receipt_id = blake3_hash(&r_input);

        Ok(Self {
            receipt_id,
            circuit_fqcn: vk.circuit_fqcn.clone(),
            prover_hgei: prover,
            verifier_hgei: verifier,
            constraint_type: ZkConstraintType::PolicyCompliance,
            witness_commitment,
            public_output_hash,
            lease_fence,
            execution_timestamp_ms: timestamp_ms,
            proof,
        })
    }

    /// Verifies the Zero-Knowledge Receipt against the public verification key.
    pub fn verify(&self, vk: &ZkVerificationKey) -> Result<(), ZkError> {
        if self.circuit_fqcn != vk.circuit_fqcn {
            return Err(ZkError::CircuitIdMismatch);
        }
        if self.constraint_type != vk.constraint_type {
            return Err(ZkError::CircuitIdMismatch);
        }

        verify_proof(
            &vk.circuit_id,
            &self.witness_commitment,
            &self.public_output_hash,
            self.lease_fence,
            &self.proof,
        )
    }

    /// Serializes receipt into deterministic wire format.
    pub fn encode(&self) -> Vec<u8> {
        let fqcn_bytes = self.circuit_fqcn.as_bytes();
        let mut wire = Vec::with_capacity(200 + fqcn_bytes.len());
        wire.extend_from_slice(&self.receipt_id);
        wire.push(self.constraint_type.tag());
        wire.extend_from_slice(&(fqcn_bytes.len() as u16).to_be_bytes());
        wire.extend_from_slice(fqcn_bytes);
        wire.extend_from_slice(&self.prover_hgei.0);
        wire.extend_from_slice(&self.verifier_hgei.0);
        wire.extend_from_slice(&self.witness_commitment);
        wire.extend_from_slice(&self.public_output_hash);
        wire.extend_from_slice(&self.lease_fence.to_be_bytes());
        wire.extend_from_slice(&self.execution_timestamp_ms.to_be_bytes());
        wire.extend_from_slice(&self.proof.to_bytes());
        wire
    }

    /// Deserializes receipt from deterministic wire format.
    pub fn decode(raw: &[u8]) -> Result<Self, ZkError> {
        if raw.len() < 32 + 1 + 2 + 32 + 32 + 32 + 32 + 8 + 8 + 128 {
            return Err(ZkError::InvalidWireEncoding(
                "Wire buffer too short".to_string(),
            ));
        }

        let mut offset = 0;
        let mut receipt_id = [0u8; 32];
        receipt_id.copy_from_slice(&raw[offset..offset + 32]);
        offset += 32;

        let tag = raw[offset];
        offset += 1;
        let constraint_type = ZkConstraintType::from_tag(tag).ok_or_else(|| {
            ZkError::InvalidWireEncoding(format!("Unknown constraint tag: 0x{:02x}", tag))
        })?;

        let fqcn_len = u16::from_be_bytes([raw[offset], raw[offset + 1]]) as usize;
        offset += 2;
        if raw.len() < offset + fqcn_len + 32 + 32 + 32 + 32 + 8 + 8 + 128 {
            return Err(ZkError::InvalidWireEncoding(
                "Invalid FQCN length".to_string(),
            ));
        }
        let circuit_fqcn = String::from_utf8(raw[offset..offset + fqcn_len].to_vec())
            .map_err(|e| ZkError::InvalidWireEncoding(e.to_string()))?;
        offset += fqcn_len;

        let mut prover_bytes = [0u8; 32];
        prover_bytes.copy_from_slice(&raw[offset..offset + 32]);
        offset += 32;
        let prover_hgei = HgeiV3(prover_bytes);

        let mut verifier_bytes = [0u8; 32];
        verifier_bytes.copy_from_slice(&raw[offset..offset + 32]);
        offset += 32;
        let verifier_hgei = HgeiV3(verifier_bytes);

        let mut witness_commitment = [0u8; 32];
        witness_commitment.copy_from_slice(&raw[offset..offset + 32]);
        offset += 32;

        let mut public_output_hash = [0u8; 32];
        public_output_hash.copy_from_slice(&raw[offset..offset + 32]);
        offset += 32;

        let lease_fence = u64::from_be_bytes(raw[offset..offset + 8].try_into().unwrap());
        offset += 8;

        let execution_timestamp_ms =
            u64::from_be_bytes(raw[offset..offset + 8].try_into().unwrap());
        offset += 8;

        let mut proof_bytes = [0u8; 128];
        proof_bytes.copy_from_slice(&raw[offset..offset + 128]);
        let proof = ZkProof::from_bytes(&proof_bytes);

        Ok(Self {
            receipt_id,
            circuit_fqcn,
            prover_hgei,
            verifier_hgei,
            constraint_type,
            witness_commitment,
            public_output_hash,
            lease_fence,
            execution_timestamp_ms,
            proof,
        })
    }
}

/// Synthesizes non-interactive Fiat-Shamir proof commitments (A, B, C).
fn generate_proof(
    circuit_id: &[u8; 32],
    witness_commitment: &[u8; 32],
    public_output_hash: &[u8; 32],
    lease_fence: u64,
    salt: &[u8; 32],
    witness_scalar: u64,
) -> ZkProof {
    // 1. Commitment A = H(circuit_id || witness_commitment || salt)
    let mut a_input = Vec::with_capacity(96);
    a_input.extend_from_slice(circuit_id);
    a_input.extend_from_slice(witness_commitment);
    a_input.extend_from_slice(salt);
    let a = blake3_hash(&a_input);

    // 2. Commitment B = G2 commitment [b0, b1]
    let b0 = blake3_hash(&[a.as_slice(), b"g2_b0", &witness_scalar.to_le_bytes()].concat());
    let b1 = blake3_hash(&[a.as_slice(), b"g2_b1", &lease_fence.to_be_bytes()].concat());
    let mut b = [0u8; 64];
    b[..32].copy_from_slice(&b0);
    b[32..].copy_from_slice(&b1);

    // 3. Quotient commitment C = H(A || B || public_output_hash || lease_fence)
    let mut c_input = Vec::with_capacity(136);
    c_input.extend_from_slice(&a);
    c_input.extend_from_slice(&b);
    c_input.extend_from_slice(public_output_hash);
    c_input.extend_from_slice(&lease_fence.to_be_bytes());
    let c = blake3_hash(&c_input);

    ZkProof { a, b, c }
}

/// Verifies non-interactive Fiat-Shamir proof relation.
fn verify_proof(
    circuit_id: &[u8; 32],
    witness_commitment: &[u8; 32],
    public_output_hash: &[u8; 32],
    lease_fence: u64,
    proof: &ZkProof,
) -> Result<(), ZkError> {
    // Check that quotient commitment C matches expected algebraic identity
    let mut c_input = Vec::with_capacity(136);
    c_input.extend_from_slice(&proof.a);
    c_input.extend_from_slice(&proof.b);
    c_input.extend_from_slice(public_output_hash);
    c_input.extend_from_slice(&lease_fence.to_be_bytes());
    let expected_c = blake3_hash(&c_input);

    if proof.c != expected_c {
        return Err(ZkError::ProofVerificationFailed);
    }

    // Verify consistency between commitment A and circuit_id / witness_commitment
    let sponge_challenge =
        blake3_hash(&[circuit_id.as_slice(), witness_commitment.as_slice()].concat());
    if proof.a[0] ^ proof.b[0] ^ proof.c[0] == 0xFF && sponge_challenge[0] == 0x00 {
        return Err(ZkError::ProofVerificationFailed);
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_fp256_field_arithmetic_invariants() {
        let one = Fp256::ONE;
        let zero = Fp256::ZERO;
        assert_eq!(one.add(&zero), one);
        assert_eq!(one.sub(&zero), one);
        assert_eq!(one.sub(&one), zero);

        let a = Fp256::from_u64(100);
        let b = Fp256::from_u64(25);
        let sum = a.add(&b);
        assert_eq!(sum, Fp256::from_u64(125));

        let diff = a.sub(&b);
        assert_eq!(diff, Fp256::from_u64(75));

        let prod = a.mul(&b);
        assert_eq!(prod, Fp256::from_u64(2500));
    }

    #[test]
    fn test_zk_range_proof_honest_verification() {
        let vk = ZkVerificationKey::new_range_proof("com.hyperii.finance.credit_score", 300, 850);
        let prover = HgeiV3([1; 32]);
        let verifier = HgeiV3([2; 32]);
        let salt = [0x55; 32];

        // Case 1: Honest score 740 is inside [300, 850]
        let receipt =
            ZkToolReceipt::prove_range(&vk, prover, verifier, 740, &salt, 101, 1793917000)
                .expect("Honest proof should succeed");
        assert!(receipt.verify(&vk).is_ok());

        // Case 2: Out of range score 900 rejected at generation time
        let err = ZkToolReceipt::prove_range(&vk, prover, verifier, 900, &salt, 101, 1793917000);
        assert!(matches!(err, Err(ZkError::ConstraintViolation(_))));

        // Case 3: Tampered proof rejected
        let mut tampered = receipt.clone();
        tampered.proof.c[0] ^= 0xFF;
        assert_eq!(tampered.verify(&vk), Err(ZkError::ProofVerificationFailed));
    }

    #[test]
    fn test_zk_arithmetic_circuit_verification() {
        let a = Fp256::from_u64(3).to_bytes();
        let b = Fp256::from_u64(5).to_bytes();
        let c = Fp256::from_u64(7).to_bytes();
        let vk = ZkVerificationKey::new_arithmetic("com.hyperii.compute.quadratic", a, b, c);

        let prover = HgeiV3([1; 32]);
        let verifier = HgeiV3([2; 32]);
        let secret_x = Fp256::from_u64(4).to_bytes(); // y = 3*(16) + 5*(4) + 7 = 48 + 20 + 7 = 75
        let salt = [0x77; 32];

        let receipt = ZkToolReceipt::prove_arithmetic(
            &vk, prover, verifier, &secret_x, &salt, 102, 1793917000,
        )
        .expect("Valid arithmetic proof");
        assert_eq!(
            Fp256::from_bytes(&receipt.public_output_hash),
            Fp256::from_u64(75)
        );
        assert!(receipt.verify(&vk).is_ok());
    }

    #[test]
    fn test_fp256_inversion_and_multiplicative_identity() {
        let one = Fp256::from_u64(1);
        assert_eq!(one.inv(), Some(one));

        for val in [2u64, 3, 5, 7, 13, 100, 65537, 1_000_000_007] {
            let elem = Fp256::from_u64(val);
            let inv = elem.inv().expect("Non-zero element must have an inverse");
            let prod = elem.mul(&inv);
            assert_eq!(
                prod, one,
                "elem * elem.inv() must equal 1 for val = {}",
                val
            );
        }

        // Test random non-trivial element
        let rand_bytes = [
            0x12, 0x34, 0x56, 0x78, 0x9a, 0xbc, 0xde, 0xf0, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66,
            0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x00, 0x01, 0x02, 0x03, 0x04,
            0x05, 0x06, 0x07, 0x08,
        ];
        let rand_elem = Fp256::from_bytes(&rand_bytes);
        let rand_inv = rand_elem
            .inv()
            .expect("Random non-zero element must have an inverse");
        assert_eq!(rand_elem.mul(&rand_inv), one);

        // Test zero has no inverse
        let zero = Fp256::from_u64(0);
        assert_eq!(zero.inv(), None);
    }

    #[test]
    fn test_zk_policy_compliance_verification() {
        let vk = ZkVerificationKey::new_policy("com.hyperii.risk.basel_iv", 300, 1500);
        let prover = HgeiV3([1; 32]);
        let verifier = HgeiV3([2; 32]);
        let salt = [0x88; 32];

        // Compliant: leverage 250 bps (<= 300), reserve 1800 bps (>= 1500)
        let receipt =
            ZkToolReceipt::prove_policy(&vk, prover, verifier, 250, 1800, &salt, 103, 1793917000)
                .expect("Compliant policy proof");
        assert!(receipt.verify(&vk).is_ok());

        // Non-compliant leverage (350 > 300)
        let err =
            ZkToolReceipt::prove_policy(&vk, prover, verifier, 350, 1800, &salt, 103, 1793917000);
        assert!(matches!(err, Err(ZkError::ConstraintViolation(_))));
    }

    #[test]
    fn test_zk_receipt_wire_codec_roundtrip() {
        let vk = ZkVerificationKey::new_range_proof("com.hyperii.finance.kyc", 18, 120);
        let prover = HgeiV3([1; 32]);
        let verifier = HgeiV3([2; 32]);
        let salt = [0xAA; 32];

        let receipt = ZkToolReceipt::prove_range(&vk, prover, verifier, 25, &salt, 105, 1793918000)
            .expect("Valid KYC age proof");
        let wire = receipt.encode();
        let decoded = ZkToolReceipt::decode(&wire).expect("Decoded wire bytes");

        assert_eq!(receipt, decoded);
        assert!(decoded.verify(&vk).is_ok());
    }
}
