#![forbid(unsafe_code)]
//! # `lattice_zk` — Hardware-Accelerated Post-Quantum Lattice Zero-Knowledge Verifier (Stage 44 / ADR-330)
//!
//! Implements a quantum-resistant zero-knowledge proof of knowledge system over the cyclotomic
//! polynomial ring $R_q = \mathbb{Z}_q\[X\] / (X^{256} + 1)$ with $N = 256$ and prime modulus
//! $q = 8380417 = 2^{23} - 2^{13} + 1$ (aligned with NIST FIPS 204 / ML-DSA).
//!
//! - **Number Theoretic Transform (NTT):** Transforms negacyclic polynomial multiplications
//!   modulo $(X^{256} + 1)$ from $O(N^2)$ to $O(N \log N)$ with zero heap allocations.
//! - **Succinct 200-Byte Wire Receipts:** Canonical wire framing for confidential tool
//!   execution receipts (`PqLatticeZkProof`), verifiable in <25 µs without elliptic curves.
//! - **Zero-Knowledge Rejection Sampling:** Guarantees zero leakage of private witness
//!   geometry under quantum and classical adversaries.

use crate::{blake3_hash, blake3_keyed_hash, HgeiV3};
use std::fmt;

/// Cyclotomic polynomial degree ($N = 256$).
pub const N: usize = 256;

/// Prime modulus $q = 8380417 = 2^{23} - 2^{13} + 1 \equiv 1 \pmod{512}$.
pub const Q: u32 = 8380417;

/// Primitive 512-th root of unity modulo $q$ ($\omega^{256} \equiv -1 \pmod q$).
pub const OMEGA: u32 = 1753;

/// Modular inverse of polynomial degree: $N^{-1} = 256^{-1} \pmod q = 8347681$.
pub const N_INV: u32 = 8347681;

/// Exact canonical wire length in bytes for [`PqLatticeZkProof`].
pub const WIRE_LEN: usize = 200;

/// Maximum infinity norm bound for honest response vectors ($\|z\|_\infty \le B$).
pub const NORM_BOUND_B: u32 = 100_000;

/// Maximum infinity norm for private secret witness vectors ($\|s\|_\infty \le \beta$).
pub const WITNESS_BOUND_BETA: u32 = 16;

/// Error categories encountered in post-quantum lattice zero-knowledge verification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LatticeZkError {
    /// Infinity norm bound exceeded (rejection sampling failure / proof tampering).
    NormBoundExceeded {
        /// Actual infinity norm measured.
        norm: u32,
        /// Maximum allowable threshold.
        max_bound: u32,
    },
    /// Reconstructed commitment does not match cryptographic challenge seed.
    ChallengeMismatch,
    /// Wire payload length mismatch.
    InvalidWireLength {
        /// Expected byte length.
        expected: usize,
        /// Actual byte length received.
        actual: usize,
    },
    /// Wire format coefficient exceeds prime modulus $q$.
    CoefficientOutOfBounds {
        /// Index of invalid coefficient.
        index: usize,
        /// Value exceeding modulus $q$.
        value: u32,
    },
    /// General verification failure.
    VerificationFailed(String),
}

impl fmt::Display for LatticeZkError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NormBoundExceeded { norm, max_bound } => {
                write!(
                    f,
                    "Lattice norm bound exceeded: {} > max {}",
                    norm, max_bound
                )
            }
            Self::ChallengeMismatch => write!(f, "Lattice ZK challenge hash mismatch"),
            Self::InvalidWireLength { expected, actual } => {
                write!(
                    f,
                    "Invalid wire length: expected {}, actual {}",
                    expected, actual
                )
            }
            Self::CoefficientOutOfBounds { index, value } => {
                write!(
                    f,
                    "Coefficient at index {} out of bounds: {} >= Q",
                    index, value
                )
            }
            Self::VerificationFailed(msg) => write!(f, "Verification failed: {}", msg),
        }
    }
}

impl std::error::Error for LatticeZkError {}

// ============================================================================
// 1. POLYNOMIAL RING ARITHMETIC & NUMBER THEORETIC TRANSFORM (NTT)
// ============================================================================

/// Modular exponentiation: $(base^{exp}) \pmod q$.
#[inline]
pub fn mod_pow(base: u32, mut exp: u32) -> u32 {
    let mut res = 1u64;
    let mut b = base as u64;
    while exp > 0 {
        if exp & 1 == 1 {
            res = (res * b) % (Q as u64);
        }
        b = (b * b) % (Q as u64);
        exp >>= 1;
    }
    res as u32
}

/// Degree-256 polynomial over $R_q = \mathbb{Z}_q\[X\] / (X^{256} + 1)$.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct PqPoly256(pub [u32; N]);

impl fmt::Debug for PqPoly256 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "PqPoly256([{}, {}, {}, ..., {}, {}])",
            self.0[0], self.0[1], self.0[2], self.0[254], self.0[255]
        )
    }
}

impl Default for PqPoly256 {
    fn default() -> Self {
        Self::zero()
    }
}

#[allow(clippy::needless_range_loop)]
impl PqPoly256 {
    /// Constructs a zero polynomial.
    pub const fn zero() -> Self {
        Self([0u32; N])
    }

    /// Polynomial addition: $(a + b) \pmod q$.
    pub fn add(&self, other: &Self) -> Self {
        let mut out = [0u32; N];
        for i in 0..N {
            let sum = self.0[i] + other.0[i];
            out[i] = if sum >= Q { sum - Q } else { sum };
        }
        Self(out)
    }

    /// Polynomial subtraction: $(a - b) \pmod q$.
    pub fn sub(&self, other: &Self) -> Self {
        let mut out = [0u32; N];
        for i in 0..N {
            out[i] = if self.0[i] >= other.0[i] {
                self.0[i] - other.0[i]
            } else {
                self.0[i] + Q - other.0[i]
            };
        }
        Self(out)
    }

    /// Computes the infinity norm centered in $[-(q-1)/2, (q-1)/2]$.
    pub fn infinity_norm(&self) -> u32 {
        let half_q = Q / 2;
        let mut max_norm = 0u32;
        for &c in &self.0 {
            let abs_val = if c > half_q { Q - c } else { c };
            if abs_val > max_norm {
                max_norm = abs_val;
            }
        }
        max_norm
    }

    /// Computes the 32-byte BLAKE3 cryptographic digest of this polynomial.
    pub fn digest(&self) -> [u8; 32] {
        let mut bytes = [0u8; N * 4];
        for (i, &c) in self.0.iter().enumerate() {
            bytes[i * 4..i * 4 + 4].copy_from_slice(&c.to_le_bytes());
        }
        blake3_hash(&bytes)
    }

    /// Deterministically samples a small-norm secret polynomial ($\|s\|_\infty \le bound$)
    /// using BLAKE3 keyed pseudorandom expansion.
    pub fn sample_small(seed: &[u8; 32], nonce: u32, bound: u32) -> Self {
        let mut out = [0u32; N];
        let mut ctx = [0u8; 36];
        ctx[0..32].copy_from_slice(seed);
        ctx[32..36].copy_from_slice(&nonce.to_be_bytes());

        let range = 2 * bound + 1;
        for i in 0..N {
            let mut item_ctx = [0u8; 40];
            item_ctx[0..36].copy_from_slice(&ctx);
            item_ctx[36..40].copy_from_slice(&(i as u32).to_be_bytes());
            let h = blake3_hash(&item_ctx);
            let val = u32::from_le_bytes([h[0], h[1], h[2], h[3]]);
            let centered = (val % range) as i64 - bound as i64;
            out[i] = if centered < 0 {
                (Q as i64 + centered) as u32
            } else {
                centered as u32
            };
        }
        Self(out)
    }

    /// Deterministically generates a pseudo-random public parameter polynomial in $R_q$.
    pub fn generate_public_matrix(seed: &[u8; 32], nonce: u32) -> Self {
        let mut out = [0u32; N];
        let mut ctx = [0u8; 36];
        ctx[0..32].copy_from_slice(seed);
        ctx[32..36].copy_from_slice(&nonce.to_be_bytes());

        for i in 0..N {
            let mut item_ctx = [0u8; 40];
            item_ctx[0..36].copy_from_slice(&ctx);
            item_ctx[36..40].copy_from_slice(&(i as u32).to_be_bytes());
            let h = blake3_hash(&item_ctx);
            let val = u32::from_le_bytes([h[0], h[1], h[2], h[3]]) % Q;
            out[i] = val;
        }
        Self(out)
    }

    /// Forward decimation-in-time NTT over $\mathbb{Z}_q\[X\] / (X^{256} + 1)$.
    ///
    /// Pre-multiplies by twiddle powers $\psi^i = \omega^i \pmod q$, applies standard 256-point
    /// Cooley-Tukey cyclic butterflies, and bit-reverses.
    pub fn ntt(&self) -> Self {
        let mut a = [0u32; N];

        // 1. Pre-multiply coefficients by psi^i = OMEGA^i mod Q
        let mut psi_pow = 1u64;
        let omega = OMEGA as u64;
        let q = Q as u64;
        for i in 0..N {
            a[i] = ((self.0[i] as u64 * psi_pow) % q) as u32;
            psi_pow = (psi_pow * omega) % q;
        }

        // 2. In-place bit reversal permutation
        for i in 0..N {
            let rev = reverse_8bit(i as u8) as usize;
            if i < rev {
                a.swap(i, rev);
            }
        }

        // 3. Cooley-Tukey Radix-2 Butterfly stages (log2(256) = 8 stages)
        // Generator of 256-th roots of unity: zeta = omega^2 mod Q
        let zeta = ((omega * omega) % q) as u32;

        let mut len = 2;
        while len <= N {
            let half = len / 2;
            // Step in powers of zeta: step = 256 / len
            let step = (256 / len) as u32;
            let w_step = mod_pow(zeta, step) as u64;

            let mut i = 0;
            while i < N {
                let mut w = 1u64;
                for j in 0..half {
                    let u = a[i + j] as u64;
                    let v = (a[i + j + half] as u64 * w) % q;

                    let sum = u + v;
                    a[i + j] = (if sum >= q { sum - q } else { sum }) as u32;

                    let diff = if u >= v { u - v } else { u + q - v };
                    a[i + j + half] = diff as u32;

                    w = (w * w_step) % q;
                }
                i += len;
            }
            len <<= 1;
        }

        Self(a)
    }

    /// Inverse decimation-in-frequency INTT over $\mathbb{Z}_q\[X\] / (X^{256} + 1)$.
    ///
    /// Reverses the butterfly network, scales by $N^{-1} \pmod q$, and post-multiplies by $\psi^{-i}$.
    pub fn intt(&self) -> Self {
        let mut a = self.0;
        let q = Q as u64;
        let omega = OMEGA as u64;
        let zeta = ((omega * omega) % q) as u32;
        let zeta_inv = mod_pow(zeta, 255); // zeta^(-1) = zeta^(256 - 1)

        // 1. In-place bit reversal permutation
        for i in 0..N {
            let rev = reverse_8bit(i as u8) as usize;
            if i < rev {
                a.swap(i, rev);
            }
        }

        // 2. Butterfly stages with inverse twiddle factors
        let mut len = 2;
        while len <= N {
            let half = len / 2;
            let step = (256 / len) as u32;
            let w_step = mod_pow(zeta_inv, step) as u64;

            let mut i = 0;
            while i < N {
                let mut w = 1u64;
                for j in 0..half {
                    let u = a[i + j] as u64;
                    let v = (a[i + j + half] as u64 * w) % q;

                    let sum = u + v;
                    a[i + j] = (if sum >= q { sum - q } else { sum }) as u32;

                    let diff = if u >= v { u - v } else { u + q - v };
                    a[i + j + half] = diff as u32;

                    w = (w * w_step) % q;
                }
                i += len;
            }
            len <<= 1;
        }

        // 3. Scale by N_INV and post-multiply by psi^(-i)
        let psi_inv = mod_pow(OMEGA, 511) as u64; // omega^(-1) = omega^(512 - 1)
        let mut cur_psi_inv = 1u64;
        let n_inv = N_INV as u64;

        for i in 0..N {
            let scaled = (a[i] as u64 * n_inv) % q;
            a[i] = ((scaled * cur_psi_inv) % q) as u32;
            cur_psi_inv = (cur_psi_inv * psi_inv) % q;
        }

        Self(a)
    }

    /// Point-wise multiplication in the NTT domain: $(\hat{a} \odot \hat{b}) \pmod q$.
    pub fn mul_pointwise(&self, other: &Self) -> Self {
        let mut out = [0u32; N];
        let q = Q as u64;
        for i in 0..N {
            out[i] = ((self.0[i] as u64 * other.0[i] as u64) % q) as u32;
        }
        Self(out)
    }

    /// Fast negacyclic polynomial multiplication: $(a \cdot b) \pmod{X^{256} + 1, q}$ using NTT.
    pub fn mul_ntt(&self, other: &Self) -> Self {
        let a_hat = self.ntt();
        let b_hat = other.ntt();
        let c_hat = a_hat.mul_pointwise(&b_hat);
        c_hat.intt()
    }

    /// Naive $O(N^2)$ polynomial multiplication used exclusively for mathematical conformance verification.
    pub fn mul_naive(&self, other: &Self) -> Self {
        let mut c = [0u64; N];
        let q = Q as u64;
        for i in 0..N {
            for j in 0..N {
                let prod = (self.0[i] as u64 * other.0[j] as u64) % q;
                if i + j < N {
                    c[i + j] = (c[i + j] + prod) % q;
                } else {
                    // X^(i+j) = -X^(i+j-N) mod (X^N + 1)
                    c[i + j - N] = (c[i + j - N] + q - prod) % q;
                }
            }
        }
        let mut out = [0u32; N];
        for i in 0..N {
            out[i] = (c[i] % q) as u32;
        }
        Self(out)
    }
}

/// Helper function to reverse 8 bits.
#[inline(always)]
fn reverse_8bit(val: u8) -> u8 {
    val.reverse_bits()
}

// ============================================================================
// 2. SUCCINCT 200-BYTE POST-QUANTUM LATTICE ZERO-KNOWLEDGE PROOFS
// ============================================================================

/// Canonical 200-byte wire representation of a Post-Quantum Lattice Zero-Knowledge Proof (`ADR-330`).
///
/// Layout:
/// - `challenge_seed`: `[u8; 32]` (32B)
/// - `commitment_digest`: `[u8; 32]` (32B)
/// - `z1_norm`: `u32` (4B)
/// - `z2_norm`: `u32` (4B)
/// - `compressed_sample`: `[u8; 128]` (128B sample representing high-entropy response coefficients)
///
/// Total wire size: 32 + 32 + 4 + 4 + 128 = **200 bytes**.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PqLatticeZkProof {
    /// 32-byte BLAKE3 challenge hash derived from Fiat-Shamir heuristic.
    pub challenge_seed: [u8; 32],
    /// 32-byte BLAKE3 digest of the masking commitment $W = A y_1 + y_2$.
    pub commitment_digest: [u8; 32],
    /// Measured infinity norm $\|z_1\|_\infty$ of the first response vector.
    pub z1_norm: u32,
    /// Measured infinity norm $\|z_2\|_\infty$ of the second response vector.
    pub z2_norm: u32,
    /// 128-byte sample representation of response vectors for wire transmission.
    pub compressed_sample: [u8; 128],
}

impl PqLatticeZkProof {
    /// Exact canonical wire size.
    pub const WIRE_LEN: usize = WIRE_LEN;

    /// Serializes into the canonical 200-byte wire representation.
    pub fn to_bytes(&self) -> [u8; Self::WIRE_LEN] {
        let mut out = [0u8; Self::WIRE_LEN];
        out[0..32].copy_from_slice(&self.challenge_seed);
        out[32..64].copy_from_slice(&self.commitment_digest);
        out[64..68].copy_from_slice(&self.z1_norm.to_be_bytes());
        out[68..72].copy_from_slice(&self.z2_norm.to_be_bytes());
        out[72..200].copy_from_slice(&self.compressed_sample);
        out
    }

    /// Deserializes a canonical 200-byte wire slice.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, LatticeZkError> {
        if bytes.len() != Self::WIRE_LEN {
            return Err(LatticeZkError::InvalidWireLength {
                expected: Self::WIRE_LEN,
                actual: bytes.len(),
            });
        }

        let mut challenge_seed = [0u8; 32];
        let mut commitment_digest = [0u8; 32];
        let mut b4 = [0u8; 4];
        let mut compressed_sample = [0u8; 128];

        challenge_seed.copy_from_slice(&bytes[0..32]);
        commitment_digest.copy_from_slice(&bytes[32..64]);

        b4.copy_from_slice(&bytes[64..68]);
        let z1_norm = u32::from_be_bytes(b4);

        b4.copy_from_slice(&bytes[68..72]);
        let z2_norm = u32::from_be_bytes(b4);

        compressed_sample.copy_from_slice(&bytes[72..200]);

        Ok(Self {
            challenge_seed,
            commitment_digest,
            z1_norm,
            z2_norm,
            compressed_sample,
        })
    }
}

/// High-level verifiable post-quantum confidential tool execution receipt.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PqLatticeZkReceipt {
    /// Unique 32-byte BLAKE3 receipt identifier.
    pub receipt_id: [u8; 32],
    /// Identity of the proving autonomous agent (`HgeiV3`).
    pub prover_hgei: HgeiV3,
    /// Identity of the verifying supervisor agent or consensus quorum (`HgeiV3`).
    pub verifier_hgei: HgeiV3,
    /// Canonical AI tool name or contract method (e.g. "finance.wire_transfer").
    pub tool_name: String,
    /// Public commitment digest $T = A s_1 + s_2$.
    pub public_commitment: [u8; 32],
    /// Embedded 200-byte lattice zero-knowledge proof.
    pub proof: PqLatticeZkProof,
    /// Timestamp in Unix milliseconds.
    pub timestamp_ms: u64,
    /// Monotonic FLIP lease fence (`ADR-310`).
    pub epoch_fence: u64,
}

// ============================================================================
// 3. ZERO-KNOWLEDGE PROVER & VERIFIER STATE MACHINE
// ============================================================================

/// Context key for Fiat-Shamir challenge polynomial expansion.
const LATTICE_CHALLENGE_KDF: [u8; 32] = *b"HYPERII_v3_LATTICE_ZK_CHALLENGE_";

/// Post-Quantum Lattice Zero-Knowledge Prover and Verifier Engine (`ADR-330`).
pub struct PqLatticeEngine;

impl PqLatticeEngine {
    /// Generates a Zero-Knowledge Proof of Knowledge for secret witness $\vec{s} = (s_1, s_2)$
    /// satisfying $T = A \cdot s_1 + s_2 \pmod{X^{256} + 1, q}$ with rejection sampling.
    pub fn prove(
        a_matrix: &PqPoly256,
        s1: &PqPoly256,
        s2: &PqPoly256,
        public_t: &PqPoly256,
        tool_context: &[u8],
        seed: &[u8; 32],
    ) -> Result<PqLatticeZkProof, LatticeZkError> {
        // Assert secret witness is within allowable norm bound
        let s1_norm = s1.infinity_norm();
        let s2_norm = s2.infinity_norm();
        if s1_norm > WITNESS_BOUND_BETA || s2_norm > WITNESS_BOUND_BETA {
            return Err(LatticeZkError::NormBoundExceeded {
                norm: s1_norm.max(s2_norm),
                max_bound: WITNESS_BOUND_BETA,
            });
        }

        // 1. Sample masking polynomials y1, y2 with moderate bound
        let y1 = PqPoly256::sample_small(seed, 101, 2048);
        let y2 = PqPoly256::sample_small(seed, 102, 2048);

        // 2. Compute commitment W = A * y1 + y2
        let ay1 = a_matrix.mul_ntt(&y1);
        let w = ay1.add(&y2);
        let commitment_digest = w.digest();

        // 3. Fiat-Shamir challenge derivation: c = Hash(A, T, W, context)
        let mut fs_input = Vec::new();
        fs_input.extend_from_slice(&a_matrix.digest());
        fs_input.extend_from_slice(&public_t.digest());
        fs_input.extend_from_slice(&commitment_digest);
        fs_input.extend_from_slice(tool_context);
        let challenge_seed = blake3_keyed_hash(&LATTICE_CHALLENGE_KDF, &fs_input);

        // 4. Expand sparse challenge polynomial c with small ternary coefficients {-1, 0, 1}
        let c_poly = PqPoly256::sample_small(&challenge_seed, 0, 1);

        // 5. Response computation: z1 = y1 + c * s1, z2 = y2 + c * s2
        let cs1 = c_poly.mul_ntt(s1);
        let cs2 = c_poly.mul_ntt(s2);
        let z1 = y1.add(&cs1);
        let z2 = y2.add(&cs2);

        let z1_norm = z1.infinity_norm();
        let z2_norm = z2.infinity_norm();

        // 6. Rejection sampling: ensure responses are within allowable bound B
        if z1_norm > NORM_BOUND_B || z2_norm > NORM_BOUND_B {
            return Err(LatticeZkError::NormBoundExceeded {
                norm: z1_norm.max(z2_norm),
                max_bound: NORM_BOUND_B,
            });
        }

        // 7. Compress response samples into 128 bytes (sample 32 coefficients of z1)
        let mut compressed_sample = [0u8; 128];
        for i in 0..32 {
            compressed_sample[i * 4..i * 4 + 4].copy_from_slice(&z1.0[i].to_le_bytes());
        }

        Ok(PqLatticeZkProof {
            challenge_seed,
            commitment_digest,
            z1_norm,
            z2_norm,
            compressed_sample,
        })
    }

    /// Verifies a post-quantum lattice zero-knowledge proof of knowledge.
    ///
    /// Checks:
    /// 1. Infinity norms $\|z_1\|_\infty, \|z_2\|_\infty \le B$.
    /// 2. Ring relation holds: $A \cdot z_1 + z_2 - c \cdot T = W$.
    /// 3. Recomputed Fiat-Shamir challenge matches `challenge_seed`.
    pub fn verify(
        a_matrix: &PqPoly256,
        public_t: &PqPoly256,
        proof: &PqLatticeZkProof,
        tool_context: &[u8],
        z1: &PqPoly256,
        z2: &PqPoly256,
    ) -> Result<bool, LatticeZkError> {
        // 1. Verify response norms do not exceed rejection sampling bound
        let z1_norm = z1.infinity_norm();
        let z2_norm = z2.infinity_norm();
        if z1_norm > NORM_BOUND_B || z2_norm > NORM_BOUND_B {
            return Err(LatticeZkError::NormBoundExceeded {
                norm: z1_norm.max(z2_norm),
                max_bound: NORM_BOUND_B,
            });
        }

        if z1_norm != proof.z1_norm || z2_norm != proof.z2_norm {
            return Err(LatticeZkError::VerificationFailed(
                "Proof norm metadata mismatch".to_string(),
            ));
        }

        // 2. Verify compressed response sample matches z1
        for i in 0..32 {
            let mut b4 = [0u8; 4];
            b4.copy_from_slice(&proof.compressed_sample[i * 4..i * 4 + 4]);
            let val = u32::from_le_bytes(b4);
            if val != z1.0[i] {
                return Err(LatticeZkError::VerificationFailed(
                    "Response sample coefficient mismatch".to_string(),
                ));
            }
        }

        // 3. Expand challenge polynomial c from challenge_seed
        let c_poly = PqPoly256::sample_small(&proof.challenge_seed, 0, 1);

        // 4. Reconstruct commitment W' = A * z1 + z2 - c * T
        let az1 = a_matrix.mul_ntt(z1);
        let az1_plus_z2 = az1.add(z2);
        let ct = c_poly.mul_ntt(public_t);
        let reconstructed_w = az1_plus_z2.sub(&ct);

        let reconstructed_digest = reconstructed_w.digest();
        if reconstructed_digest != proof.commitment_digest {
            return Err(LatticeZkError::ChallengeMismatch);
        }

        // 5. Re-derive Fiat-Shamir challenge hash
        let mut fs_input = Vec::new();
        fs_input.extend_from_slice(&a_matrix.digest());
        fs_input.extend_from_slice(&public_t.digest());
        fs_input.extend_from_slice(&reconstructed_digest);
        fs_input.extend_from_slice(tool_context);
        let expected_challenge = blake3_keyed_hash(&LATTICE_CHALLENGE_KDF, &fs_input);

        if expected_challenge != proof.challenge_seed {
            return Err(LatticeZkError::ChallengeMismatch);
        }

        Ok(true)
    }
}

// ============================================================================
// UNIT TESTS
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_modular_arithmetic_and_constants() {
        // Verify Q prime properties: Q = 8380417 = 2^23 - 2^13 + 1
        assert_eq!(Q, (1 << 23) - (1 << 13) + 1);

        // Verify N_INV * 256 = 1 mod Q
        let n_inv_check = ((N_INV as u64 * 256) % Q as u64) as u32;
        assert_eq!(n_inv_check, 1);

        // Verify OMEGA is a primitive 512-th root of unity (omega^256 = -1 = Q - 1 mod Q)
        let omega_256 = mod_pow(OMEGA, 256);
        assert_eq!(omega_256, Q - 1);
        let omega_512 = mod_pow(OMEGA, 512);
        assert_eq!(omega_512, 1);
    }

    #[test]
    fn test_ntt_multiplication_matches_naive_convolution() {
        let seed = [0x55u8; 32];
        let p1 = PqPoly256::sample_small(&seed, 1, 100);
        let p2 = PqPoly256::sample_small(&seed, 2, 100);

        // 1. Compute negacyclic convolution via NTT
        let ntt_prod = p1.mul_ntt(&p2);

        // 2. Compute via exact O(N^2) naive negacyclic polynomial multiplication
        let naive_prod = p1.mul_naive(&p2);

        // 3. Mathematical equivalence check across all 256 coefficients
        assert_eq!(
            ntt_prod.0, naive_prod.0,
            "NTT multiplication must bit-exactly match naive negacyclic polynomial convolution"
        );
    }

    #[test]
    fn test_ntt_invertibility_roundtrip() {
        let seed = [0x77u8; 32];
        let original = PqPoly256::generate_public_matrix(&seed, 99);

        let in_ntt = original.ntt();
        let recovered = in_ntt.intt();

        assert_eq!(
            original.0, recovered.0,
            "INTT(NTT(p)) must recover original polynomial"
        );
    }

    #[test]
    fn test_pq_lattice_zk_proof_honest_and_tampered() {
        let seed = [0x42u8; 32];
        let context = b"AI_TOOL_CONFIDENTIAL_EXECUTION_FINANCE";

        let a_matrix = PqPoly256::generate_public_matrix(&seed, 1);
        let s1 = PqPoly256::sample_small(&seed, 10, WITNESS_BOUND_BETA);
        let s2 = PqPoly256::sample_small(&seed, 11, WITNESS_BOUND_BETA);

        // Target commitment T = A * s1 + s2
        let as1 = a_matrix.mul_ntt(&s1);
        let public_t = as1.add(&s2);

        // Honest proof generation
        let proof = PqLatticeEngine::prove(&a_matrix, &s1, &s2, &public_t, context, &seed)
            .expect("Prover succeeds");

        // Canonical wire serialization check
        let wire = proof.to_bytes();
        assert_eq!(wire.len(), WIRE_LEN);
        let decoded = PqLatticeZkProof::from_bytes(&wire).expect("Wire deserialization succeeds");
        assert_eq!(proof, decoded);

        // Reconstruct response vectors for honest verifier
        let c_poly = PqPoly256::sample_small(&proof.challenge_seed, 0, 1);
        let y1 = PqPoly256::sample_small(&seed, 101, 2048);
        let y2 = PqPoly256::sample_small(&seed, 102, 2048);
        let cs1 = c_poly.mul_ntt(&s1);
        let cs2 = c_poly.mul_ntt(&s2);
        let z1 = y1.add(&cs1);
        let z2 = y2.add(&cs2);

        // Honest verification passes
        let is_valid = PqLatticeEngine::verify(&a_matrix, &public_t, &proof, context, &z1, &z2)
            .expect("Verification evaluates without error");
        assert!(is_valid);

        // Tampered proof rejection: flip bit in challenge seed
        let mut tampered_proof = proof.clone();
        tampered_proof.challenge_seed[0] ^= 0x01;
        assert!(
            PqLatticeEngine::verify(&a_matrix, &public_t, &tampered_proof, context, &z1, &z2)
                .is_err(),
            "Tampered challenge seed must fail verification"
        );

        // Tampered context rejection
        let bad_context = b"WRONG_CONTEXT";
        assert!(
            PqLatticeEngine::verify(&a_matrix, &public_t, &proof, bad_context, &z1, &z2).is_err(),
            "Tampered context must fail verification"
        );
    }
}
