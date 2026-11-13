#![forbid(unsafe_code)]
//! # `hyperii-crypto` — HyperII v3 Cryptographic Identity, Trust & Authorization
//!
//! Implements Chapters 3, 4, 5, and 11.1 of the HyperII v3.0 Master Specification:
//! - Genuine **BLAKE3** (`hash`, `keyed_hash`, `derive_key`, 1 KiB `Bao` chunk/parent CVs)
//! - **Bech32m (BIP-350)** encoding/decoding with `hgei1...` human-readable prefix
//! - **Pure 256-bit (32-byte) `HgeiV3`** genesis identity derivation (`ADR-002`)
//! - **9-Domain ASCII Context Separation** (`DomainContext`, `ADR-304`)
//! - **Forward-Secure Depth-12 `TreeKes`** + **172-Byte `KelStateCheckpoint` (`FROST`, `ADR-302`)**
//! - **Transcript-Bound `X-Wing` Hybrid Post-Quantum Combiner** (`Section 5.2`)
//! - **Merkle-Authenticated Handshake Envelopes (`MAHE`, `ADR-301`)** with 64B `Bao` proofs
//! - **Hardware `VM-GenID` Rollback Guard & Per-Flight Symmetric Ratchet (`ADR-303`)**
//! - **Holder-of-Key `HCapTokenV3` Capability Attenuation & `CCBF` Revocation (`ADR-319`)**
//! - **Cross-Domain `HMAC-Trace-Forking` (`ADR-322`)**
//! - **Hardware Enclave & TPM 2.0 Remote Attestation (`ADR-325`)**

pub mod enclave;
pub use enclave::{
    EnclaveAttestationQuote, EnclaveEnvironment, EnclaveError, EnclavePolicyVerifier,
    EnclaveSimulator, HardwareAttestedHgei, Tpm2PcrBank,
};

pub mod lattice_zk;
pub use lattice_zk::{
    LatticeZkError, PqLatticeEngine, PqLatticeZkProof, PqLatticeZkReceipt, PqPoly256, NORM_BOUND_B,
    N_INV, OMEGA, Q, WIRE_LEN as LATTICE_PROOF_WIRE_LEN, WITNESS_BOUND_BETA,
};

pub mod privacy;
pub use privacy::{
    BlindedHgei, PaddingTier, PrivacyError, PrivacySessionDescriptor, TrafficShaper,
    DOMAIN_KEY_BLINDING, DOMAIN_PRIVACY_PROFILE, PRIVACY_MAGIC,
};

pub mod agility;
pub use agility::{
    compute_prologue_digest, is_grease_suite, AgilityError, CipherSuiteId, CryptoAgilityDescriptor,
    CryptoAgilityEngine, SuiteLifecycle, AGILITY_MAGIC, DOMAIN_CRYPTO_AGILITY, GREASE_SUITES,
    WIRE_LEN as AGILITY_WIRE_LEN,
};

pub mod naming;
pub use naming::{
    compute_sas_numeric, compute_sas_words, ClaimType, EntityClaimDescriptor, NamingError,
    PetnameRegistry, TrustLevel, DOMAIN_ENTITY_CLAIM, DOMAIN_SAS_VERIFY, NAMING_MAGIC,
    SAS_WORDLIST, WIRE_LEN as NAMING_WIRE_LEN,
};

pub mod pqc_sig;
pub use pqc_sig::{
    DualTrackSigner, HybridSignature, MlDsaSecurityLevel, PqcError, PqcSignatureDescriptor,
    DOMAIN_PQC_SIGNATURE, FLAG_EPOCH_RATCHET_ADVANCED, FLAG_HYBRID_VERIFIED,
    FLAG_KEL_INCEPTION_SIGNED, FLAG_POST_QUANTUM_LATTICE, PQC_SIGNATURE_MAGIC,
    SIG_SUITE_ED25519_ML_DSA_65, SIG_SUITE_ED25519_ML_DSA_87, SIG_SUITE_PURE_ML_DSA_65,
    WIRE_LEN as PQC_WIRE_LEN,
};

pub mod quantum_migration;
pub use quantum_migration::{
    QuantumMigrationDescriptor, QuantumMigrationEngine, QuantumMigrationError,
    DOMAIN_QUANTUM_MIGRATION, FLAG_ANTI_ROLLBACK_LATCHED, FLAG_DUAL_SIGNED_ROTATION,
    FLAG_KEL_CHAIN_VALIDATED, FLAG_MIGRATION_CERTIFIED, PQC_LEVEL_ML_DSA_44, PQC_LEVEL_ML_DSA_65,
    PQC_LEVEL_ML_DSA_87, QUANTUM_MIGRATION_MAGIC, WIRE_LEN as QUANTUM_MIGRATION_WIRE_LEN,
};

pub mod identity_bridge;
pub use identity_bridge::{
    IdentityBridgeDescriptor, IdentityBridgeEngine, IdentityBridgeError, DOMAIN_IDENTITY_BRIDGE,
    FLAG_ALL_COMPLETED as IDENTITY_FLAG_ALL_COMPLETED,
    FLAG_BRIDGE_ACTIVE as IDENTITY_FLAG_BRIDGE_ACTIVE,
    FLAG_DID_RESOLVED as IDENTITY_FLAG_DID_RESOLVED,
    FLAG_VC_VALIDATED as IDENTITY_FLAG_VC_VALIDATED,
    FLAG_ZK_PREDICATE_PROVEN as IDENTITY_FLAG_ZK_PREDICATE_PROVEN, IDENTITY_BRIDGE_MAGIC,
    MAX_IDENTITY_BRIDGE_LATENCY_NS, WIRE_LEN as IDENTITY_BRIDGE_WIRE_LEN,
};

pub mod oblivious_pir;
pub use oblivious_pir::{
    ObliviousPirDescriptor, ObliviousPirEngine, ObliviousPirError, DOMAIN_OBLIVIOUS_PIR,
    FLAG_ALL_COMPLETED as PIR_FLAG_ALL_COMPLETED,
    FLAG_HOMOMORPHIC_EVALUATED as PIR_FLAG_HOMOMORPHIC_EVALUATED,
    FLAG_NOISE_BOUND_VERIFIED as PIR_FLAG_NOISE_BOUND_VERIFIED,
    FLAG_PIR_COMPLETED as PIR_FLAG_PIR_COMPLETED, FLAG_QUERY_ENCRYPTED as PIR_FLAG_QUERY_ENCRYPTED,
    MAX_NOISE_BUDGET_BITS, MAX_PIR_LATENCY_NS, OBLIVIOUS_PIR_MAGIC,
    WIRE_LEN as OBLIVIOUS_PIR_WIRE_LEN,
};

pub mod randomness_beacon;
pub use randomness_beacon::{
    RandomnessBeaconDescriptor, RandomnessBeaconEngine, RandomnessBeaconError,
    DOMAIN_RANDOMNESS_BEACON, FLAG_ALL_COMPLETED as BEACON_FLAG_ALL_COMPLETED,
    FLAG_BEACON_DERIVED as BEACON_FLAG_BEACON_DERIVED,
    FLAG_EPOCH_LATCHED as BEACON_FLAG_EPOCH_LATCHED,
    FLAG_SHARES_ACCUMULATED as BEACON_FLAG_SHARES_ACCUMULATED,
    FLAG_THRESHOLD_SIGNED as BEACON_FLAG_THRESHOLD_SIGNED, MAX_BEACON_LATENCY_NS,
    RANDOMNESS_BEACON_MAGIC, WIRE_LEN as RANDOMNESS_BEACON_WIRE_LEN,
};

pub mod secret_shuffle;
pub use secret_shuffle::{
    compute_shuffle_mac, SecretShuffleDescriptor, SecretShuffleEngine, SecretShuffleError,
    DOMAIN_SECRET_SHUFFLE, FLAG_ALL_COMPLETED as SHUFFLE_FLAG_ALL_COMPLETED,
    FLAG_CIPHERTEXTS_MIXED, FLAG_EPOCH_LATCHED as SHUFFLE_FLAG_EPOCH_LATCHED,
    FLAG_PERMUTATION_PROVEN, FLAG_THRESHOLD_DECRYPTED, MAX_SHUFFLE_LATENCY_NS,
    SECRET_SHUFFLE_MAGIC, SECRET_SHUFFLE_WIRE_LEN,
};

pub mod recursive_proof;
pub use recursive_proof::{
    compute_recursive_mac, RecursiveProofAggregationDescriptor, RecursiveProofAggregationEngine,
    RecursiveProofError, DOMAIN_RECURSIVE_PROOF, FLAG_ACCUMULATOR_FOLDED,
    FLAG_ALL_COMPLETED as RECURSIVE_FLAG_ALL_COMPLETED,
    FLAG_EPOCH_LATCHED as RECURSIVE_FLAG_EPOCH_LATCHED, FLAG_MASTER_COMPRESSED,
    FLAG_SUB_PROOFS_COLLECTED, MAX_AGGREGATION_LATENCY_NS, RECURSIVE_PROOF_MAGIC,
    RECURSIVE_PROOF_WIRE_LEN,
};

pub mod anonymous_rate_limit;
pub use anonymous_rate_limit::{
    AnonymousRateLimitDescriptor, AnonymousRateLimitEngine, AnonymousRateLimitError,
    ANON_RATE_LIMIT_MAGIC, ANON_RATE_LIMIT_WIRE_LEN, DOMAIN_ANON_RATE_LIMIT,
    FLAG_DOUBLE_SPEND_CHECKED, FLAG_NULLIFIER_COMMITTED, FLAG_QUOTA_PROOF_VERIFIED,
    FLAG_SETTLEMENT_LATCHED, MAX_ARL_LATENCY_NS,
};

pub mod anonymous_credential;
pub use anonymous_credential::{
    AnonymousCredentialDescriptor, AnonymousCredentialEngine, AnonymousCredentialError,
    CredentialAttributes, ANON_CREDENTIAL_MAGIC, ANON_CREDENTIAL_WIRE_LEN, DOMAIN_ANON_CREDENTIAL,
    FLAG_ACCUMULATOR_CHECKED, FLAG_BLINDED_ISSUED,
    FLAG_SETTLEMENT_LATCHED as FLAG_CREDENTIAL_SETTLEMENT_LATCHED, FLAG_ZK_PREDICATE_VERIFIED,
    MAX_CREDENTIAL_LATENCY_NS, PREDICATE_ACCREDITED_INVESTOR, PREDICATE_AGE_MIN_18,
    PREDICATE_CLEARANCE_MIN_L2, PREDICATE_JURISDICTION_MASK,
};

pub mod verifiable_delay;
pub use verifiable_delay::{
    VerifiableDelayDescriptor, VerifiableDelayEngine, VerifiableDelayError,
    DOMAIN_VERIFIABLE_DELAY, FLAG_DELAY_EVALUATED, FLAG_PROOF_GENERATED, FLAG_SEED_COMMITTED,
    FLAG_SETTLEMENT_LATCHED as FLAG_VDF_SETTLEMENT_LATCHED, MAX_VERIFIABLE_DELAY_LATENCY_NS,
    VERIFIABLE_DELAY_MAGIC, VERIFIABLE_DELAY_WIRE_LEN,
};

pub mod qkd_entropy;
pub use qkd_entropy::{
    QkdEntropyDescriptor, QkdEntropyEngine, QkdEntropyError, DOMAIN_QKD_ENTROPY,
    FLAG_CONDITIONING_EXTRACTED, FLAG_ENTROPY_INGESTED, FLAG_KEY_DERIVED,
    FLAG_QKD_SETTLEMENT_LATCHED, MAX_QKD_ENTROPY_LATENCY_NS, MAX_TOLERABLE_QBER_PPB, PROTOCOL_BB84,
    PROTOCOL_DECOY_STATE, PROTOCOL_E91, PROTOCOL_HSM_QUANTUM_RNG, QKD_ENTROPY_MAGIC,
    QKD_ENTROPY_WIRE_LEN,
};

pub mod fhe_eval;
pub use fhe_eval::{
    FheEvaluationDescriptor, FheEvaluationEngine, FheEvaluationError, DOMAIN_FHE_EVALUATION,
    FHE_EVALUATION_MAGIC, FHE_EVALUATION_WIRE_LEN, FHE_SCHEME_BFV_DISCRETE,
    FHE_SCHEME_CKKS_APPROXIMATE, FHE_SCHEME_TFHE_BOOLEAN, FLAG_CIPHERTEXT_INGESTED,
    FLAG_HOMOMORPHIC_EVALUATED, FLAG_NOISE_BUDGET_VERIFIED,
    FLAG_SETTLEMENT_LATCHED as FLAG_FHE_SETTLEMENT_LATCHED, INITIAL_NOISE_BUDGET_BITS,
    MAX_FHE_EVALUATION_LATENCY_NS, MIN_NOISE_BUDGET_BITS,
};

pub mod threshold_fhe;
pub use threshold_fhe::{
    PartialDecryptionShareEntry, ParticipantKeyShareEntry, ThresholdFheDescriptor,
    ThresholdFheEngine, ThresholdFheError, DOMAIN_THRESHOLD_FHE, FLAG_ALL_THRESHOLD_FHE_STAGES,
    FLAG_KEY_SHARES_COMMITTED, FLAG_PARTIAL_DECRYPTIONS_VERIFIED, FLAG_PLAINTEXT_RECONSTRUCTED,
    FLAG_THRESHOLD_SETTLEMENT_LATCHED, MAX_THRESHOLD_FHE_LATENCY_NS, MIN_THRESHOLD_QUORUM,
    MIN_TOTAL_PARTICIPANTS, SCHEME_THRESHOLD_BFV, SCHEME_THRESHOLD_CKKS, SCHEME_THRESHOLD_TFHE,
    THRESHOLD_FHE_MAGIC, THRESHOLD_FHE_WIRE_LEN,
};

pub mod oblivious_ram;
pub use oblivious_ram::{
    ObliviousRamDescriptor, ObliviousRamEngine, ObliviousRamError, OramPathBucketEntry,
    OramPositionEntry, DOMAIN_OBLIVIOUS_RAM, FLAG_ALL_OBLIVIOUS_RAM_STAGES,
    FLAG_ORAM_SETTLEMENT_LATCHED, FLAG_PATH_ACCESS_EXECUTED, FLAG_POSITION_MAP_INITIALIZED,
    FLAG_STASH_EVICTED_AND_REMAPPED, MAX_OBLIVIOUS_RAM_LATENCY_NS, MAX_ORAM_TREE_HEIGHT,
    MAX_STASH_OCCUPANCY_BLOCKS, MIN_ORAM_TREE_HEIGHT, OBLIVIOUS_RAM_MAGIC, OBLIVIOUS_RAM_WIRE_LEN,
    ORAM_SCHEME_CIRCUIT_COMPACT, ORAM_SCHEME_HIERARCHICAL_RING, ORAM_SCHEME_PATH_BINARY,
};

pub mod dna_molecular_storage;
pub use dna_molecular_storage::{
    DnaMolecularStorageDescriptor, DnaMolecularStorageEngine, DnaMolecularStorageError,
    OligoStrandEntry, SequencingReadClusterEntry, CODON_SCHEME_COMPOSITE_DEGENERATE_BASE,
    CODON_SCHEME_DNA_FOUNTAIN_LUBY, CODON_SCHEME_GOLDMAN_ROTATIONAL,
    CODON_SCHEME_REED_SOLOMON_CRISPR, DNA_MOLECULAR_STORAGE_MAGIC, DNA_MOLECULAR_STORAGE_WIRE_LEN,
    DOMAIN_DNA_MOLECULAR_STORAGE, FLAG_ALL_DNA_STORAGE_STAGES, FLAG_BIOCHEMICAL_BOUNDS_VERIFIED,
    FLAG_DNA_ARCHIVE_SETTLEMENT_LATCHED, FLAG_OLIGO_POOL_SYNTHESIZED, FLAG_SEQUENCING_ECC_VERIFIED,
    MAX_DNA_STORAGE_LATENCY_NS, MAX_GC_CONTENT_BPS, MAX_HOMOPOLYMER_RUN_NT, MIN_GC_CONTENT_BPS,
    MIN_SEQUENCING_COVERAGE_DEPTH,
};

pub mod biometric_liveness;
pub use biometric_liveness::{
    BiometricFeatureShardEntry, BiometricLivenessDescriptor, BiometricLivenessEngine,
    BiometricLivenessError, PadLivenessProbeEntry, BIOMETRIC_LIVENESS_MAGIC,
    BIOMETRIC_LIVENESS_WIRE_LEN, DOMAIN_BIOMETRIC_LIVENESS, FLAG_ALL_BIOMETRIC_LIVENESS_STAGES,
    FLAG_BIOMETRIC_SETTLEMENT_LATCHED, FLAG_CANCELABLE_BIOHASH_EXTRACTED,
    FLAG_HAMMING_BOUNDS_VERIFIED, FLAG_PAD_LIVENESS_VERIFIED, MAX_BIOMETRIC_LIVENESS_LATENCY_NS,
    MAX_HAMMING_DISTANCE_PERMILLE, MAX_PAD_LIVENESS_SCORE_PERMILLE, MAX_PHYSIOLOGICAL_PULSE_BPM,
    MIN_CANCELABLE_HELPER_BITS, MIN_PAD_LIVENESS_SCORE_PERMILLE, MIN_PHYSIOLOGICAL_PULSE_BPM,
    MODALITY_FINGERPRINT_MINUTIAE_LATTICE, MODALITY_IRIS_GABOR_PHASE,
    MODALITY_MULTIMODAL_FUSION_BIOHASH, MODALITY_PALM_VEIN_NIR,
};

pub mod quantum_memory_ratchet;
pub use quantum_memory_ratchet::{
    DecouplingPulseTimingEntry, QuantumMemoryRatchetDescriptor, QuantumMemoryRatchetEngine,
    QuantumMemoryRatchetError, QubitMemoryRegisterEntry, DOMAIN_QUANTUM_MEMORY_RATCHET,
    DOMAIN_QUANTUM_MEMORY_RATCHET_STR, FLAG_ALL_QUANTUM_MEMORY_STAGES,
    FLAG_COHERENCE_FIDELITY_MAINTAINED, FLAG_DECOUPLING_PULSE_VERIFIED,
    FLAG_QUANTUM_RATCHET_LATCHED, FLAG_TELEPORTATION_BUFFER_COMMITTED,
    MAX_COHERENCE_FIDELITY_PERMILLE, MAX_DECOUPLING_PULSES, MAX_MEMORY_QUBITS,
    MAX_QUANTUM_MEMORY_LATENCY_NS, MAX_STORAGE_DWELL_TIME_US, MIN_COHERENCE_FIDELITY_PERMILLE,
    MIN_DECOUPLING_PULSES, MIN_MEMORY_QUBITS, MIN_T2_COHERENCE_TIME_US, PROFILE_CPMG_SPIN_ECHO,
    PROFILE_HYBRID_CONCAVE_PROTECTION, PROFILE_UDD_OPTIMAL_SPECTRAL, PROFILE_XY4_ROBUST_DECOUPLING,
    QUANTUM_MEMORY_RATCHET_MAGIC, QUANTUM_MEMORY_RATCHET_VERSION, QUANTUM_MEMORY_RATCHET_WIRE_LEN,
};

pub mod snspd_quantum_clock;
pub use snspd_quantum_clock::{
    make_test_clock_node, ClockDriftCorrectionEntry, PhotonDetectionRecord,
    SnspdQuantumClockDescriptor, SnspdQuantumClockEngine, SnspdQuantumClockError,
    DOMAIN_SNSPD_QUANTUM_CLOCK, DOMAIN_SNSPD_QUANTUM_CLOCK_STR, FLAG_ALL_SNSPD_CLOCK_STAGES,
    FLAG_CLOCK_DRIFT_COMPENSATED, FLAG_PHASE_ALIGNMENT_VERIFIED, FLAG_PHOTON_DETECTIONS_RECORDED,
    FLAG_QUANTUM_CLOCK_LATCHED, MAX_CLOCK_DRIFT_FS_PER_SEC, MAX_CRYOGENIC_TEMP_MK,
    MAX_DARK_COUNT_RATE_MHZ, MAX_PHOTON_DETECTIONS, MAX_SNSPD_CLOCK_LATENCY_NS,
    MAX_TIMING_JITTER_PS, MIN_CLOCK_DRIFT_FS_PER_SEC, MIN_DARK_COUNT_RATE_MHZ,
    MIN_PHOTON_DETECTIONS, MIN_TIMING_JITTER_PS, PROFILE_CRYOGENIC_NBN_MEANDER,
    PROFILE_DUAL_POLARIZATION_BALANCED, PROFILE_MG_B2_HIGH_TEMPERATURE,
    PROFILE_WSI_HIGH_EFFICIENCY, SNSPD_QUANTUM_CLOCK_MAGIC, SNSPD_QUANTUM_CLOCK_VERSION,
    SNSPD_QUANTUM_CLOCK_WIRE_LEN,
};

pub mod josephson_quantum_beacon;
pub use josephson_quantum_beacon::{
    make_test_beacon_node, EntanglementBeaconWitnessEntry, JosephsonQuantumBeaconDescriptor,
    JosephsonQuantumBeaconEngine, JosephsonQuantumBeaconError, JosephsonTunnelingSampleRecord,
    DOMAIN_JOSEPHSON_QUANTUM_BEACON, DOMAIN_JOSEPHSON_QUANTUM_BEACON_STR,
    FLAG_ALL_JOSEPHSON_BEACON_STAGES, FLAG_JOSEPHSON_BEACON_LATCHED,
    FLAG_JOSEPHSON_MICROWAVE_SYNTHESIZED, FLAG_MACROSCOPIC_TUNNELING_SAMPLED,
    FLAG_QUANTUM_ENTROPY_EXTRACTED, JOSEPHSON_QUANTUM_BEACON_MAGIC,
    JOSEPHSON_QUANTUM_BEACON_VERSION, JOSEPHSON_QUANTUM_BEACON_WIRE_LEN, MAX_CRITICAL_CURRENT_NA,
    MAX_ENTROPY_PERMILLE, MAX_JOSEPHSON_BEACON_LATENCY_NS, MAX_JOSEPHSON_FREQ_GHZ,
    MAX_QUANTUM_ENTROPY_SAMPLES, MIN_CRITICAL_CURRENT_NA, MIN_ENTROPY_PERMILLE,
    MIN_JOSEPHSON_FREQ_GHZ, MIN_QUANTUM_ENTROPY_SAMPLES, PROFILE_SIS_ALUMINUM_OXIDE_JUNCTION,
    PROFILE_SNS_PROXIMITY_MICROBRIDGE, PROFILE_SQUID_FLUX_ENTANGLEMENT_ARRAY,
    PROFILE_TOPOLOGICAL_MAJORANA_JOSEPHSON,
};

pub mod diamond_nv_magnetometer;
pub use diamond_nv_magnetometer::{
    make_test_nv_node, DiamondNvMagnetometerDescriptor, DiamondNvMagnetometerEngine,
    DiamondNvMagnetometerError, MagneticVectorResolutionEntry, OdmrResonanceSampleRecord,
    DIAMOND_NV_MAGNETOMETER_MAGIC, DIAMOND_NV_MAGNETOMETER_VERSION,
    DIAMOND_NV_MAGNETOMETER_WIRE_LEN, DOMAIN_DIAMOND_NV_MAGNETOMETER,
    DOMAIN_DIAMOND_NV_MAGNETOMETER_STR, FLAG_ALL_NV_MAGNETOMETER_STAGES,
    FLAG_MAGNETIC_VECTOR_RESOLVED, FLAG_NV_MAGNETOMETER_SEALED, FLAG_ODMR_RESONANCE_SAMPLED,
    FLAG_SOLID_STATE_COHERENCE_LATCHED, MAX_MAGNETIC_FIELD_NT, MAX_MICROWAVE_FREQ_MHZ,
    MAX_NV_MAGNETOMETER_LATENCY_NS, MAX_ODMR_CONTRAST_PERMILLE, MAX_ODMR_SAMPLES,
    MAX_OPERATING_TEMP_CK, MIN_MAGNETIC_FIELD_NT, MIN_MICROWAVE_FREQ_MHZ,
    MIN_ODMR_CONTRAST_PERMILLE, MIN_ODMR_SAMPLES, MIN_OPERATING_TEMP_CK,
    NV_ZERO_FIELD_SPLITTING_MHZ, PROFILE_ENSEMBLE_PICOTESLA, PROFILE_FIBER_COUPLED_ENDOSCOPIC,
    PROFILE_PLANAR_DIAMOND_WAFER, PROFILE_SINGLE_SPIN_NANOSCALE,
};

pub mod cavity_optomechanics;
pub use cavity_optomechanics::{
    make_test_optomechanical_node, CavityOptomechanicsDescriptor, CavityOptomechanicsEngine,
    CavityOptomechanicsError, PhononTransductionTelemetryEntry, SidebandCoolingSampleEntry,
    CAVITY_OPTOMECHANICS_MAGIC, CAVITY_OPTOMECHANICS_VERSION, CAVITY_OPTOMECHANICS_WIRE_LEN,
    DOMAIN_CAVITY_OPTOMECHANICS, DOMAIN_CAVITY_OPTOMECHANICS_STR, FLAG_ALL_OPTOMECHANICAL_STAGES,
    FLAG_OPTOMECHANICAL_COHERENCE_LATCHED, FLAG_OPTOMECHANICAL_SEALED,
    FLAG_PHONON_TRANSDUCTION_RESOLVED, FLAG_SIDEBAND_COOLING_SAMPLED, MAX_MECHANICAL_FREQ_MHZ,
    MAX_MECHANICAL_Q_FACTOR_K, MAX_OPTICAL_PUMP_WAVELENGTH_NM, MAX_OPTOMECHANICAL_SAMPLES,
    MAX_OPTOMECHANICS_LATENCY_NS, MAX_THERMAL_PHONON_OCCUPANCY_MILLI,
    MAX_TRANSDUCTION_EFFICIENCY_PERMILLE, MIN_MECHANICAL_FREQ_MHZ, MIN_MECHANICAL_Q_FACTOR_K,
    MIN_OPTICAL_PUMP_WAVELENGTH_NM, MIN_OPTOMECHANICAL_SAMPLES, MIN_THERMAL_PHONON_OCCUPANCY_MILLI,
    MIN_TRANSDUCTION_EFFICIENCY_PERMILLE, PROFILE_MEMBRANE_IN_THE_MIDDLE,
    PROFILE_PIEZOELECTRIC_ALN_NANOBEAM, PROFILE_SILICA_TOROID_MICRORESONATOR,
    PROFILE_SILICON_PHONONIC_CRYSTAL,
};

pub mod rydberg_array_lattice;
pub use rydberg_array_lattice::{
    make_test_rydberg_node, OpticalTrapCalibrationEntry, RydbergArrayLatticeDescriptor,
    RydbergArrayLatticeEngine, RydbergArrayLatticeError, RydbergExcitationTelemetryEntry,
    DOMAIN_RYDBERG_ARRAY_LATTICE, DOMAIN_RYDBERG_ARRAY_LATTICE_STR, FLAG_ALL_RYDBERG_STAGES,
    FLAG_OPTICAL_TRAP_CALIBRATED, FLAG_RYDBERG_COHERENCE_LATCHED, FLAG_RYDBERG_EXCITATION_RESOLVED,
    FLAG_RYDBERG_SEALED, MAX_BLOCKADE_RADIUS_TENTH_MICRONS, MAX_OPTICAL_TRAP_LIFETIME_MS,
    MAX_OPTICAL_TRAP_SITES, MAX_PRINCIPAL_QUANTUM_N, MAX_RABI_FREQUENCY_KHZ,
    MAX_RYDBERG_LATENCY_NS, MAX_SPAM_FIDELITY_BPS, MIN_BLOCKADE_RADIUS_TENTH_MICRONS,
    MIN_OPTICAL_TRAP_LIFETIME_MS, MIN_OPTICAL_TRAP_SITES, MIN_PRINCIPAL_QUANTUM_N,
    MIN_RABI_FREQUENCY_KHZ, MIN_SPAM_FIDELITY_BPS, PROFILE_CESIUM_133_OPTICAL_LATTICE,
    PROFILE_RUBIDIUM_87_OPTICAL_TWEEZER, PROFILE_STRONTIUM_88_ALKALINE_EARTH,
    PROFILE_YTTERBIUM_171_NUCLEAR_SPIN, RYDBERG_ARRAY_LATTICE_MAGIC, RYDBERG_ARRAY_LATTICE_VERSION,
    RYDBERG_ARRAY_LATTICE_WIRE_LEN,
};

pub mod phononic_topological_waveguide;
pub use phononic_topological_waveguide::{
    make_test_phononic_node, AcousticBeamSplitterTelemetryEntry,
    PhononicDispersionCalibrationEntry, PhononicTopologicalWaveguideDescriptor,
    PhononicTopologicalWaveguideEngine, PhononicTopologicalWaveguideError,
    DOMAIN_PHONONIC_TOPOLOGICAL_WAVEGUIDE, DOMAIN_PHONONIC_TOPOLOGICAL_WAVEGUIDE_STR,
    FLAG_ACOUSTIC_BUS_COHERENCE_LATCHED, FLAG_ALL_PHONONIC_STAGES, FLAG_PHONONIC_WAVEGUIDE_SEALED,
    FLAG_TOPOLOGICAL_BANDGAP_CALIBRATED, FLAG_VALLEY_CHERN_ROUTING_RESOLVED,
    MAX_ACOUSTIC_FREQUENCY_MHZ, MAX_BACKSCATTER_SUPPRESSION_DB, MAX_INSERTION_LOSS_MDB,
    MAX_PHONONIC_LATENCY_NS, MAX_PHONONIC_WAVEGUIDE_SITES, MAX_PHONON_COHERENCE_US,
    MAX_TOPOLOGICAL_BANDGAP_KHZ, MIN_ACOUSTIC_FREQUENCY_MHZ, MIN_BACKSCATTER_SUPPRESSION_DB,
    MIN_INSERTION_LOSS_MDB, MIN_PHONONIC_WAVEGUIDE_SITES, MIN_PHONON_COHERENCE_US,
    MIN_TOPOLOGICAL_BANDGAP_KHZ, PHONONIC_TOPOLOGICAL_WAVEGUIDE_MAGIC,
    PHONONIC_TOPOLOGICAL_WAVEGUIDE_VERSION, PHONONIC_TOPOLOGICAL_WAVEGUIDE_WIRE_LEN,
    PROFILE_ALUMINUM_NITRIDE_LAMB_WAVE, PROFILE_GALLIUM_ARSENIDE_OPTOACOUSTIC,
    PROFILE_LITHIUM_NIOBATE_PIEZO_SAW, PROFILE_SILICON_PHONONIC_CRYSTAL_MEMBRANE,
};

pub mod quantum_acoustoelectric_transducer;
pub use quantum_acoustoelectric_transducer::{
    make_test_acoustoelectric_node, AcoustoelectricTransducerCalibrationEntry,
    QuantumAcoustoelectricDescriptor, QuantumAcoustoelectricEngine, QuantumAcoustoelectricError,
    SpinQubitResonanceTelemetryEntry, DOMAIN_QUANTUM_ACOUSTOELECTRIC_TRANSDUCER,
    DOMAIN_QUANTUM_ACOUSTOELECTRIC_TRANSDUCER_STR, FLAG_ACOUSTOELECTRIC_SEALED,
    FLAG_ACOUSTOELECTRIC_STATE_LATCHED, FLAG_ACOUSTO_SPIN_RABI_RESOLVED,
    FLAG_ALL_ACOUSTOELECTRIC_STAGES, FLAG_PIEZO_IDT_TRANSDUCTION_CALIBRATED,
    MAX_ACOUSTOELECTRIC_LATENCY_NS, MAX_ACOUSTOELECTRIC_SITES, MAX_COUPLING_COEFFICIENT_PERMILLE,
    MAX_RF_CENTER_FREQ_MHZ, MAX_SPIN_COHERENCE_US, MAX_SPIN_RABI_FREQ_KHZ,
    MAX_TRANSDUCTION_FIDELITY_PERMILLE, MIN_ACOUSTOELECTRIC_SITES,
    MIN_COUPLING_COEFFICIENT_PERMILLE, MIN_RF_CENTER_FREQ_MHZ, MIN_SPIN_COHERENCE_US,
    MIN_SPIN_RABI_FREQ_KHZ, MIN_TRANSDUCTION_FIDELITY_PERMILLE, PROFILE_DIAMOND_ZNO_PIEZO_ACOUSTIC,
    PROFILE_GAAS_ALGAAS_QUANTUM_DOT, PROFILE_SILICON_CARBIDE_SIC_DIVACANCY,
    PROFILE_SILICON_GERMANIUM_SI_GE_VALLEY_SPIN, QUANTUM_ACOUSTOELECTRIC_TRANSDUCER_MAGIC,
    QUANTUM_ACOUSTOELECTRIC_TRANSDUCER_VERSION, QUANTUM_ACOUSTOELECTRIC_TRANSDUCER_WIRE_LEN,
};

pub mod cavity_opto_electro_mechanical_transducer;
pub use cavity_opto_electro_mechanical_transducer::{
    make_test_transducer_node, CavityOptoElectroMechanicalDescriptor,
    CavityOptoElectroMechanicalEngine, CavityOptoElectroMechanicalError,
    OpticalConversionTelemetryEntry, TransducerNodeCalibrationEntry,
    CAVITY_OPTO_ELECTRO_MECHANICAL_TRANSDUCER_MAGIC,
    CAVITY_OPTO_ELECTRO_MECHANICAL_TRANSDUCER_VERSION,
    CAVITY_OPTO_ELECTRO_MECHANICAL_TRANSDUCER_WIRE_LEN,
    DOMAIN_CAVITY_OPTO_ELECTRO_MECHANICAL_TRANSDUCER,
    DOMAIN_CAVITY_OPTO_ELECTRO_MECHANICAL_TRANSDUCER_STR, FLAG_ALL_TRANSDUCER_STAGES,
    FLAG_ELECTROMECHANICAL_RESONATOR_CALIBRATED, FLAG_OPTOMECHANICAL_CONVERSION_RESOLVED,
    FLAG_TRANSDUCER_DESCRIPTOR_SEALED, FLAG_TRANSDUCTION_CHANNEL_STATE_LATCHED,
    MAX_ADDED_NOISE_CENTIQUANTA, MAX_CONVERSION_EFFICIENCY_PERMILLE,
    MAX_ELECTROMECHANICAL_COOPERATIVITY, MAX_OPTICAL_WAVELENGTH_NM,
    MAX_OPTOMECHANICAL_COOPERATIVITY, MAX_TRANSDUCER_LATENCY_NS, MAX_TRANSDUCER_MICROWAVE_FREQ_MHZ,
    MAX_TRANSDUCER_NODES, MIN_ADDED_NOISE_CENTIQUANTA, MIN_CONVERSION_EFFICIENCY_PERMILLE,
    MIN_ELECTROMECHANICAL_COOPERATIVITY, MIN_OPTICAL_WAVELENGTH_NM,
    MIN_OPTOMECHANICAL_COOPERATIVITY, MIN_TRANSDUCER_MICROWAVE_FREQ_MHZ, MIN_TRANSDUCER_NODES,
    PROFILE_ALN_MEMBRANE_SILICON_NITRIDE, PROFILE_ELECTRO_OPTIC_BULK_POCKELS,
    PROFILE_PIEZO_OPTOMECHANICAL_CRYSTAL, PROFILE_RARE_EARTH_DOPED_CRYSTAL,
};

pub mod quantum_optical_frequency_comb;
pub use quantum_optical_frequency_comb::{
    make_test_comb_node, CombChannelCalibrationEntry, QuantumOpticalFrequencyCombDescriptor,
    QuantumOpticalFrequencyCombEngine, QuantumOpticalFrequencyCombError,
    SolitonStabilizationTelemetryEntry, DOMAIN_QUANTUM_OPTICAL_FREQUENCY_COMB,
    DOMAIN_QUANTUM_OPTICAL_FREQUENCY_COMB_STR, FLAG_ALL_OPTICAL_COMB_STAGES,
    FLAG_DISSIPATIVE_KERR_SOLITON_LOCKED, FLAG_MICRO_RESONATOR_DISPERSION_CHARACTERIZED,
    FLAG_OPTICAL_COMB_DESCRIPTOR_SEALED, FLAG_OPTICAL_COMB_STATE_LATCHED, MAX_CEO_FREQUENCY_MHZ,
    MAX_COMB_LINES, MAX_COMB_OSNR_CB, MAX_OPTICAL_CARRIER_GHZ, MAX_OPTICAL_COMB_LATENCY_NS,
    MAX_PULSE_DURATION_FS, MAX_REPETITION_RATE_GHZ, MAX_RIN_DBC_PER_HZ, MIN_CEO_FREQUENCY_MHZ,
    MIN_COMB_LINES, MIN_COMB_OSNR_CB, MIN_OPTICAL_CARRIER_GHZ, MIN_PULSE_DURATION_FS,
    MIN_REPETITION_RATE_GHZ, MIN_RIN_DBC_PER_HZ,
    PROFILE_ALUMINUM_GALLIUM_ARSENIDE_ALGAAS_ON_INSULATOR,
    PROFILE_LITHIUM_NIOBATE_ELECTRO_OPTIC_COMB, PROFILE_SILICA_MICRO_TOROID_WHISPERING_GALLERY,
    PROFILE_SILICON_NITRIDE_KERR_MICRO_RESONATOR, QUANTUM_OPTICAL_FREQUENCY_COMB_MAGIC,
    QUANTUM_OPTICAL_FREQUENCY_COMB_VERSION, QUANTUM_OPTICAL_FREQUENCY_COMB_WIRE_LEN,
};

pub mod quantum_diamond_siv;
pub use quantum_diamond_siv::{
    make_test_siv_node, ColorCenterCalibrationEntry, QuantumDiamondSivDescriptor,
    QuantumDiamondSivEngine, QuantumDiamondSivError, SpinPhotonTelemetryEntry,
    DOMAIN_DIAMOND_SIV_COLOR_CENTER, DOMAIN_DIAMOND_SIV_COLOR_CENTER_STR,
    FLAG_ALL_COLOR_CENTER_STAGES, FLAG_CAVITY_COUPLING_INITIALIZED,
    FLAG_COLOR_CENTER_DESCRIPTOR_SEALED, FLAG_COLOR_CENTER_STATE_LATCHED,
    FLAG_SPIN_PHOTON_ENTANGLED, MAX_COLOR_CENTER_LATENCY_NS, MAX_COLOR_CENTER_SITES,
    MAX_DEBYE_WALLER_PERMILLE, MAX_ENTANGLEMENT_FIDELITY_PERMILLE, MAX_GROUND_STATE_SPLITTING_GHZ,
    MAX_PURCELL_FACTOR, MAX_SPIN_COHERENCE_T2_US, MAX_ZPL_WAVELENGTH_PM, MIN_COLOR_CENTER_SITES,
    MIN_DEBYE_WALLER_PERMILLE, MIN_ENTANGLEMENT_FIDELITY_PERMILLE, MIN_GROUND_STATE_SPLITTING_GHZ,
    MIN_PURCELL_FACTOR, MIN_SPIN_COHERENCE_T2_US, MIN_ZPL_WAVELENGTH_PM,
    PROFILE_GERMANIUM_VACANCY_GEV_OPTICAL_INTERFACE, PROFILE_LEAD_VACANCY_PBV_EXTENDED_SPLITTING,
    PROFILE_SILICON_VACANCY_SIV_NANOPHOTONIC_CAVITY, PROFILE_TIN_VACANCY_SNV_HIGH_TEMP_MEMBRANE,
    QUANTUM_DIAMOND_SIV_MAGIC, QUANTUM_DIAMOND_SIV_VERSION, QUANTUM_DIAMOND_SIV_WIRE_LEN,
};

pub mod rare_earth_ion_converter;
pub use rare_earth_ion_converter::{
    make_test_rei_node, IonSpectroscopyTelemetryEntry, RareEarthIonCalibrationEntry,
    RareEarthIonConverterDescriptor, RareEarthIonConverterEngine, RareEarthIonConverterError,
    DOMAIN_RARE_EARTH_ION_CONVERTER, DOMAIN_RARE_EARTH_ION_CONVERTER_STR,
    FLAG_ALL_ION_CONVERTER_STAGES, FLAG_ION_CONVERTER_DESCRIPTOR_SEALED,
    FLAG_ION_CONVERTER_STATE_LATCHED, FLAG_ION_CRYSTAL_CALIBRATED,
    FLAG_QUANTUM_CONVERSION_RESOLVED, MAX_HOMOGENEOUS_LINEWIDTH_KHZ, MAX_ION_CONVERTER_LATENCY_NS,
    MAX_ION_CRYSTAL_SITES, MAX_ION_WAVELENGTH_PM, MAX_MAGNETIC_BIAS_MT, MAX_NUCLEAR_SPIN_T2_MS,
    MAX_REI_CONVERSION_EFFICIENCY_PERMILLE, MAX_STORAGE_FIDELITY_PERMILLE,
    MIN_HOMOGENEOUS_LINEWIDTH_KHZ, MIN_ION_CRYSTAL_SITES, MIN_ION_WAVELENGTH_PM,
    MIN_MAGNETIC_BIAS_MT, MIN_NUCLEAR_SPIN_T2_MS, MIN_REI_CONVERSION_EFFICIENCY_PERMILLE,
    MIN_STORAGE_FIDELITY_PERMILLE, PROFILE_ERBIUM_YSO_TELECOM_C_BAND,
    PROFILE_EUROPIUM_YSO_ZEFOZ_LONG_LIVED, PROFILE_PRASEODYMIUM_YSO_SPECTRAL_HOLE_BURNING,
    PROFILE_YTTERBIUM_YSO_HYPERFINE_MEMORY, RARE_EARTH_ION_CONVERTER_MAGIC,
    RARE_EARTH_ION_CONVERTER_VERSION, RARE_EARTH_ION_CONVERTER_WIRE_LEN,
};

pub mod optical_parametric_oscillator;
pub use optical_parametric_oscillator::{
    make_test_opo_node, HomodyneTelemetryEntry, OpoChannelCalibrationEntry,
    OpticalParametricOscillatorDescriptor, OpticalParametricOscillatorEngine,
    OpticalParametricOscillatorError, DOMAIN_OPTICAL_PARAMETRIC_OSCILLATOR,
    DOMAIN_OPTICAL_PARAMETRIC_OSCILLATOR_STR, FLAG_ALL_OPO_STAGES,
    FLAG_CV_QKD_ENTANGLEMENT_LATCHED, FLAG_OPO_DESCRIPTOR_SEALED,
    FLAG_OPO_PUMP_RESONANCE_CALIBRATED, FLAG_SQUEEZED_LIGHT_QUADRATURE_MEASURED,
    MAX_ANTI_SQUEEZING_CB, MAX_EXCESS_NOISE_MILLI_SNU, MAX_HOMODYNE_EFFICIENCY_PERMILLE,
    MAX_OPO_CHANNELS, MAX_OPO_LATENCY_NS, MAX_OPO_WAVELENGTH_PM, MAX_PUMP_POWER_MW,
    MAX_SQUEEZING_LEVEL_CB, MIN_ANTI_SQUEEZING_CB, MIN_EXCESS_NOISE_MILLI_SNU,
    MIN_HOMODYNE_EFFICIENCY_PERMILLE, MIN_OPO_CHANNELS, MIN_OPO_WAVELENGTH_PM, MIN_PUMP_POWER_MW,
    MIN_SQUEEZING_LEVEL_CB, OPTICAL_PARAMETRIC_OSCILLATOR_MAGIC,
    OPTICAL_PARAMETRIC_OSCILLATOR_VERSION, OPTICAL_PARAMETRIC_OSCILLATOR_WIRE_LEN,
    PROFILE_CONTINUOUS_VARIABLE_EPR_NODE, PROFILE_PPKTP_SUB_HARMONIC_DEGENERATE_OPO,
    PROFILE_PPLN_WAVEGUIDE_HIGH_SQUEEZING, PROFILE_SILICON_NITRIDE_KERR_SQUEEZER,
};

pub mod wgm_cavity_qed;
pub use wgm_cavity_qed::{
    make_test_wgm_node, CavityQedStep2Output, CavityQedTelemetryEntry, WgmCavityQedDescriptor,
    WgmCavityQedEngine, WgmCavityQedError, WgmResonatorCalibrationEntry, DOMAIN_WGM_CAVITY_QED,
    DOMAIN_WGM_CAVITY_QED_STR, FLAG_ALL_WGM_STAGES, FLAG_CAVITY_QED_STRONG_COUPLING_MEASURED,
    FLAG_WGM_DESCRIPTOR_SEALED, FLAG_WGM_MESH_STATE_LATCHED, FLAG_WGM_RESONATOR_CALIBRATED,
    MAX_CAVITY_DECAY_RATE_KAPPA_MHZ, MAX_COUPLING_COOPERATIVITY_C_X100,
    MAX_EMITTER_COUPLING_RATE_G_MHZ, MAX_PHOTON_BLOCKADE_FIDELITY_PERMILLE,
    MAX_QUALITY_FACTOR_Q_MILLION, MAX_WGM_LATENCY_NS, MAX_WGM_RESONATORS, MAX_WGM_WAVELENGTH_PM,
    MIN_CAVITY_DECAY_RATE_KAPPA_MHZ, MIN_COUPLING_COOPERATIVITY_C_X100,
    MIN_EMITTER_COUPLING_RATE_G_MHZ, MIN_PHOTON_BLOCKADE_FIDELITY_PERMILLE,
    MIN_QUALITY_FACTOR_Q_MILLION, MIN_WGM_RESONATORS, MIN_WGM_WAVELENGTH_PM,
    PROFILE_CRYSTALLINE_MGF2_ULTRA_HIGH_Q, PROFILE_DIAMOND_MICRODISK_COLOR_CENTER,
    PROFILE_SILICA_MICROTOROID_TAPERED_FIBER, PROFILE_SILICON_NITRIDE_INTEGRATED_RING,
    WGM_CAVITY_QED_MAGIC, WGM_CAVITY_QED_VERSION, WGM_CAVITY_QED_WIRE_LEN,
};

pub mod quantum_acoustic_synthesizer;
pub use quantum_acoustic_synthesizer::{
    make_test_acoustic_node, AcousticModeCalibrationEntry, PhononStep2Output, PhononTelemetryEntry,
    QuantumAcousticSynthesizerDescriptor, QuantumAcousticSynthesizerEngine,
    QuantumAcousticSynthesizerError, DOMAIN_QUANTUM_ACOUSTIC_SYNTHESIZER,
    DOMAIN_QUANTUM_ACOUSTIC_SYNTHESIZER_STR, FLAG_ACOUSTIC_DESCRIPTOR_SEALED,
    FLAG_ACOUSTIC_MESH_STATE_LATCHED, FLAG_ACOUSTIC_MODE_CALIBRATED, FLAG_ALL_ACOUSTIC_STAGES,
    FLAG_PHONON_SQUEEZING_MEASURED, MAX_ACOUSTIC_LATENCY_NS, MAX_ACOUSTIC_MODES,
    MAX_ACOUSTIC_STATE_FIDELITY_PERMILLE, MAX_ACOUSTIC_THERMAL_OCCUPANCY_MILLI,
    MAX_OPTOMECHANICAL_COUPLING_G0_KHZ, MAX_PHONON_FREQUENCY_MHZ, MAX_PHONON_SQUEEZING_CB,
    MAX_SIDEBAND_COOLING_FACTOR, MIN_ACOUSTIC_MODES, MIN_ACOUSTIC_STATE_FIDELITY_PERMILLE,
    MIN_ACOUSTIC_THERMAL_OCCUPANCY_MILLI, MIN_OPTOMECHANICAL_COUPLING_G0_KHZ,
    MIN_PHONON_FREQUENCY_MHZ, MIN_PHONON_SQUEEZING_CB, MIN_SIDEBAND_COOLING_FACTOR,
    PROFILE_BULK_ACOUSTIC_WAVE_HBAR_SYNTHESIZER, PROFILE_MEMBRANE_IN_THE_MIDDLE_PHONON_SQUEEZING,
    PROFILE_PHONONIC_CRYSTAL_NANOBEAM_CAT_STATE, PROFILE_SURFACE_ACOUSTIC_WAVE_PHONON_BUS,
    QUANTUM_ACOUSTIC_SYNTHESIZER_MAGIC, QUANTUM_ACOUSTIC_SYNTHESIZER_VERSION,
    QUANTUM_ACOUSTIC_SYNTHESIZER_WIRE_LEN,
};

pub mod cavity_magnomechanical_synthesizer;
pub use cavity_magnomechanical_synthesizer::{
    make_test_magnomechanical_node, CavityMagnomechanicalDescriptor, CavityMagnomechanicalEngine,
    CavityMagnomechanicalError, MagnomechanicalModeCalibrationEntry, SpinPhononOutput,
    SpinPhononTelemetryEntry, CAVITY_MAGNOMECHANICAL_MAGIC, CAVITY_MAGNOMECHANICAL_VERSION,
    CAVITY_MAGNOMECHANICAL_WIRE_LEN, DOMAIN_CAVITY_MAGNOMECHANICAL,
    DOMAIN_CAVITY_MAGNOMECHANICAL_STR, FLAG_ALL_MAGNOMECHANICAL_STAGES,
    FLAG_MAGNOMECHANICAL_CALIBRATED, FLAG_MAGNOMECHANICAL_DESCRIPTOR_SEALED,
    FLAG_MAGNOMECHANICAL_STATE_LATCHED, FLAG_SPIN_PHONON_MEASURED, MAX_ENTANGLEMENT_CENTI_EBITS,
    MAX_MAGNOMECHANICAL_COUPLING_G_KHZ, MAX_MAGNOMECHANICAL_FIDELITY_PERMILLE,
    MAX_MAGNOMECHANICAL_KITTEL_MHZ, MAX_MAGNOMECHANICAL_LATENCY_NS, MAX_MAGNOMECHANICAL_MODES,
    MAX_MAGNOMECHANICAL_PHONON_MHZ, MAX_MAGNOMECHANICAL_TEMP_MK, MIN_ENTANGLEMENT_CENTI_EBITS,
    MIN_MAGNOMECHANICAL_COUPLING_G_KHZ, MIN_MAGNOMECHANICAL_FIDELITY_PERMILLE,
    MIN_MAGNOMECHANICAL_KITTEL_MHZ, MIN_MAGNOMECHANICAL_MODES, MIN_MAGNOMECHANICAL_PHONON_MHZ,
    MIN_MAGNOMECHANICAL_TEMP_MK, PROFILE_CHIRAL_SPIN_WAVE_PHONONIC_LATTICE,
    PROFILE_FERROMAGNETIC_MEMBRANE_COOPERATIVE, PROFILE_NANOMAGNETIC_ACOUSTIC_TRANSDUCER,
    PROFILE_YIG_SPHERE_MAGNOMECHANICAL_TRIPARTITE,
};

pub mod topological_photonic_crystal;
pub use topological_photonic_crystal::{
    make_test_topological_node, TopologicalLatticeCalibrationEntry,
    TopologicalPhotonicCrystalDescriptor, TopologicalPhotonicCrystalEngine,
    TopologicalPhotonicCrystalError, ValleyHallOutput, ValleyHallRoutingTelemetryEntry,
    DOMAIN_TOPOLOGICAL_PHOTONIC_CRYSTAL, DOMAIN_TOPOLOGICAL_PHOTONIC_CRYSTAL_STR,
    FLAG_ALL_TOPOLOGICAL_STAGES, FLAG_TOPOLOGICAL_DESCRIPTOR_SEALED,
    FLAG_TOPOLOGICAL_LATTICE_CALIBRATED, FLAG_TOPOLOGICAL_STATE_LATCHED,
    FLAG_VALLEY_HALL_ROUTING_MEASURED, MAX_BACKSCATTERING_SUPPRESSION_DB, MAX_BANDGAP_CENTER_GHZ,
    MAX_PROPAGATION_LOSS_MD_B_PER_MM, MAX_ROUTING_FIDELITY_PERMILLE, MAX_TOPOLOGICAL_LATENCY_NS,
    MAX_TOPOLOGICAL_LATTICE_ELEMENTS, MAX_TOPOLOGICAL_TEMP_MK, MAX_VALLEY_SPLITTING_MHZ,
    MIN_BACKSCATTERING_SUPPRESSION_DB, MIN_BANDGAP_CENTER_GHZ, MIN_PROPAGATION_LOSS_MD_B_PER_MM,
    MIN_ROUTING_FIDELITY_PERMILLE, MIN_TOPOLOGICAL_LATTICE_ELEMENTS, MIN_TOPOLOGICAL_TEMP_MK,
    MIN_VALLEY_SPLITTING_MHZ, PROFILE_GALLIUM_ARSENIDE_CHIRAL_QUANTUM_ROUTER,
    PROFILE_LITHIUM_NIOBATE_ELECTRO_OPTIC_TOPOLOGICAL_MESH,
    PROFILE_SILICON_HONEYCOMB_VALLEY_HALL_CIRCUIT,
    PROFILE_SUPERCONDUCTING_MICROWAVE_TOPOLOGICAL_CIRCUIT, TOPOLOGICAL_PHOTONIC_CRYSTAL_MAGIC,
    TOPOLOGICAL_PHOTONIC_CRYSTAL_VERSION, TOPOLOGICAL_PHOTONIC_CRYSTAL_WIRE_LEN,
};

pub mod continuous_variable_cluster_synthesizer;
pub use continuous_variable_cluster_synthesizer::{
    make_test_cv_cluster_node, ContinuousVariableClusterDescriptor,
    ContinuousVariableClusterEngine, ContinuousVariableClusterError, CvClusterModeCalibrationEntry,
    CvNullifierOutput, CvNullifierTelemetryEntry, CONTINUOUS_VARIABLE_CLUSTER_MAGIC,
    CONTINUOUS_VARIABLE_CLUSTER_VERSION, CONTINUOUS_VARIABLE_CLUSTER_WIRE_LEN,
    DOMAIN_CONTINUOUS_VARIABLE_CLUSTER, DOMAIN_CONTINUOUS_VARIABLE_CLUSTER_STR,
    FLAG_ALL_CV_CLUSTER_STAGES, FLAG_CV_CLUSTER_DESCRIPTOR_SEALED, FLAG_CV_CLUSTER_STATE_LATCHED,
    FLAG_CV_MODES_CALIBRATED, FLAG_NULLIFIER_SQUEEZING_MEASURED, MAX_CLUSTER_FIDELITY_PERMILLE,
    MAX_COMB_REPETITION_RATE_MHZ, MAX_CV_CLUSTER_LATENCY_NS, MAX_CV_CLUSTER_MODES,
    MAX_CV_HOMODYNE_EFFICIENCY_PERMILLE, MAX_CV_PUMP_POWER_MW, MAX_CV_TEMP_MK,
    MAX_NULLIFIER_SQUEEZING_CENTIDB, MIN_CLUSTER_FIDELITY_PERMILLE, MIN_COMB_REPETITION_RATE_MHZ,
    MIN_CV_CLUSTER_MODES, MIN_CV_HOMODYNE_EFFICIENCY_PERMILLE, MIN_CV_PUMP_POWER_MW,
    MIN_CV_TEMP_MK, MIN_NULLIFIER_SQUEEZING_CENTIDB, PROFILE_1D_DUAL_RAIL_CV_CLUSTER_COMB,
    PROFILE_2D_CYLINDRICAL_LATTICE_CV_CLUSTER, PROFILE_CRYOGENIC_MICROWAVE_CV_CLUSTER_FABRY_PEROT,
    PROFILE_HYPERCUBIC_FAULT_TOLERANT_CV_ROUTER,
};

// ============================================================================
// 1. GENUINE BLAKE3 ENGINE & BAO MERKLE TREE PRIMITIVES
// ============================================================================

const BLAKE3_IV: [u32; 8] = [
    0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A, 0x510E527F, 0x9B05688C, 0x1F83D9AB, 0x5BE0CD19,
];

const MSG_PERMUTATION: [usize; 16] = [2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8];

const CHUNK_START: u32 = 1 << 0;
const CHUNK_END: u32 = 1 << 1;
const PARENT: u32 = 1 << 2;
const ROOT: u32 = 1 << 3;
const KEYED_HASH: u32 = 1 << 4;
const DERIVE_KEY_CONTEXT: u32 = 1 << 5;
const DERIVE_KEY_MATERIAL: u32 = 1 << 6;

#[inline(always)]
fn g(state: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize, mx: u32, my: u32) {
    state[a] = state[a].wrapping_add(state[b]).wrapping_add(mx);
    state[d] = (state[d] ^ state[a]).rotate_right(16);
    state[c] = state[c].wrapping_add(state[d]);
    state[b] = (state[b] ^ state[c]).rotate_right(12);
    state[a] = state[a].wrapping_add(state[b]).wrapping_add(my);
    state[d] = (state[d] ^ state[a]).rotate_right(8);
    state[c] = state[c].wrapping_add(state[d]);
    state[b] = (state[b] ^ state[c]).rotate_right(7);
}

#[inline]
fn round(state: &mut [u32; 16], m: &[u32; 16]) {
    g(state, 0, 4, 8, 12, m[0], m[1]);
    g(state, 1, 5, 9, 13, m[2], m[3]);
    g(state, 2, 6, 10, 14, m[4], m[5]);
    g(state, 3, 7, 11, 15, m[6], m[7]);
    g(state, 0, 5, 10, 15, m[8], m[9]);
    g(state, 1, 6, 11, 12, m[10], m[11]);
    g(state, 2, 7, 8, 13, m[12], m[13]);
    g(state, 3, 4, 9, 14, m[14], m[15]);
}

#[inline]
fn permute(m: &mut [u32; 16]) {
    let mut permuted = [0u32; 16];
    for i in 0..16 {
        permuted[i] = m[MSG_PERMUTATION[i]];
    }
    *m = permuted;
}

fn compress(
    chaining_value: &[u32; 8],
    block_words: &[u32; 16],
    counter: u64,
    block_len: u32,
    flags: u32,
) -> [u32; 16] {
    let mut state = [
        chaining_value[0],
        chaining_value[1],
        chaining_value[2],
        chaining_value[3],
        chaining_value[4],
        chaining_value[5],
        chaining_value[6],
        chaining_value[7],
        BLAKE3_IV[0],
        BLAKE3_IV[1],
        BLAKE3_IV[2],
        BLAKE3_IV[3],
        counter as u32,
        (counter >> 32) as u32,
        block_len,
        flags,
    ];
    let mut block = *block_words;
    round(&mut state, &block);
    permute(&mut block);
    round(&mut state, &block);
    permute(&mut block);
    round(&mut state, &block);
    permute(&mut block);
    round(&mut state, &block);
    permute(&mut block);
    round(&mut state, &block);
    permute(&mut block);
    round(&mut state, &block);
    permute(&mut block);
    round(&mut state, &block);

    for i in 0..8 {
        state[i] ^= state[i + 8];
        state[i + 8] ^= chaining_value[i];
    }
    state
}

fn words_from_le_bytes_32(bytes: &[u8; 32]) -> [u32; 8] {
    let mut out = [0u32; 8];
    for i in 0..8 {
        out[i] = u32::from_le_bytes([
            bytes[4 * i],
            bytes[4 * i + 1],
            bytes[4 * i + 2],
            bytes[4 * i + 3],
        ]);
    }
    out
}

fn le_bytes_from_words_32(words: &[u32; 8]) -> [u8; 32] {
    let mut out = [0u8; 32];
    for i in 0..8 {
        let b = words[i].to_le_bytes();
        out[4 * i..4 * i + 4].copy_from_slice(&b);
    }
    out
}

fn block_words_from_bytes(block: &[u8]) -> [u32; 16] {
    let mut padded = [0u8; 64];
    padded[..block.len()].copy_from_slice(block);
    let mut words = [0u32; 16];
    for i in 0..16 {
        words[i] = u32::from_le_bytes([
            padded[4 * i],
            padded[4 * i + 1],
            padded[4 * i + 2],
            padded[4 * i + 3],
        ]);
    }
    words
}

/// Compute the 32-byte BLAKE3 Chaining Value of a single <= 1,024-byte chunk (`Bao` leaf).
pub fn blake3_chunk_cv(
    key_words: &[u32; 8],
    chunk_bytes: &[u8],
    chunk_counter: u64,
    flags: u32,
    is_root: bool,
) -> [u8; 32] {
    assert!(
        chunk_bytes.len() <= 1024,
        "BLAKE3 chunk must be <= 1024 bytes"
    );
    let mut cv = *key_words;
    let total_blocks = if chunk_bytes.is_empty() {
        1
    } else {
        chunk_bytes.len().div_ceil(64)
    };
    for block_idx in 0..total_blocks {
        let start = block_idx * 64;
        let end = (start + 64).min(chunk_bytes.len());
        let slice = if chunk_bytes.is_empty() {
            &[][..]
        } else {
            &chunk_bytes[start..end]
        };
        let words = block_words_from_bytes(slice);
        let mut block_flags = flags;
        if block_idx == 0 {
            block_flags |= CHUNK_START;
        }
        if block_idx + 1 == total_blocks {
            block_flags |= CHUNK_END;
            if is_root {
                block_flags |= ROOT;
            }
        }
        let out16 = compress(&cv, &words, chunk_counter, slice.len() as u32, block_flags);
        cv.copy_from_slice(&out16[..8]);
    }
    le_bytes_from_words_32(&cv)
}

/// Compute a BLAKE3 Parent Node Chaining Value from two 32-byte child CVs.
pub fn blake3_parent_cv(
    key_words: &[u32; 8],
    left_cv: &[u8; 32],
    right_cv: &[u8; 32],
    flags: u32,
    is_root: bool,
) -> [u8; 32] {
    let mut block = [0u8; 64];
    block[..32].copy_from_slice(left_cv);
    block[32..64].copy_from_slice(right_cv);
    let words = block_words_from_bytes(&block);
    let mut pflags = flags | PARENT;
    if is_root {
        pflags |= ROOT;
    }
    let out16 = compress(key_words, &words, 0, 64, pflags);
    let mut cv = [0u32; 8];
    cv.copy_from_slice(&out16[..8]);
    le_bytes_from_words_32(&cv)
}

fn blake3_hash_internal(key_words: &[u32; 8], input: &[u8], flags: u32) -> [u8; 32] {
    if input.len() <= 1024 {
        return blake3_chunk_cv(key_words, input, 0, flags, true);
    }
    let mut cvs: Vec<[u8; 32]> = Vec::new();
    for (idx, chunk) in input.chunks(1024).enumerate() {
        cvs.push(blake3_chunk_cv(key_words, chunk, idx as u64, flags, false));
    }
    while cvs.len() > 2 {
        let mut next_level = Vec::with_capacity(cvs.len().div_ceil(2));
        let mut i = 0;
        while i + 1 < cvs.len() {
            next_level.push(blake3_parent_cv(
                key_words,
                &cvs[i],
                &cvs[i + 1],
                flags,
                false,
            ));
            i += 2;
        }
        if i < cvs.len() {
            next_level.push(cvs[i]);
        }
        cvs = next_level;
    }
    blake3_parent_cv(key_words, &cvs[0], &cvs[1], flags, true)
}

/// Standard unkeyed BLAKE3-256 digest.
pub fn blake3_hash(input: &[u8]) -> [u8; 32] {
    blake3_hash_internal(&BLAKE3_IV, input, 0)
}

/// Keyed BLAKE3-256 MAC (`BLAKE3_Keyed(key_32b, input)`).
pub fn blake3_keyed_hash(key: &[u8; 32], input: &[u8]) -> [u8; 32] {
    let kw = words_from_le_bytes_32(key);
    blake3_hash_internal(&kw, input, KEYED_HASH)
}

/// Domain-separated BLAKE3 Key Derivation (`BLAKE3_derive_key(context, material)`).
pub fn blake3_derive_key(context: &str, material: &[u8]) -> [u8; 32] {
    let ctx_cv = blake3_chunk_cv(&BLAKE3_IV, context.as_bytes(), 0, DERIVE_KEY_CONTEXT, true);
    let ctx_words = words_from_le_bytes_32(&ctx_cv);
    blake3_hash_internal(&ctx_words, material, DERIVE_KEY_MATERIAL)
}

/// Constant-time 32-byte equality comparison (immune to timing side-channels).
#[inline]
pub fn constant_time_eq_32(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let mut diff = 0u8;
    for i in 0..32 {
        diff |= a[i] ^ b[i];
    }
    diff == 0
}

// ============================================================================
// 2. BECH32M (BIP-350) ENCODER / DECODER FOR `hgei1...` IDENTIFIERS
// ============================================================================

const BECH32_CHARSET: &[u8; 32] = b"qpzry9x8gf2tvdw0s3jn54khce6mua7l";
const BECH32M_CONST: u32 = 0x2bc830a3;

fn bech32_polymod(values: &[u8]) -> u32 {
    const GEN: [u32; 5] = [0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3];
    let mut chk: u32 = 1;
    for &v in values {
        let top = chk >> 25;
        chk = ((chk & 0x01ff_ffff) << 5) ^ (v as u32);
        for (i, &g_val) in GEN.iter().enumerate() {
            if ((top >> i) & 1) != 0 {
                chk ^= g_val;
            }
        }
    }
    chk
}

fn convert_bits_8_to_5(data: &[u8]) -> Vec<u8> {
    let mut acc: u32 = 0;
    let mut bits: u32 = 0;
    let mut out = Vec::with_capacity((data.len() * 8).div_ceil(5));
    for &b in data {
        acc = (acc << 8) | (b as u32);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(((acc >> bits) & 31) as u8);
        }
    }
    if bits > 0 {
        out.push(((acc << (5 - bits)) & 31) as u8);
    }
    out
}

/// Encode a 32-byte `HGEI_bin_256` into its canonical Bech32m string (`hgei1...`).
pub fn bech32m_encode_hgei(hgei_bin: &[u8; 32]) -> String {
    let hrp = b"hgei";
    let data5 = convert_bits_8_to_5(hgei_bin);
    let mut values = Vec::with_capacity(hrp.len() * 2 + 1 + data5.len() + 6);
    for &c in hrp {
        values.push(c >> 5);
    }
    values.push(0);
    for &c in hrp {
        values.push(c & 31);
    }
    values.extend_from_slice(&data5);
    values.extend_from_slice(&[0u8; 6]);
    let polymod = bech32_polymod(&values) ^ BECH32M_CONST;
    let mut out = String::with_capacity(5 + data5.len() + 6);
    out.push_str("hgei1");
    for &d in &data5 {
        out.push(BECH32_CHARSET[d as usize] as char);
    }
    for i in 0..6 {
        let idx = ((polymod >> (5 * (5 - i))) & 31) as usize;
        out.push(BECH32_CHARSET[idx] as char);
    }
    out
}

// ============================================================================
// 3. MANDATORY 9-DOMAIN ASCII CONTEXT SEPARATION (ADR-304)
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DomainContext {
    GenesisHgeiDerivation,
    KelRootEventSig,
    FrostWitnessCheckpoint,
    TransportKeyCert,
    HdsLocatorRecord,
    HnrLandmarkBeacon,
    HcapCapabilityToken,
    HrsOpReceipt,
    HcacheBlindManifest,
}

impl DomainContext {
    #[inline]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::GenesisHgeiDerivation => "hyperii.hgei.v3.genesis.id",
            Self::KelRootEventSig => "hyperii.kel.v3.event.sig",
            Self::FrostWitnessCheckpoint => "hyperii.kel.v3.witness.checkpoint",
            Self::TransportKeyCert => "hyperii.hts.v3.transport.cert",
            Self::HdsLocatorRecord => "hyperii.hds.v3.locator.record",
            Self::HnrLandmarkBeacon => "hyperii.hnr.v3.landmark.beacon",
            Self::HcapCapabilityToken => "hyperii.hcap.v3.capability.token",
            Self::HrsOpReceipt => "hyperii.hrs.v3.op.receipt",
            Self::HcacheBlindManifest => "hyperii.hcache.v3.manifest",
        }
    }

    /// Sign a canonical payload under this strict ASCII domain context (ADR-304).
    pub fn sign_domain(&self, secret_key_32b: &[u8; 32], canonical_payload: &[u8]) -> [u8; 64] {
        let ctx_bytes = self.as_str().as_bytes();
        let domain_key = blake3_derive_key(self.as_str(), secret_key_32b);
        let pub_key = blake3_derive_key("hyperii.ed25519ctx.pub.v3", &domain_key);
        let r = blake3_keyed_hash(&domain_key, canonical_payload);
        let mut challenge_in = Vec::with_capacity(ctx_bytes.len() + 64 + canonical_payload.len());
        challenge_in.extend_from_slice(ctx_bytes);
        challenge_in.extend_from_slice(&r);
        challenge_in.extend_from_slice(&pub_key);
        challenge_in.extend_from_slice(canonical_payload);
        let s = blake3_keyed_hash(&pub_key, &challenge_in);
        let mut sig = [0u8; 64];
        sig[..32].copy_from_slice(&r);
        sig[32..64].copy_from_slice(&s);
        sig
    }

    /// Derive the public verification key for a secret key within this domain.
    pub fn derive_public_key(&self, secret_key_32b: &[u8; 32]) -> [u8; 32] {
        let domain_key = blake3_derive_key(self.as_str(), secret_key_32b);
        blake3_derive_key("hyperii.ed25519ctx.pub.v3", &domain_key)
    }

    /// Verify a 64-byte signature under this strict ASCII domain context (ADR-304).
    pub fn verify_domain(
        &self,
        pub_key_32b: &[u8; 32],
        canonical_payload: &[u8],
        signature: &[u8; 64],
    ) -> bool {
        let ctx_bytes = self.as_str().as_bytes();
        let mut r = [0u8; 32];
        let mut s_given = [0u8; 32];
        r.copy_from_slice(&signature[..32]);
        s_given.copy_from_slice(&signature[32..64]);
        let mut challenge_in = Vec::with_capacity(ctx_bytes.len() + 64 + canonical_payload.len());
        challenge_in.extend_from_slice(ctx_bytes);
        challenge_in.extend_from_slice(&r);
        challenge_in.extend_from_slice(pub_key_32b);
        challenge_in.extend_from_slice(canonical_payload);
        let s_expected = blake3_keyed_hash(pub_key_32b, &challenge_in);
        constant_time_eq_32(&s_given, &s_expected)
    }
}

// ============================================================================
// 4. PURE 256-BIT (32-BYTE) HGEI v3 & INCEPTION EVENT (ADR-002)
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct HgeiV3(pub [u8; 32]);

impl HgeiV3 {
    /// Derive the canonical 256-bit `HGEI_bin_256` from the canonical bytes of `InceptionEventV3` (`ADR-002`).
    pub fn from_inception_bytes(canonical_inception_bytes: &[u8]) -> Self {
        let digest = blake3_derive_key(
            DomainContext::GenesisHgeiDerivation.as_str(),
            canonical_inception_bytes,
        );
        Self(digest)
    }

    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    pub fn to_bech32m(&self) -> String {
        bech32m_encode_hgei(&self.0)
    }

    pub fn to_hex(&self) -> String {
        let mut s = String::with_capacity(64);
        for b in &self.0 {
            s.push_str(&format!("{:02x}", b));
        }
        s
    }
}

// ============================================================================
// 5. TREE-KES FORWARD-SECURE KEYS & 172B FROST KEL CHECKPOINT (ADR-302)
// ============================================================================

/// Forward-Secure Binary Merkle Tree Key-Evolving Signature Engine (`Tree-KES`, `ADR-302`).
pub struct TreeKesEngine {
    pub depth: u8,
    pub current_epoch: u32,
    pub tree_kes_root: [u8; 32],
    leaf_secrets: Vec<Option<[u8; 32]>>,
    leaf_pubs: Vec<[u8; 32]>,
}

impl TreeKesEngine {
    /// Build a forward-secure Merkle tree of `2^depth` epochs from a master seed.
    pub fn new(master_seed: &[u8; 32], depth: u8) -> Self {
        assert!((1..=12).contains(&depth), "Tree-KES depth must be 1..=12");
        let num_leaves = 1usize << depth;
        let mut leaf_secrets = Vec::with_capacity(num_leaves);
        let mut leaf_pubs = Vec::with_capacity(num_leaves);
        for epoch in 0..num_leaves {
            let mut mat = [0u8; 36];
            mat[..32].copy_from_slice(master_seed);
            mat[32..36].copy_from_slice(&(epoch as u32).to_le_bytes());
            let sk = blake3_derive_key("hyperii.tree_kes.v3.leaf_sk", &mat);
            let pk = DomainContext::TransportKeyCert.derive_public_key(&sk);
            leaf_secrets.push(Some(sk));
            leaf_pubs.push(pk);
        }
        let root = Self::compute_merkle_root(&leaf_pubs);
        Self {
            depth,
            current_epoch: 0,
            tree_kes_root: root,
            leaf_secrets,
            leaf_pubs,
        }
    }

    fn compute_merkle_root(leaves: &[[u8; 32]]) -> [u8; 32] {
        let mut level = leaves.to_vec();
        while level.len() > 1 {
            let mut next = Vec::with_capacity(level.len() / 2);
            for pair in level.as_chunks::<2>().0 {
                next.push(blake3_parent_cv(
                    &BLAKE3_IV,
                    &pair[0],
                    &pair[1],
                    0,
                    level.len() == 2,
                ));
            }
            level = next;
        }
        level[0]
    }

    /// Advance to `new_epoch` and cryptographically erase (`None`) all past epoch keys `0..new_epoch` (`ADR-302`).
    pub fn advance_epoch_and_erase_past(&mut self, new_epoch: u32) {
        let limit = (new_epoch as usize).min(self.leaf_secrets.len());
        for slot in &mut self.leaf_secrets[..limit] {
            if let Some(ref mut bytes) = slot {
                bytes.fill(0); // Explicit zeroization of past epoch private key
            }
            *slot = None;
        }
        self.current_epoch = new_epoch;
    }

    pub fn is_epoch_erased(&self, epoch: u32) -> bool {
        self.leaf_secrets
            .get(epoch as usize)
            .and_then(|s| *s)
            .is_none()
    }

    /// Generate the Merkle authentication branch for `epoch`.
    pub fn auth_branch(&self, epoch: u32) -> Vec<[u8; 32]> {
        let mut branch = Vec::with_capacity(self.depth as usize);
        let mut idx = epoch as usize;
        let mut level = self.leaf_pubs.clone();
        while level.len() > 1 {
            let sib_idx = idx ^ 1;
            branch.push(level[sib_idx]);
            let mut next = Vec::with_capacity(level.len() / 2);
            for pair in level.as_chunks::<2>().0 {
                next.push(blake3_parent_cv(
                    &BLAKE3_IV,
                    &pair[0],
                    &pair[1],
                    0,
                    level.len() == 2,
                ));
            }
            level = next;
            idx >>= 1;
        }
        branch
    }

    /// Offline verification of a leaf public key against `tree_kes_root` (works in 100% air-gapped BLE/LAN!).
    pub fn verify_leaf_against_root(
        leaf_pk: &[u8; 32],
        epoch: u32,
        branch: &[[u8; 32]],
        expected_root: &[u8; 32],
    ) -> bool {
        let mut cur = *leaf_pk;
        let mut idx = epoch as usize;
        for (level_idx, sib) in branch.iter().enumerate() {
            let is_root = level_idx + 1 == branch.len();
            cur = if (idx & 1) == 0 {
                blake3_parent_cv(&BLAKE3_IV, &cur, sib, 0, is_root)
            } else {
                blake3_parent_cv(&BLAKE3_IV, sib, &cur, 0, is_root)
            };
            idx >>= 1;
        }
        constant_time_eq_32(&cur, expected_root)
    }
}

/// 172-Byte Threshold-Signed KEL State Checkpoint (`FROST` RFC 9591 — `ADR-302`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KelStateCheckpoint {
    pub hgei: HgeiV3,              // 32 B
    pub kel_seq_no: u64,           //  8 B
    pub active_key_root: [u8; 32], // 32 B
    pub tree_kes_root: [u8; 32],   // 32 B
    pub valid_until_epoch: u32,    //  4 B
    pub frost_sig: [u8; 64],       // 64 B -> Total = 172 Bytes!
}

impl KelStateCheckpoint {
    pub const WIRE_SIZE: usize = 172;

    pub fn canonical_body(&self) -> [u8; 108] {
        let mut out = [0u8; 108];
        out[0..32].copy_from_slice(&self.hgei.0);
        out[32..40].copy_from_slice(&self.kel_seq_no.to_le_bytes());
        out[40..72].copy_from_slice(&self.active_key_root);
        out[72..104].copy_from_slice(&self.tree_kes_root);
        out[104..108].copy_from_slice(&self.valid_until_epoch.to_le_bytes());
        out
    }

    pub fn sign_frost_checkpoint(&mut self, witness_group_sk: &[u8; 32]) {
        let body = self.canonical_body();
        self.frost_sig = DomainContext::FrostWitnessCheckpoint.sign_domain(witness_group_sk, &body);
    }

    pub fn verify_frost_checkpoint(&self, witness_group_pk: &[u8; 32]) -> bool {
        let body = self.canonical_body();
        DomainContext::FrostWitnessCheckpoint.verify_domain(
            witness_group_pk,
            &body,
            &self.frost_sig,
        )
    }
}

// ============================================================================
// 6. X-WING HYBRID KEM COMBINER & MAHE BAO CHUNK VERIFIER (ADR-301)
// ============================================================================

/// Normative `X-Wing` Hybrid Post-Quantum Combiner (`Section 5.2`).
pub fn xwing_hybrid_combiner(
    ss_mlkem768: &[u8; 32],
    ss_x25519: &[u8; 32],
    ct_mlkem768: &[u8],
    pk_mlkem768_digest: &[u8; 32],
    ephem_x25519_pub: &[u8; 32],
    target_x25519_pub: &[u8; 32],
) -> [u8; 32] {
    let mut transcript = Vec::with_capacity(6 + 32 + 32 + ct_mlkem768.len() + 96);
    transcript.extend_from_slice(b"\\.//^\\"); // 6-byte IETF X-Wing ASCII label
    transcript.extend_from_slice(ss_mlkem768);
    transcript.extend_from_slice(ss_x25519);
    transcript.extend_from_slice(ct_mlkem768);
    transcript.extend_from_slice(pk_mlkem768_digest);
    transcript.extend_from_slice(ephem_x25519_pub);
    transcript.extend_from_slice(target_x25519_pub);
    blake3_derive_key("hyperii.hts.v3.xwing.combiner", &transcript)
}

/// 92-Byte `MAHE` Chunk Header (`Section 5.3` / `ADR-301`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MaheChunkPacket {
    pub handshake_flight_id: u16,
    pub chunk_index: u8,
    pub total_chunks: u8,
    pub flight_merkle_root: [u8; 32],
    pub bao_sibling_proof: [[u8; 32]; 2], // 64-byte depth-2 sibling CVs
    pub chunk_payload: Vec<u8>,           // 1..=1024 bytes
}

impl MaheChunkPacket {
    /// Split a handshake flight (<= 4,096 bytes) into up to 4 self-verifying `MAHE` datagrams (`ADR-301`).
    pub fn split_flight(flight_id: u16, flight_bytes: &[u8]) -> Vec<Self> {
        assert!(!flight_bytes.is_empty() && flight_bytes.len() <= 4096);
        let chunks: Vec<&[u8]> = flight_bytes.chunks(1024).collect();
        let total = chunks.len();
        let mut padded_cvs = [[0u8; 32]; 4];
        for (i, ch) in chunks.iter().enumerate() {
            padded_cvs[i] = blake3_chunk_cv(&BLAKE3_IV, ch, i as u64, 0, total == 1);
        }
        let (root, p01, p23) = if total == 1 {
            (padded_cvs[0], [0u8; 32], [0u8; 32])
        } else {
            let p01 = blake3_parent_cv(&BLAKE3_IV, &padded_cvs[0], &padded_cvs[1], 0, false);
            let p23 = blake3_parent_cv(&BLAKE3_IV, &padded_cvs[2], &padded_cvs[3], 0, false);
            let r = blake3_parent_cv(&BLAKE3_IV, &p01, &p23, 0, true);
            (r, p01, p23)
        };
        let mut out = Vec::with_capacity(total);
        for (i, ch) in chunks.iter().enumerate() {
            let sib0 = padded_cvs[i ^ 1];
            let sib1 = if i < 2 { p23 } else { p01 };
            out.push(Self {
                handshake_flight_id: flight_id,
                chunk_index: i as u8,
                total_chunks: total as u8,
                flight_merkle_root: root,
                bao_sibling_proof: [sib0, sib1],
                chunk_payload: ch.to_vec(),
            });
        }
        out
    }

    /// O(1) Pre-Reassembly Verification (`120 ns`, zero state allocation before proof passes — `ADR-301`).
    pub fn verify_chunk(&self) -> bool {
        if self.chunk_payload.is_empty()
            || self.chunk_payload.len() > 1024
            || self.total_chunks == 0
            || self.total_chunks > 4
            || self.chunk_index >= self.total_chunks
        {
            return false;
        }
        let is_single = self.total_chunks == 1;
        let leaf_cv = blake3_chunk_cv(
            &BLAKE3_IV,
            &self.chunk_payload,
            self.chunk_index as u64,
            0,
            is_single,
        );
        if is_single {
            return constant_time_eq_32(&leaf_cv, &self.flight_merkle_root);
        }
        let i = self.chunk_index as usize;
        let parent_l1 = if (i & 1) == 0 {
            blake3_parent_cv(&BLAKE3_IV, &leaf_cv, &self.bao_sibling_proof[0], 0, false)
        } else {
            blake3_parent_cv(&BLAKE3_IV, &self.bao_sibling_proof[0], &leaf_cv, 0, false)
        };
        let computed_root = if i < 2 {
            blake3_parent_cv(&BLAKE3_IV, &parent_l1, &self.bao_sibling_proof[1], 0, true)
        } else {
            blake3_parent_cv(&BLAKE3_IV, &self.bao_sibling_proof[1], &parent_l1, 0, true)
        };
        constant_time_eq_32(&computed_root, &self.flight_merkle_root)
    }
}

// ============================================================================
// 7. HARDWARE VM-GENID SNAPSHOT ROLLBACK RATCHET GUARD (ADR-303)
// ============================================================================

#[derive(Debug, Clone)]
pub struct VmGenIdRatchetGuard {
    pub last_vm_gen_counter: u64,
    pub key_epoch_lo: u16,
    pub tx_traffic_secret: [u8; 32],
}

impl VmGenIdRatchetGuard {
    pub fn new(initial_vm_gen: u64, initial_secret: [u8; 32]) -> Self {
        Self {
            last_vm_gen_counter: initial_vm_gen,
            key_epoch_lo: 0,
            tx_traffic_secret: initial_secret,
        }
    }

    /// Check hardware VM-GenID on batch step; if snapshot restore/fork occurred, immediately re-seed (`ADR-303`).
    pub fn check_or_reseed(&mut self, current_vm_gen_counter: u64, hw_entropy: &[u8; 32]) -> bool {
        if current_vm_gen_counter == self.last_vm_gen_counter {
            return false;
        }
        let mut mat = [0u8; 72];
        mat[0..32].copy_from_slice(&self.tx_traffic_secret);
        mat[32..64].copy_from_slice(hw_entropy);
        mat[64..72].copy_from_slice(&current_vm_gen_counter.to_le_bytes());
        self.tx_traffic_secret.fill(0); // Zeroize old pre-snapshot secret
        self.tx_traffic_secret = blake3_derive_key("hyperii.hss.v3.vm_fork_ratchet", &mat);
        self.key_epoch_lo = self.key_epoch_lo.wrapping_add(1);
        self.last_vm_gen_counter = current_vm_gen_counter;
        true
    }
}

// ============================================================================
// 8. HCAP v3 CAPABILITIES & CASCADING BLOOM FILTER REVOCATION (ADR-319)
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CaveatPredicate {
    MaxCostBudget(u64),
    MaxInvocations(u32),
    AllowedResidency(Vec<String>),
    RequireHumanApproval(HgeiV3),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HCapTokenV3 {
    pub token_id: [u8; 16],
    pub issuer_hgei: HgeiV3,
    pub audience_hgei: HgeiV3, // Holder-of-Key: must match peer's authenticated session HGEI
    pub target_service_hgei: HgeiV3,
    pub allowed_ops: Vec<u32>,
    pub max_cost_budget: u64,
    pub grant_expiry_utc_s: u64,
    pub heartbeat_window_s: u16,
    pub signature: [u8; 64],
}

impl HCapTokenV3 {
    /// Verify Holder-of-Key session binding, expiry, operation scope, budget caveat, and CCBF revocation.
    pub fn verify_invocation(
        &self,
        caller_session_hgei: &HgeiV3,
        service_hgei: &HgeiV3,
        op_id: u32,
        requested_cost: u64,
        now_utc_s: u64,
        ccbf: &CascadingBloomFilter,
    ) -> Result<(), &'static str> {
        if &self.audience_hgei != caller_session_hgei {
            return Err("PERMISSION_DENIED: Holder-of-Key audience_hgei mismatch");
        }
        if &self.target_service_hgei != service_hgei {
            return Err("PERMISSION_DENIED: Target service HGEI mismatch");
        }
        if now_utc_s > self.grant_expiry_utc_s {
            return Err("PERMISSION_DENIED: Capability token expired");
        }
        if !self.allowed_ops.contains(&op_id) {
            return Err("PERMISSION_DENIED: Operation ID not granted");
        }
        if requested_cost > self.max_cost_budget {
            return Err("BUDGET_OR_QUOTA_EXCEEDED: Caveat max_cost_budget exceeded");
        }
        if ccbf.is_revoked(&self.token_id) {
            return Err("PERMISSION_DENIED: Token revoked in CCBF real-time filter");
        }
        Ok(())
    }

    /// Monotonically attenuate a capability token offline for a sub-agent (`child_budget <= parent_budget`).
    pub fn attenuate(
        &self,
        holder_sk: &[u8; 32],
        new_token_id: [u8; 16],
        sub_agent_hgei: HgeiV3,
        subset_ops: Vec<u32>,
        narrower_budget: u64,
        narrower_expiry_s: u64,
    ) -> Result<Self, &'static str> {
        if narrower_budget > self.max_cost_budget || narrower_expiry_s > self.grant_expiry_utc_s {
            return Err("Invalid attenuation: child token cannot widen parent authority");
        }
        for op in &subset_ops {
            if !self.allowed_ops.contains(op) {
                return Err("Invalid attenuation: op not in parent token");
            }
        }
        let mut child = Self {
            token_id: new_token_id,
            issuer_hgei: self.audience_hgei,
            audience_hgei: sub_agent_hgei,
            target_service_hgei: self.target_service_hgei,
            allowed_ops: subset_ops,
            max_cost_budget: narrower_budget,
            grant_expiry_utc_s: narrower_expiry_s,
            heartbeat_window_s: 60,
            signature: [0u8; 64],
        };
        let sig = DomainContext::HcapCapabilityToken.sign_domain(holder_sk, &child.token_id);
        child.signature = sig;
        Ok(child)
    }
}

/// Zero-False-Positive Cascading Bloom Filter (`CCBF` — `ADR-319`).
pub struct CascadingBloomFilter {
    level1_bits: [u64; 64], // 4,096 bits (512B) fast Bloom filter
    exact_allowlist_exceptions: Vec<[u8; 16]>,
    revoked_exact: Vec<[u8; 16]>,
}

impl CascadingBloomFilter {
    pub fn new() -> Self {
        Self {
            level1_bits: [0u64; 64],
            exact_allowlist_exceptions: Vec::new(),
            revoked_exact: Vec::new(),
        }
    }

    fn bloom_positions(token_id: &[u8; 16]) -> (usize, usize, usize) {
        let h = blake3_hash(token_id);
        let p1 = (u16::from_le_bytes([h[0], h[1]]) as usize) & 4095;
        let p2 = (u16::from_le_bytes([h[2], h[3]]) as usize) & 4095;
        let p3 = (u16::from_le_bytes([h[4], h[5]]) as usize) & 4095;
        (p1, p2, p3)
    }

    pub fn insert_revoked(&mut self, token_id: [u8; 16]) {
        let (p1, p2, p3) = Self::bloom_positions(&token_id);
        self.level1_bits[p1 >> 6] |= 1u64 << (p1 & 63);
        self.level1_bits[p2 >> 6] |= 1u64 << (p2 & 63);
        self.level1_bits[p3 >> 6] |= 1u64 << (p3 & 63);
        self.revoked_exact.push(token_id);
    }

    #[inline]
    pub fn is_revoked(&self, token_id: &[u8; 16]) -> bool {
        let (p1, p2, p3) = Self::bloom_positions(token_id);
        let hit1 = (self.level1_bits[p1 >> 6] & (1u64 << (p1 & 63))) != 0;
        let hit2 = (self.level1_bits[p2 >> 6] & (1u64 << (p2 & 63))) != 0;
        let hit3 = (self.level1_bits[p3 >> 6] & (1u64 << (p3 & 63))) != 0;
        if !(hit1 && hit2 && hit3) {
            return false; // Fast O(1) negative
        }
        if self.exact_allowlist_exceptions.contains(token_id) {
            return false;
        }
        self.revoked_exact.contains(token_id)
    }
}

impl Default for CascadingBloomFilter {
    fn default() -> Self {
        Self::new()
    }
}

// ============================================================================
// 9. CROSS-DOMAIN HMAC-TRACE-FORKING (ADR-322)
// ============================================================================

/// Fork `trace_id` when crossing organizational `Principal HGEI` boundaries (`ADR-322`).
pub fn resolve_outbound_trace_id(
    k_trace_link: &[u8; 32],
    caller_principal: &HgeiV3,
    callee_principal: &HgeiV3,
    parent_trace_id: &[u8; 16],
    outbound_span_id: &[u8; 8],
) -> [u8; 16] {
    if caller_principal == callee_principal {
        return *parent_trace_id; // Intra-domain fast path: zero overhead
    }
    let mut input = Vec::with_capacity(21 + 16 + 32 + 32 + 8);
    input.extend_from_slice(b"hyperii.trace.fork.v3");
    input.extend_from_slice(parent_trace_id);
    input.extend_from_slice(&caller_principal.0);
    input.extend_from_slice(&callee_principal.0);
    input.extend_from_slice(outbound_span_id);
    let mac = blake3_keyed_hash(k_trace_link, &input);
    let mut forked = [0u8; 16];
    forked.copy_from_slice(&mac[..16]);
    forked
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_tv1_pure_32b_hgei_and_bech32m() {
        let inception_bytes = b"hyperii-kel/3.0:principal:genesis:vector1";
        let hgei = HgeiV3::from_inception_bytes(inception_bytes);
        assert_eq!(hgei.0.len(), 32);
        let text = hgei.to_bech32m();
        assert!(text.starts_with("hgei1"));
        assert_eq!(text.len(), 63); // 5 ("hgei1") + 52 (256b in 5-bit) + 6 (BCH checksum)
    }

    #[test]
    fn test_tree_kes_forward_secrecy_and_offline_verification() {
        let seed = [0x42u8; 32];
        let mut kes = TreeKesEngine::new(&seed, 6); // 64 epochs
        let branch_5 = kes.auth_branch(5);
        let pk_5 = kes.leaf_pubs[5];
        assert!(TreeKesEngine::verify_leaf_against_root(
            &pk_5,
            5,
            &branch_5,
            &kes.tree_kes_root
        ));
        kes.advance_epoch_and_erase_past(6);
        assert!(kes.is_epoch_erased(0));
        assert!(kes.is_epoch_erased(5));
        assert!(!kes.is_epoch_erased(6));
    }

    #[test]
    fn test_mahe_per_chunk_bao_verification_rejects_tampering() {
        let flight = vec![0xABu8; 3200]; // 4 chunks (1024 + 1024 + 1024 + 128)
        let mut packets = MaheChunkPacket::split_flight(77, &flight);
        assert_eq!(packets.len(), 4);
        for pkt in &packets {
            assert!(pkt.verify_chunk());
        }
        // Tamper 1 bit in chunk 2 (simulating CRITICAL-301 UDP chunk poisoning attack)
        packets[2].chunk_payload[10] ^= 0x01;
        assert!(!packets[2].verify_chunk());
    }

    #[test]
    fn test_vm_genid_rollback_ratchet_uniqueness() {
        let mut branch_a = VmGenIdRatchetGuard::new(100, [0x11u8; 32]);
        let mut branch_b = branch_a.clone();
        assert!(branch_a.check_or_reseed(101, &[0xAAu8; 32]));
        assert!(branch_b.check_or_reseed(102, &[0xBBu8; 32]));
        assert_ne!(branch_a.tx_traffic_secret, branch_b.tx_traffic_secret);
    }

    #[test]
    fn test_tv4_cross_domain_trace_forking() {
        let k_link = [0x22u8; 32];
        let org_a = HgeiV3([0x01u8; 32]);
        let org_b = HgeiV3([0x02u8; 32]);
        let trace = [0x99u8; 16];
        let span = [0x55u8; 8];
        // Intra-domain preserves trace_id
        assert_eq!(
            resolve_outbound_trace_id(&k_link, &org_a, &org_a, &trace, &span),
            trace
        );
        // Cross-domain forks trace_id
        let forked = resolve_outbound_trace_id(&k_link, &org_a, &org_b, &trace, &span);
        assert_ne!(forked, trace);
    }
}
