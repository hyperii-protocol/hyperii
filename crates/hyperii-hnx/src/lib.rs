#![forbid(unsafe_code)]
//! # `hyperii-hnx` — HyperII v3 Native Exchange, Multiplexing, Reliability & Edge Cache
//!
//! 100% `#![forbid(unsafe_code)]` implementation of Chapters 6, 9.4, and 11.2 of the HyperII v3.0 Spec:
//! - **16-Byte `HnxShortHeaderV3`** (+ 16B AEAD Tag = 32B total wire overhead, `Section 6.1`, `ADR-005`)
//! - **Per-Path Packet Number Spaces (`Path_ID: u8`) & $\pm 2^w$ Trial Window (`ADR-309`)**
//! - **4-Pool Class-Partitioned Credit Pools (`CPCP`, `ADR-311`)**
//! - **Fenced Lease-Idempotency Protocol (`FLIP`, `ADR-310`)**
//! - **Dual-Clock Envelope (`remaining_budget_us: u32` & `causal_hlc: u64`, `ADR-320`)**
//! - **`HCache` Zero-Trust Blind Edge Caching (`CacheManifest` + `Bao` slice verification, `ADR-012`)**
//! - **Post-Partition Reconnect Herd Suppression (`ADR-321`)**

use hyperii_crypto::{blake3_hash, DomainContext, HgeiV3};
use std::collections::HashMap;

pub mod multipath;
pub use multipath::{
    InterfaceType, MigrationReason, MultipathError, MultipathMigrationDescriptor, MultipathSession,
    PathChallengeToken, PathEntry, PathResponseToken, PathStatus, SchedulerPolicy,
    DOMAIN_MULTIPATH, DOMAIN_PATH_CHALLENGE, MULTIPATH_MAGIC,
};

pub mod profiles;
pub use profiles::{
    ConformanceProfile, ProfileBitmask, ProfileError, ProfileNegotiationDescriptor,
    ProfileNegotiationEngine, ProfileResourceBudget, DOMAIN_PROFILE_NEGOTIATION, PROFILE_MAGIC,
};

pub mod dntp;
pub use dntp::{
    DntpClockEngine, DntpError, DntpSyncDescriptor, MonotonicEpochFence, PtpTimestampRecord,
    DNTP_SYNC_MAGIC, DOMAIN_DNTP_SYNC, FLAG_EPOCH_FENCE_ADVANCED, FLAG_JITTER_SMOOTHED,
    FLAG_OUTLIER_REJECTED, FLAG_PTP_HARDWARE_TIMESTAMP, MAX_ALLOWABLE_SKEW_NS,
};

pub mod congestion;
pub use congestion::{
    BbrV3Controller, CongestionAlgorithm, CongestionError, CongestionTelemetryDescriptor,
    Gradient2Controller, PathCongestionManager, ALGO_BBR_V3, ALGO_CUBIC, ALGO_L4S_PRAGUE,
    CONGESTION_MAGIC, DOMAIN_CONGESTION, FLAG_DRAIN_PHASE, FLAG_ECN_MARKED,
    FLAG_GRADIENT_THROTTLED, FLAG_PACING_ACTIVE,
};

pub mod substrate;
pub use substrate::{
    AdmissionDecision, ShmRingBufferEngine, SubstrateBindingDescriptor, SubstrateError,
    ThunderingHerdSuppressionManager, DOMAIN_SUBSTRATE_BINDING, FLAG_HERD_SUPPRESSION_ACTIVE,
    FLAG_RING_DRAIN_COMPLETE, FLAG_SHM_ZERO_COPY, FLAG_WFQ_PRIORITY_BOOST, SUBSTRATE_AF_XDP,
    SUBSTRATE_BINDING_MAGIC, SUBSTRATE_IPC_SHM, SUBSTRATE_UDP, WIRE_LEN as SUBSTRATE_WIRE_LEN,
};

pub mod hcache;
pub use hcache::{
    HCacheEngine, HCacheError, HCacheSlice, HCacheSliceDescriptor, MulticastDeltaAggregator,
    DOMAIN_HCACHE_SLICE, FLAG_BAO_PROVEN, FLAG_BLIND_ENCRYPTED, FLAG_MULTICAST_COALESCED,
    FLAG_ORIGIN_AUTHORITATIVE, HCACHE_SLICE_MAGIC, WIRE_LEN as HCACHE_WIRE_LEN,
};

pub mod oblivious_relay;
pub use oblivious_relay::{
    ObliviousRelayDescriptor, ObliviousRelayEngine, OhrEnvelope, OhrError, OhrSession,
    PreemptiveDrrScheduler, DEFAULT_DRR_QUANTUM_BYTES, DOMAIN_OBLIVIOUS_RELAY, FLAG_EGRESS_ROUTED,
    FLAG_INGRESS_AUTHENTICATED, FLAG_PREEMPTION_ACTIVE, FLAG_UNLINKABILITY_PRESERVED,
    OBLIVIOUS_RELAY_MAGIC, RELAY_MODE_MASQUE_DATAGRAM, RELAY_MODE_TCP_DRR_PREEMPTIVE,
    WIRE_LEN as OBLIVIOUS_RELAY_WIRE_LEN,
};

pub mod blind_sync_walkthrough;
pub use blind_sync_walkthrough::{
    BlindEncryptedChunk, BlindSyncError, BlindSyncLifecycleDescriptor, BlindSyncWalkthroughEngine,
    DeltaCrdtEntry, DeltaCrdtStateTable, BLIND_SYNC_MAGIC, DOMAIN_BLIND_SYNC,
    FLAG_CACHE_SLICE_VERIFIED, FLAG_CRDT_JOIN_CONVERGED, FLAG_HERD_JITTER_ENFORCED,
    FLAG_MULTICAST_COALESCED as FLAG_BLIND_MULTICAST_COALESCED, WIRE_LEN as BLIND_SYNC_WIRE_LEN,
};

pub mod zero_rtt_ratchet;
pub use zero_rtt_ratchet::{
    ZeroRttError, ZeroRttRatchetEngine, ZeroRttResumptionDescriptor, DOMAIN_ZERO_RTT_RATCHET,
    FLAG_EARLY_DATA_BOUND, FLAG_RATCHET_LATCHED, FLAG_REPLAY_FILTER_CHECKED, FLAG_TICKET_ISSUED,
    MAX_ZERO_RTT_LATENCY_NS, ZERO_RTT_RESUMPTION_MAGIC, ZERO_RTT_RESUMPTION_WIRE_LEN,
};

pub mod fountain_fec;
pub use fountain_fec::{
    FountainErasureDescriptor, FountainFecEngine, FountainFecError, DOMAIN_FOUNTAIN_FEC,
    FLAG_RECONSTRUCTION_SOLVED, FLAG_REPAIR_GENERATED, FLAG_SETTLEMENT_LATCHED,
    FLAG_SOURCE_PARTITIONED, FOUNTAIN_FEC_MAGIC, FOUNTAIN_FEC_WIRE_LEN, MAX_FOUNTAIN_LATENCY_NS,
};

pub mod multipath_bonding;
pub use multipath_bonding::{
    MultipathBondingDescriptor, MultipathBondingEngine, MultipathBondingError,
    DOMAIN_MULTIPATH_BONDING, FLAG_BONDING_SETTLEMENT_LATCHED, FLAG_INTERFACES_SAMPLED,
    FLAG_PACKET_STRIPED, FLAG_REASSEMBLY_VERIFIED, INTERFACE_100GBE_FIBER,
    INTERFACE_5G_NR_CELLULAR, INTERFACE_LEO_SATELLITE, INTERFACE_WIFI7_WIRELESS,
    MAX_MULTIPATH_BONDING_LATENCY_NS, MULTIPATH_BONDING_MAGIC, MULTIPATH_BONDING_WIRE_LEN,
};

pub mod deep_space_dtn;
pub use deep_space_dtn::{
    BundleChunkReceipt, ContactPlanWindowEntry, DeepSpaceDtnDescriptor, DeepSpaceDtnEngine,
    DeepSpaceDtnError, BASELINE_CIS_LUNAR_ORBITAL, BASELINE_DEEP_SPACE_HELIOCENTRIC,
    BASELINE_EARTH_MARS, BASELINE_EARTH_MOON, DEEP_SPACE_DTN_MAGIC, DEEP_SPACE_DTN_WIRE_LEN,
    DOMAIN_DEEP_SPACE_DTN, FLAG_ALL_DEEP_SPACE_STAGES, FLAG_BUNDLE_CUSTODY_TRANSFERRED,
    FLAG_CONTACT_WINDOW_PREDICTED, FLAG_DEEP_SPACE_SETTLEMENT_LATCHED,
    FLAG_RELATIVISTIC_DOPPLER_SYNCED, MAX_DEEP_SPACE_DTN_LATENCY_NS,
    MAX_PERMISSIBLE_DOPPLER_DRIFT_PPB,
};

pub mod photonic_interconnect;
pub use photonic_interconnect::{
    PhotonicFlitStripeEntry, PhotonicInterconnectDescriptor, PhotonicInterconnectEngine,
    PhotonicInterconnectError, WdmLambdaChannelEntry, DOMAIN_PHOTONIC_INTERCONNECT,
    FABRIC_HOLLOW_CORE_PHOTONIC_CRYSTAL, FABRIC_SILICON_MICRORING_DWDM,
    FABRIC_TERAHERTZ_PLASMONIC_WAVEGUIDE, FABRIC_UCIE_CO_PACKAGED_OPTICS,
    FLAG_ALL_PHOTONIC_INTERCONNECT_STAGES, FLAG_DISPERSION_SKEW_VERIFIED,
    FLAG_PHOTONIC_FLITS_STRIPED, FLAG_PHOTONIC_SETTLEMENT_LATCHED, FLAG_WDM_GRID_CALIBRATED,
    MAX_DISPERSION_SKEW_FS, MAX_PHOTONIC_INTERCONNECT_LATENCY_NS, MAX_WAVELENGTH_PM,
    MIN_OPTICAL_SNR_CB, MIN_WAVELENGTH_PM, PHOTONIC_INTERCONNECT_MAGIC,
    PHOTONIC_INTERCONNECT_WIRE_LEN,
};

pub mod fso_adaptive_optics;
pub use fso_adaptive_optics::{
    DmActuatorCommandEntry, FsoAdaptiveOpticsDescriptor, FsoAdaptiveOpticsEngine,
    FsoAdaptiveOpticsError, WavefrontSubapertureEntry, DOMAIN_FSO_ADAPTIVE_OPTICS,
    FLAG_ALL_FSO_STAGES, FLAG_DM_CORRECTION_APPLIED, FLAG_FSO_LINK_LATCHED, FLAG_WAVEFRONT_SENSED,
    FLAG_ZERNIKE_DECOMPOSED, FSO_ADAPTIVE_OPTICS_MAGIC, FSO_ADAPTIVE_OPTICS_VERSION,
    FSO_ADAPTIVE_OPTICS_WIRE_LEN, MAX_ACTUATOR_VOLTAGE_MV, MAX_BEAM_DIVERGENCE_URAD,
    MAX_FSO_LATENCY_NS, MAX_RYTOV_SCINTILLATION_CB, MAX_STREHL_RATIO_PERMILLE,
    MAX_ZERNIKE_MODES_CORRECTED, MIN_BEAM_DIVERGENCE_URAD, MIN_LINK_MARGIN_CB,
    MIN_SPOT_INTENSITY_PERMILLE, MIN_STREHL_RATIO_PERMILLE, MIN_ZERNIKE_MODES_CORRECTED,
    PROFILE_DEEP_FADING_FOG_CLOUD, PROFILE_MODERATE_NON_KOLMOGOROV, PROFILE_STRONG_SCINTILLATION,
    PROFILE_WEAK_RYTOV_KOLMOGOROV,
};

pub mod terahertz_ris;
pub use terahertz_ris::{
    HolographicFocalSpotEntry, RisElementPhaseEntry, TerahertzRisDescriptor, TerahertzRisEngine,
    TerahertzRisError, DOMAIN_TERAHERTZ_RIS, DOMAIN_TERAHERTZ_RIS_STR,
    FLAG_ALL_TERAHERTZ_RIS_STAGES, FLAG_HOLOGRAPHIC_BEAM_FOCUSED, FLAG_PATH_LOSS_CANCELLED,
    FLAG_RIS_ELEMENT_PHASE_TUNED, FLAG_RIS_MESH_LATCHED, MAX_ARRAY_GAIN_CB,
    MAX_BEAM_STEERING_ANGLE_CDEG, MAX_CARRIER_FREQUENCY_GHZ, MAX_REFLECTIVITY_EFFICIENCY_PERMILLE,
    MAX_RIS_ELEMENTS, MAX_TERAHERTZ_RIS_LATENCY_NS, MIN_ARRAY_GAIN_CB, MIN_CARRIER_FREQUENCY_GHZ,
    MIN_REFLECTIVITY_EFFICIENCY_PERMILLE, MIN_RIS_ELEMENTS, PROFILE_CONTINUOUS_VARACTOR_PIN,
    PROFILE_GRAPHENE_PLASMONIC_TERAHERTZ, PROFILE_HOLOGRAPHIC_NEAR_FIELD_MIMO,
    PROFILE_SIMULTANEOUS_REFLECT_TRANSMIT, TERAHERTZ_RIS_MAGIC, TERAHERTZ_RIS_VERSION,
    TERAHERTZ_RIS_WIRE_LEN,
};

pub mod magneto_inductive_mesh;
pub use magneto_inductive_mesh::{
    make_test_coil_node, CoilAntennaAlignmentEntry, ConductiveMediumPermeabilityEntry,
    MagnetoInductiveMeshDescriptor, MagnetoInductiveMeshEngine, MagnetoInductiveMeshError,
    DOMAIN_MAGNETO_INDUCTIVE_MESH, DOMAIN_MAGNETO_INDUCTIVE_MESH_STR,
    FLAG_ALL_MAGNETO_INDUCTIVE_STAGES, FLAG_COIL_ARRAY_CALIBRATED, FLAG_LINK_MARGIN_VERIFIED,
    FLAG_MAGNETO_MESH_LATCHED, FLAG_NEAR_FIELD_INDUCTION_SYNTHESIZED, MAGNETO_INDUCTIVE_MESH_MAGIC,
    MAGNETO_INDUCTIVE_MESH_VERSION, MAGNETO_INDUCTIVE_MESH_WIRE_LEN, MAX_CARRIER_FREQUENCY_HZ,
    MAX_COIL_MAGNETIC_MOMENT_AM2, MAX_COUPLING_PERMILLE, MAX_INDUCTION_NODES,
    MAX_MAGNETO_INDUCTIVE_LATENCY_NS, MAX_MAGNETO_LINK_MARGIN_CB, MAX_MEDIUM_PERMEABILITY_MH_PER_M,
    MIN_CARRIER_FREQUENCY_HZ, MIN_COIL_MAGNETIC_MOMENT_AM2, MIN_COUPLING_PERMILLE,
    MIN_INDUCTION_NODES, MIN_MAGNETO_LINK_MARGIN_CB, MIN_MEDIUM_PERMEABILITY_MH_PER_M,
    PROFILE_CONDUCTIVE_SEAWATER_PENETRATION, PROFILE_DEEP_SUBTERRANEAN_BOREHOLE,
    PROFILE_METALLIC_CONFINED_ENCLOSURE, PROFILE_QUASI_STATIC_NEAR_FIELD,
};

pub mod muon_tomography_mesh;
pub use muon_tomography_mesh::{
    make_test_muon_node, DensityTomographyVoxelEntry, MuonTomographyMeshDescriptor,
    MuonTomographyMeshEngine, MuonTomographyMeshError, MuonTrackTrajectoryEntry,
    DOMAIN_MUON_TOMOGRAPHY_MESH, DOMAIN_MUON_TOMOGRAPHY_MESH_STR, FLAG_ALL_MUON_MESH_STAGES,
    FLAG_COULOMB_SCATTERING_RESOLVED, FLAG_MUON_MESH_LATCHED, FLAG_MUON_TRACKS_RECORDED,
    FLAG_SUBTERRANEAN_FIX_COMPUTED, MAX_COSMIC_RAY_FLUX_PERMILLE, MAX_DENSITY_RESOLUTION_PERMILLE,
    MAX_MEAN_SCATTERING_ANGLE_CDEG, MAX_MUON_TOMOGRAPHY_LATENCY_NS, MAX_MUON_TRACKS,
    MAX_OVERBURDEN_MWE, MAX_POSITION_FIX_PRECISION_MM, MIN_COSMIC_RAY_FLUX_PERMILLE,
    MIN_DENSITY_RESOLUTION_PERMILLE, MIN_MEAN_SCATTERING_ANGLE_CDEG, MIN_MUON_TRACKS,
    MIN_OVERBURDEN_MWE, MIN_POSITION_FIX_PRECISION_MM, MUON_TOMOGRAPHY_MESH_MAGIC,
    MUON_TOMOGRAPHY_MESH_VERSION, MUON_TOMOGRAPHY_MESH_WIRE_LEN,
    PROFILE_BOREHOLE_SCINTILLATOR_ARRAY, PROFILE_COULOMB_SCATTERING_DENSITY,
    PROFILE_DEEP_OCEAN_CHERENKOV_MUON, PROFILE_TRANSMISSION_MUOGRAPHY,
};

pub mod topological_insulator_transport;
pub use topological_insulator_transport::{
    make_test_topological_node, DissipationlessChannelEntry, HelicalDispersionSampleEntry,
    TopologicalInsulatorTransportDescriptor, TopologicalInsulatorTransportEngine,
    TopologicalInsulatorTransportError, DOMAIN_TOPOLOGICAL_INSULATOR_TRANSPORT,
    DOMAIN_TOPOLOGICAL_INSULATOR_TRANSPORT_STR, FLAG_ALL_TOPOLOGICAL_STAGES,
    FLAG_BACKSCATTERING_IMMUNITY_VERIFIED, FLAG_DISSIPATIONLESS_BUS_SYNTHESIZED,
    FLAG_HELICAL_DISPERSION_CALIBRATED, FLAG_TOPOLOGICAL_TRANSPORT_LATCHED,
    MAX_BACKSCATTERING_SUPPRESSION_CB, MAX_BULK_BANDGAP_MEV, MAX_CARRIER_MOBILITY_CM2_VS,
    MAX_EDGE_CHANNELS, MAX_FERMI_VELOCITY_KM_S, MAX_QUANTIZED_CONDUCTANCE_PERMILLE,
    MAX_TOPOLOGICAL_TRANSPORT_LATENCY_NS, MIN_BACKSCATTERING_SUPPRESSION_CB, MIN_BULK_BANDGAP_MEV,
    MIN_CARRIER_MOBILITY_CM2_VS, MIN_EDGE_CHANNELS, MIN_FERMI_VELOCITY_KM_S,
    MIN_QUANTIZED_CONDUCTANCE_PERMILLE, PROFILE_ANTIMONY_TELLURIDE_SB2TE3,
    PROFILE_BISMUTH_SELENIDE_BI2SE3, PROFILE_BISMUTH_TELLURIDE_BI2TE3,
    PROFILE_MAGNETIC_HETEROSTRUCTURE_MBS, TOPOLOGICAL_INSULATOR_TRANSPORT_MAGIC,
    TOPOLOGICAL_INSULATOR_TRANSPORT_VERSION, TOPOLOGICAL_INSULATOR_TRANSPORT_WIRE_LEN,
};

pub mod kitwpa_parametric_amplifier;
pub use kitwpa_parametric_amplifier::{
    make_test_kitwpa_node, FwmPumpCalibrationEntry, GainCompressionTelemetryEntry,
    KitwpaParametricAmplifierDescriptor, KitwpaParametricAmplifierEngine,
    KitwpaParametricAmplifierError, DOMAIN_KITWPA_PARAMETRIC_AMPLIFIER,
    DOMAIN_KITWPA_PARAMETRIC_AMPLIFIER_STR, FLAG_ALL_KITWPA_STAGES,
    FLAG_FOUR_WAVE_MIXING_CALIBRATED, FLAG_KITWPA_AMPLIFIER_SEALED,
    FLAG_PARAMETRIC_GAIN_SYNTHESIZED, FLAG_QUANTUM_NOISE_TEMPERATURE_LATCHED,
    KITWPA_PARAMETRIC_AMPLIFIER_MAGIC, KITWPA_PARAMETRIC_AMPLIFIER_VERSION,
    KITWPA_PARAMETRIC_AMPLIFIER_WIRE_LEN, MAX_AMPLIFIER_GAIN_CB, MAX_BATH_TEMP_MK,
    MAX_GAIN_BANDWIDTH_MHZ, MAX_KITWPA_LATENCY_NS, MAX_KITWPA_SPECTRAL_POINTS,
    MAX_NOISE_TEMPERATURE_MK, MIN_AMPLIFIER_GAIN_CB, MIN_BATH_TEMP_MK, MIN_CENTER_FREQ_MHZ,
    MIN_GAIN_BANDWIDTH_MHZ, MIN_KITWPA_SPECTRAL_POINTS, MIN_NOISE_TEMPERATURE_MK,
    PROFILE_GRANULAR_ALUMINUM_GRAL, PROFILE_HIGH_TC_YBC_CUPRATE,
    PROFILE_NBTIN_DISPERSION_ENGINEERED, PROFILE_VANADIUM_SILICON_V3SI,
};

pub mod superconducting_gravimeter;
pub use superconducting_gravimeter::{
    make_test_gravimeter_node, LevitationFieldCalibrationEntry,
    SuperconductingGravimeterDescriptor, SuperconductingGravimeterEngine,
    SuperconductingGravimeterError, TidalGravimetricTelemetryEntry,
    DOMAIN_SUPERCONDUCTING_GRAVIMETER, DOMAIN_SUPERCONDUCTING_GRAVIMETER_STR,
    FLAG_ALL_GRAVIMETER_STAGES, FLAG_GRAVIMETER_SEALED, FLAG_GRAVIMETER_STATE_LATCHED,
    FLAG_LEVITATION_FIELD_CALIBRATED, FLAG_TIDAL_GRAVIMETRIC_MEASURED,
    MAX_COMMON_MODE_REJECTION_DB, MAX_GRAVIMETER_SAMPLES, MAX_GRAVITATIONAL_SENSITIVITY_NANO_G,
    MAX_LEVITATION_CURRENT_MILLIAMP, MAX_OPERATING_TEMP_MILLIKELVIN, MAX_SEISMIC_ISOLATION_DB,
    MAX_SUPERCONDUCTING_GRAVIMETER_LATENCY_NS, MIN_COMMON_MODE_REJECTION_DB,
    MIN_GRAVIMETER_SAMPLES, MIN_GRAVITATIONAL_SENSITIVITY_NANO_G, MIN_LEVITATION_CURRENT_MILLIAMP,
    MIN_OPERATING_TEMP_MILLIKELVIN, MIN_SEISMIC_ISOLATION_DB, PROFILE_HIGH_TC_YBCO_MAGNETIC_TRAP,
    PROFILE_HYBRID_OPTOMECHANICAL_SQUID, PROFILE_LEAD_COATED_SAPPHIRE_TEST_MASS,
    PROFILE_NIOBIUM_MEISSNER_SPHERE, SUPERCONDUCTING_GRAVIMETER_MAGIC,
    SUPERCONDUCTING_GRAVIMETER_VERSION, SUPERCONDUCTING_GRAVIMETER_WIRE_LEN,
};

pub mod molecular_ion_clock;
pub use molecular_ion_clock::{
    make_test_clock_node, IonTrapPotentialCalibrationEntry, MolecularIonClockDescriptor,
    MolecularIonClockEngine, MolecularIonClockError, RelativisticRedshiftTelemetryEntry,
    DOMAIN_MOLECULAR_ION_CLOCK, DOMAIN_MOLECULAR_ION_CLOCK_STR, FLAG_ALL_CLOCK_STAGES,
    FLAG_ION_TRAP_POTENTIAL_CALIBRATED, FLAG_MOLECULAR_CLOCK_SEALED,
    FLAG_RELATIVISTIC_GEODESY_LATCHED, FLAG_VIBRATIONAL_CLOCK_TRANSITION_RESOLVED,
    MAX_CLOCK_CARRIER_THZ, MAX_CLOCK_COHERENCE_MS, MAX_FRACTIONAL_INSTABILITY_1E19,
    MAX_MOLECULAR_CLOCK_LATENCY_NS, MAX_REDSHIFT_SENSITIVITY_CM, MAX_TRAPPED_MOLECULAR_IONS,
    MAX_UHV_PRESSURE_PICO_TORR, MIN_CLOCK_CARRIER_THZ, MIN_CLOCK_COHERENCE_MS,
    MIN_FRACTIONAL_INSTABILITY_1E19, MIN_REDSHIFT_SENSITIVITY_CM, MIN_TRAPPED_MOLECULAR_IONS,
    MIN_UHV_PRESSURE_PICO_TORR, MOLECULAR_ION_CLOCK_MAGIC, MOLECULAR_ION_CLOCK_VERSION,
    MOLECULAR_ION_CLOCK_WIRE_LEN, PROFILE_CALCIUM_HYDRIDE_CAH_PLUS,
    PROFILE_LUTETIUM_ION_LU_PLUS_MULTIPOLE, PROFILE_NITROGEN_ION_N2_PLUS_RAMAN,
    PROFILE_STRONTIUM_FLUORIDE_SRF_PLUS,
};

pub mod cold_atom_gradiometer;
pub use cold_atom_gradiometer::{
    make_test_gradiometer_node, ColdAtomGradiometerDescriptor, ColdAtomGradiometerEngine,
    ColdAtomGradiometerError, ColdAtomTrapCalibrationEntry, GravityGradiometerTelemetryEntry,
    COLD_ATOM_GRADIOMETER_MAGIC, COLD_ATOM_GRADIOMETER_VERSION, COLD_ATOM_GRADIOMETER_WIRE_LEN,
    DOMAIN_COLD_ATOM_GRADIOMETER, DOMAIN_COLD_ATOM_GRADIOMETER_STR, FLAG_ALL_COLD_ATOM_STAGES,
    FLAG_COLD_ATOM_GRADIOMETER_SEALED, FLAG_COLD_ATOM_GRADIOMETER_STATE_LATCHED,
    FLAG_COLD_ATOM_TRAP_CALIBRATED, FLAG_GRAVITY_GRADIENT_RESOLVED, MAX_BASELINE_SEPARATION_CM,
    MAX_COLD_ATOM_LATENCY_NS, MAX_ENSEMBLE_TEMPERATURE_NK, MAX_GRADIOMETER_SHOTS,
    MAX_GRAVITY_GRADIENT_MILLI_EOTVOS, MAX_INTERFEROMETER_CONTRAST_PERMILLE,
    MAX_INTERROGATION_TIME_MS, MIN_BASELINE_SEPARATION_CM, MIN_ENSEMBLE_TEMPERATURE_NK,
    MIN_GRADIOMETER_SHOTS, MIN_GRAVITY_GRADIENT_MILLI_EOTVOS, MIN_INTERFEROMETER_CONTRAST_PERMILLE,
    MIN_INTERROGATION_TIME_MS, PROFILE_CESIUM_133_MICROGRAVITY_DROP_TOWER,
    PROFILE_POTASSIUM_39_DUAL_SPECIES_EP, PROFILE_RUBIDIUM_87_RAMAN_GRADIOMETER,
    PROFILE_STRONTIUM_88_BRAGG_LARGE_MOMENTUM,
};

pub mod quantum_inertial_navigation;
pub use quantum_inertial_navigation::{
    make_test_inertial_node, InertialTrajectoryTrackingEntry, QuantumInertialNavigationDescriptor,
    QuantumInertialNavigationEngine, QuantumInertialNavigationError,
    SuperconductingTestMassCalibrationEntry, DOMAIN_QUANTUM_INERTIAL_NAVIGATION,
    DOMAIN_QUANTUM_INERTIAL_NAVIGATION_STR, FLAG_ALL_INERTIAL_STAGES,
    FLAG_INERTIAL_DESCRIPTOR_SEALED, FLAG_NAVIGATION_SOLUTION_LATCHED,
    FLAG_SUPERCONDUCTING_TEST_MASS_INITIALIZED, FLAG_TRIAXIAL_ACCELERATION_TRACKED,
    MAX_ACCEL_SENSITIVITY_NANO_G, MAX_AMBIENT_TEMPERATURE_MK, MAX_INERTIAL_LATENCY_NS,
    MAX_INERTIAL_SENSING_NODES, MAX_MECHANICAL_FREQ_HZ, MAX_MECHANICAL_Q_FACTOR,
    MAX_OPTICAL_CAV_FINESSE, MAX_POSITION_DRIFT_NM_PER_S, MIN_ACCEL_SENSITIVITY_NANO_G,
    MIN_AMBIENT_TEMPERATURE_MK, MIN_INERTIAL_SENSING_NODES, MIN_MECHANICAL_FREQ_HZ,
    MIN_MECHANICAL_Q_FACTOR, MIN_OPTICAL_CAV_FINESSE, MIN_POSITION_DRIFT_NM_PER_S,
    PROFILE_FUSED_SILICA_MONOLITHIC_PENDULUM, PROFILE_LEVITATED_NANOPARTICLE_PAUL_TRAP,
    PROFILE_NIOBIUM_SUPERCONDUCTING_CAVITY, PROFILE_SILICON_OPTOMECHANICAL_CRYSTAL,
    QUANTUM_INERTIAL_NAVIGATION_MAGIC, QUANTUM_INERTIAL_NAVIGATION_VERSION,
    QUANTUM_INERTIAL_NAVIGATION_WIRE_LEN,
};

pub mod superconducting_fluxonium;
pub use superconducting_fluxonium::{
    make_test_fluxonium_node, FluxoniumCoherenceTelemetryEntry, FluxoniumRegisterCalibrationEntry,
    SuperconductingFluxoniumDescriptor, SuperconductingFluxoniumEngine,
    SuperconductingFluxoniumError, DOMAIN_SUPERCONDUCTING_FLUXONIUM,
    DOMAIN_SUPERCONDUCTING_FLUXONIUM_STR, FLAG_ALL_FLUXONIUM_STAGES,
    FLAG_DISPERSIVE_READOUT_RESOLVED, FLAG_FLUXONIUM_ARRAY_BIASED,
    FLAG_FLUXONIUM_DESCRIPTOR_SEALED, FLAG_FLUXONIUM_STATE_LATCHED, MAX_EXTERNAL_FLUX_MILLIFLUX,
    MAX_FLUXONIUM_FREQ_MHZ, MAX_FLUXONIUM_GATE_FIDELITY_PERMILLE, MAX_FLUXONIUM_LATENCY_NS,
    MAX_FLUXONIUM_SITES, MAX_FLUXONIUM_T1_US, MAX_FLUXONIUM_T2_US, MAX_SUPERINDUCTANCE_NH,
    MIN_EXTERNAL_FLUX_MILLIFLUX, MIN_FLUXONIUM_FREQ_MHZ, MIN_FLUXONIUM_GATE_FIDELITY_PERMILLE,
    MIN_FLUXONIUM_SITES, MIN_FLUXONIUM_T1_US, MIN_FLUXONIUM_T2_US, MIN_SUPERINDUCTANCE_NH,
    PROFILE_BLOUNT_INDUCTOR_3D_CAVITY, PROFILE_DISORDERED_SUPERCONDUCTOR_NB_N,
    PROFILE_JOSEPHSON_JUNCTION_ARRAY_FLUXONIUM, PROFILE_PROTECTED_0_PI_QUBIT_CIRCUIT,
    SUPERCONDUCTING_FLUXONIUM_MAGIC, SUPERCONDUCTING_FLUXONIUM_VERSION,
    SUPERCONDUCTING_FLUXONIUM_WIRE_LEN,
};

pub mod nanosquid_magnetometer;
pub use nanosquid_magnetometer::{
    make_test_nanosquid_node, NanoscaleMagneticFluxEntry, NanosquidCalibrationEntry,
    NanosquidMagnetometerDescriptor, NanosquidMagnetometerEngine, NanosquidMagnetometerError,
    DOMAIN_NANOSQUID_MAGNETOMETER, DOMAIN_NANOSQUID_MAGNETOMETER_STR, FLAG_ALL_NANOSQUID_STAGES,
    FLAG_MAGNETIC_FLUX_SCANNED, FLAG_NANOSQUID_ARRAY_BIASED, FLAG_NANOSQUID_DESCRIPTOR_SEALED,
    FLAG_SCANNING_MESH_LATCHED, MAX_CRITICAL_CURRENT_UA, MAX_FIELD_SENSITIVITY_PT,
    MAX_FLUX_SENSITIVITY_NPHI0, MAX_LOOP_DIAMETER_NM, MAX_NANOSQUID_LATENCY_NS,
    MAX_SCAN_CLEARANCE_NM, MAX_SCAN_PIXELS, MAX_SPIN_SENSITIVITY_BOHR, MIN_CRITICAL_CURRENT_UA,
    MIN_FIELD_SENSITIVITY_PT, MIN_FLUX_SENSITIVITY_NPHI0, MIN_LOOP_DIAMETER_NM,
    MIN_SCAN_CLEARANCE_NM, MIN_SCAN_PIXELS, MIN_SPIN_SENSITIVITY_BOHR,
    NANOSQUID_MAGNETOMETER_MAGIC, NANOSQUID_MAGNETOMETER_VERSION, NANOSQUID_MAGNETOMETER_WIRE_LEN,
    PROFILE_HIGH_TC_YBCO_GRAIN_BOUNDARY_SQUID, PROFILE_PLANAR_NB_NANOSQUID_ARRAY,
    PROFILE_QUARTZ_CAPILLARY_SQUID_ON_TIP, PROFILE_TOPOLOGICAL_VORTEX_MICROSCOPY_PROBE,
};

pub mod cpw_tls_spectroscopy;
pub use cpw_tls_spectroscopy::{
    make_test_cpw_node, CpwSegmentCalibrationEntry, CpwTlsSpectroscopyDescriptor,
    CpwTlsSpectroscopyEngine, CpwTlsSpectroscopyError, TlsSpectroscopyTelemetryEntry,
    DOMAIN_SUPERCONDUCTING_CPW_TLS, DOMAIN_SUPERCONDUCTING_CPW_TLS_STR, FLAG_ALL_CPW_STAGES,
    FLAG_CPW_DESCRIPTOR_SEALED, FLAG_CPW_GEOMETRY_CALIBRATED, FLAG_CPW_MESH_STATE_LATCHED,
    FLAG_TLS_SPECTROSCOPY_MEASURED, MAX_CIRCULATING_CENTI_PHOTONS, MAX_CPW_LATENCY_NS,
    MAX_CPW_SEGMENTS, MAX_INTERNAL_Q_THOUSANDS, MAX_MIXING_CHAMBER_TEMP_MK, MAX_RESONANCE_FREQ_MHZ,
    MAX_SATURATION_FIELD_V_PER_M, MAX_TLS_LOSS_TANGENT_SCALED, MIN_CIRCULATING_CENTI_PHOTONS,
    MIN_CPW_SEGMENTS, MIN_INTERNAL_Q_THOUSANDS, MIN_MIXING_CHAMBER_TEMP_MK, MIN_RESONANCE_FREQ_MHZ,
    MIN_SATURATION_FIELD_V_PER_M, MIN_TLS_LOSS_TANGENT_SCALED,
    PROFILE_ALUMINUM_ON_SILICON_TLS_SATURATION, PROFILE_NIOBIUM_ON_SAPPHIRE_HIGH_Q,
    PROFILE_TANTALUM_ON_SAPPHIRE_COHERENCE_BUS, PROFILE_TITANIUM_NITRIDE_KID_LOW_LOSS,
    SUPERCONDUCTING_CPW_TLS_MAGIC, SUPERCONDUCTING_CPW_TLS_VERSION,
    SUPERCONDUCTING_CPW_TLS_WIRE_LEN,
};

pub mod superconducting_sqif_receiver;
pub use superconducting_sqif_receiver::{
    make_test_sqif_node, SqifCellCalibrationEntry, SqifRfSpectroscopyOutput,
    SqifRfSpectroscopyTelemetryEntry, SuperconductingSqifDescriptor, SuperconductingSqifEngine,
    SuperconductingSqifError, DOMAIN_SUPERCONDUCTING_SQIF, DOMAIN_SUPERCONDUCTING_SQIF_STR,
    FLAG_ALL_SQIF_STAGES, FLAG_MAGNETIC_RESPONSE_VOLTAGE_MEASURED,
    FLAG_SQIF_ARRAY_DISTRIBUTION_CALIBRATED, FLAG_SQIF_DESCRIPTOR_SEALED,
    FLAG_SQIF_MESH_STATE_LATCHED, MAX_DYNAMIC_RANGE_DB, MAX_NOISE_TEMP_MK, MAX_RF_BANDWIDTH_MHZ,
    MAX_SQIF_CELLS, MAX_SQIF_LATENCY_NS, MAX_SQIF_SENSITIVITY_FT, MAX_SQIF_TEMP_MK,
    MAX_TRANSFER_VOLTAGE_UV, MIN_DYNAMIC_RANGE_DB, MIN_NOISE_TEMP_MK, MIN_RF_BANDWIDTH_MHZ,
    MIN_SQIF_CELLS, MIN_SQIF_SENSITIVITY_FT, MIN_SQIF_TEMP_MK, MIN_TRANSFER_VOLTAGE_UV,
    PROFILE_DIFFERENTIAL_BALANCED_RF_SQIF, PROFILE_HIGH_TC_YBCO_BIEXPONENTIAL_SQIF,
    PROFILE_SERIES_PARALLEL_2D_SQIF_ARRAY, PROFILE_SUB_KELVIN_WIDEBAND_E_FIELD_SQIF,
    SUPERCONDUCTING_SQIF_MAGIC, SUPERCONDUCTING_SQIF_VERSION, SUPERCONDUCTING_SQIF_WIRE_LEN,
};

pub mod ferromagnetic_magnon_interface;
pub use ferromagnetic_magnon_interface::{
    make_test_magnon_node, FerromagneticMagnonDescriptor, FerromagneticMagnonEngine,
    FerromagneticMagnonError, MagnonJunctionCalibrationEntry, MagnonSpectroscopyOutput,
    MagnonSpectroscopyTelemetryEntry, DOMAIN_FERROMAGNETIC_MAGNON, DOMAIN_FERROMAGNETIC_MAGNON_STR,
    FERROMAGNETIC_MAGNON_MAGIC, FERROMAGNETIC_MAGNON_VERSION, FERROMAGNETIC_MAGNON_WIRE_LEN,
    FLAG_ALL_MAGNON_STAGES, FLAG_FERROMAGNETIC_SPECTROSCOPY_MEASURED,
    FLAG_MAGNON_DESCRIPTOR_SEALED, FLAG_MAGNON_JUNCTION_CALIBRATED, FLAG_MAGNON_MESH_STATE_LATCHED,
    MAX_FERROMAGNETIC_DAMPING_PPM, MAX_KITTEL_FREQUENCY_MHZ, MAX_MAGNON_COHERENCE_TIME_NS,
    MAX_MAGNON_JUNCTIONS, MAX_MAGNON_LATENCY_NS, MAX_MAGNON_QUBIT_COUPLING_G_MHZ,
    MAX_MAGNON_TEMP_MK, MIN_FERROMAGNETIC_DAMPING_PPM, MIN_KITTEL_FREQUENCY_MHZ,
    MIN_MAGNON_COHERENCE_TIME_NS, MIN_MAGNON_JUNCTIONS, MIN_MAGNON_QUBIT_COUPLING_G_MHZ,
    MIN_MAGNON_TEMP_MK, MIN_SPIN_WAVE_FIDELITY_PERMILLE, PROFILE_FERROMAGNETIC_KITTEL_TRANSDUCER,
    PROFILE_ON_CHIP_COPLANAR_MAGNON_BUS, PROFILE_SUB_KELVIN_MAGNON_ENTANGLER,
    PROFILE_YIG_SPHERE_TRANSMON_DISPERSIVE,
};

pub mod josephson_parametric_converter;
pub use josephson_parametric_converter::{
    make_test_jpc_node, JosephsonParametricConverterDescriptor, JosephsonParametricConverterEngine,
    JosephsonParametricConverterError, JpcChannelCalibrationEntry, JpcParametricOutput,
    JpcParametricTelemetryEntry, DOMAIN_JOSEPHSON_PARAMETRIC_CONVERTER,
    DOMAIN_JOSEPHSON_PARAMETRIC_CONVERTER_STR, FLAG_ALL_JPC_STAGES, FLAG_JPC_DESCRIPTOR_SEALED,
    FLAG_JPC_MESH_STATE_LATCHED, FLAG_JPC_MULTIPLEX_CALIBRATED, FLAG_JPC_PARAMETRIC_MEASURED,
    JOSEPHSON_PARAMETRIC_CONVERTER_MAGIC, JOSEPHSON_PARAMETRIC_CONVERTER_VERSION,
    JOSEPHSON_PARAMETRIC_CONVERTER_WIRE_LEN, MAX_ADDED_NOISE_MILLIPHOTONS, MAX_IDLER_FREQUENCY_MHZ,
    MAX_INSTANTANEOUS_BANDWIDTH_MHZ, MAX_JPC_CHANNELS, MAX_JPC_LATENCY_NS, MAX_PARAMETRIC_GAIN_CB,
    MAX_SATURATION_POWER_DBM_NEG, MAX_SIGNAL_FREQUENCY_MHZ, MIN_ADDED_NOISE_MILLIPHOTONS,
    MIN_IDLER_FREQUENCY_MHZ, MIN_INSTANTANEOUS_BANDWIDTH_MHZ, MIN_JPC_CHANNELS,
    MIN_PARAMETRIC_GAIN_CB, MIN_SATURATION_POWER_DBM_NEG, MIN_SIGNAL_FREQUENCY_MHZ,
    PROFILE_FREQUENCY_MULTIPLEXED_KINETIC_INDUCTANCE, PROFILE_LUMPED_ELEMENT_RING_MODULATOR_JPC,
    PROFILE_NON_RECIPROCAL_FOUR_WAVE_PARAMETRIC_CONVERTER,
    PROFILE_TRAVELING_WAVE_SNAIL_PARAMETRIC_CONVERTER,
};

pub mod kinetic_inductance_magnetometer;
pub use kinetic_inductance_magnetometer::{
    make_test_kim_node, KimQuasiparticleOutput, KimQuasiparticleTelemetryEntry,
    KimSensorCalibrationEntry, KineticInductanceMagnetometerDescriptor,
    KineticInductanceMagnetometerEngine, KineticInductanceMagnetometerError,
    DOMAIN_KINETIC_INDUCTANCE_MAGNETOMETER, DOMAIN_KINETIC_INDUCTANCE_MAGNETOMETER_STR,
    FLAG_ALL_KIM_STAGES, FLAG_KIM_ARRAY_CALIBRATED, FLAG_KIM_DESCRIPTOR_SEALED,
    FLAG_KIM_MESH_STATE_LATCHED, FLAG_QUASIPARTICLE_RELAXATION_MEASURED,
    KINETIC_INDUCTANCE_MAGNETOMETER_MAGIC, KINETIC_INDUCTANCE_MAGNETOMETER_VERSION,
    KINETIC_INDUCTANCE_MAGNETOMETER_WIRE_LEN, MAX_KIM_LATENCY_NS, MAX_KIM_OPERATING_TEMP_MK,
    MAX_KIM_READOUT_FIDELITY_PERMILLE, MAX_KIM_SENSORS, MAX_MAGNETIC_SENSITIVITY_FT,
    MAX_QUASIPARTICLE_RELAXATION_US, MAX_RECOMBINATION_RATE_MHZ, MAX_SURFACE_INDUCTANCE_PH_SQ,
    MIN_KIM_OPERATING_TEMP_MK, MIN_KIM_READOUT_FIDELITY_PERMILLE, MIN_KIM_SENSORS,
    MIN_MAGNETIC_SENSITIVITY_FT, MIN_QUASIPARTICLE_RELAXATION_US, MIN_RECOMBINATION_RATE_MHZ,
    MIN_SURFACE_INDUCTANCE_PH_SQ, PROFILE_DISORDERED_NBN_KINETIC_INDUCTANCE_ARRAY,
    PROFILE_FREQUENCY_MULTIPLEXED_KID_MAGNETOMETER, PROFILE_GRANULAR_ALUMINUM_HIGH_IMPEDANCE_KIM,
    PROFILE_NON_EQUILIBRIUM_QUASIPARTICLE_TRAP_MESH,
};

pub mod josephson_parametric_amplifier;
pub use josephson_parametric_amplifier::{
    make_test_jpa_node, JosephsonParametricAmplifierDescriptor, JosephsonParametricAmplifierEngine,
    JosephsonParametricAmplifierError, JpaResonatorCalibrationEntry, JpaSqueezingOutput,
    JpaSqueezingTelemetryEntry, DOMAIN_JOSEPHSON_PARAMETRIC_AMPLIFIER,
    DOMAIN_JOSEPHSON_PARAMETRIC_AMPLIFIER_STR, FLAG_ALL_JPA_STAGES, FLAG_JPA_DESCRIPTOR_SEALED,
    FLAG_JPA_RESONATOR_CALIBRATED, FLAG_JPA_STATE_LATCHED, FLAG_SQUEEZING_AND_GAIN_MEASURED,
    JOSEPHSON_PARAMETRIC_AMPLIFIER_MAGIC, JOSEPHSON_PARAMETRIC_AMPLIFIER_VERSION,
    JOSEPHSON_PARAMETRIC_AMPLIFIER_WIRE_LEN, MAX_JPA_BANDWIDTH_MHZ, MAX_JPA_GAIN_CENTIDB,
    MAX_JPA_JUNCTION_COUNT, MAX_JPA_LATENCY_NS, MAX_JPA_OPERATING_TEMP_MK,
    MAX_JPA_PUMP_FREQUENCY_MHZ, MAX_JPA_QUANTUM_EFFICIENCY_PERMILLE, MAX_JPA_SQUEEZING_CENTIDB,
    MIN_JPA_BANDWIDTH_MHZ, MIN_JPA_GAIN_CENTIDB, MIN_JPA_JUNCTION_COUNT, MIN_JPA_OPERATING_TEMP_MK,
    MIN_JPA_PUMP_FREQUENCY_MHZ, MIN_JPA_QUANTUM_EFFICIENCY_PERMILLE, MIN_JPA_SQUEEZING_CENTIDB,
    PROFILE_DUAL_PUMP_WIDEBAND_SQUEEZED_VACUUM_SOURCE, PROFILE_RESONANT_FLUX_DRIVEN_SQUID_JPA,
    PROFILE_SNAIL_PARAMETRIC_AMPLIFIER_KERR_FREE,
    PROFILE_TRAVELING_WAVE_PARAMETRIC_AMPLIFIER_JTWPA,
};

pub mod hot_electron_bolometer_receiver;
pub use hot_electron_bolometer_receiver::{
    make_test_heb_node, HebChannelCalibrationEntry, HebNoiseOutput, HebNoiseTelemetryEntry,
    HotElectronBolometerDescriptor, HotElectronBolometerEngine, HotElectronBolometerError,
    DOMAIN_HOT_ELECTRON_BOLOMETER, DOMAIN_HOT_ELECTRON_BOLOMETER_STR, FLAG_ALL_HEB_STAGES,
    FLAG_HEB_CHANNELS_CALIBRATED, FLAG_HEB_DESCRIPTOR_SEALED,
    FLAG_HEB_NOISE_AND_BANDWIDTH_MEASURED, FLAG_HEB_STATE_LATCHED, HOT_ELECTRON_BOLOMETER_MAGIC,
    HOT_ELECTRON_BOLOMETER_VERSION, HOT_ELECTRON_BOLOMETER_WIRE_LEN,
    MAX_HEB_HETERODYNE_FIDELITY_PERMILLE, MAX_HEB_IF_BANDWIDTH_MHZ, MAX_HEB_LATENCY_NS,
    MAX_HEB_LO_PUMP_POWER_NW, MAX_HEB_NOISE_TEMP_K, MAX_HEB_OPERATING_TEMP_MK,
    MAX_HEB_RECEIVER_CHANNELS, MAX_HEB_RF_CARRIER_GHZ, MIN_HEB_HETERODYNE_FIDELITY_PERMILLE,
    MIN_HEB_IF_BANDWIDTH_MHZ, MIN_HEB_LO_PUMP_POWER_NW, MIN_HEB_NOISE_TEMP_K,
    MIN_HEB_OPERATING_TEMP_MK, MIN_HEB_RECEIVER_CHANNELS, MIN_HEB_RF_CARRIER_GHZ,
    PROFILE_DIFFUSION_COOLED_ALUMINUM_SUB_THZ_HEB,
    PROFILE_FREQUENCY_MULTIPLEXED_FOCAL_PLANE_HEB_ARRAY,
    PROFILE_QUANTUM_LIMITED_TERAHERTZ_HETERODYNE_SPECTROMETER,
    PROFILE_ULTRATHIN_NBN_PHONON_COOLED_HEB,
};

pub mod transition_edge_sensor_receiver;
pub use transition_edge_sensor_receiver::{
    make_test_tes_node, TesChannelCalibrationEntry, TesResolutionOutput,
    TesResolutionTelemetryEntry, TransitionEdgeSensorDescriptor, TransitionEdgeSensorEngine,
    TransitionEdgeSensorError, DOMAIN_TRANSITION_EDGE_SENSOR, DOMAIN_TRANSITION_EDGE_SENSOR_STR,
    FLAG_ALL_TES_STAGES, FLAG_TES_CHANNELS_CALIBRATED, FLAG_TES_DESCRIPTOR_SEALED,
    FLAG_TES_ENERGY_RESOLUTION_MEASURED, FLAG_TES_STATE_LATCHED, MAX_TES_BIAS_CURRENT_UA,
    MAX_TES_ENERGY_RESOLUTION_CENTI_EV, MAX_TES_LATENCY_NS, MAX_TES_OPERATING_TEMP_MK,
    MAX_TES_PNR_FIDELITY_PERMILLE, MAX_TES_SENSOR_CHANNELS, MAX_TES_TIME_CONSTANT_US,
    MAX_TES_TRANSITION_TEMP_MK, MIN_TES_BIAS_CURRENT_UA, MIN_TES_ENERGY_RESOLUTION_CENTI_EV,
    MIN_TES_OPERATING_TEMP_MK, MIN_TES_PNR_FIDELITY_PERMILLE, MIN_TES_SENSOR_CHANNELS,
    MIN_TES_TIME_CONSTANT_US, MIN_TES_TRANSITION_TEMP_MK,
    PROFILE_FREQUENCY_MULTIPLEXED_SQUID_TES_FOCAL_PLANE_ARRAY,
    PROFILE_MOLYBDENUM_COPPER_BIPOLAR_MICROCALORIMETER_TES,
    PROFILE_TITANIUM_GOLD_PROXIMITY_BILAYER_TES, PROFILE_TUNGSTEN_W_OPTICAL_SINGLE_PHOTON_TES,
    TRANSITION_EDGE_SENSOR_MAGIC, TRANSITION_EDGE_SENSOR_VERSION, TRANSITION_EDGE_SENSOR_WIRE_LEN,
};

pub mod eit_rydberg_electrometry;
pub use eit_rydberg_electrometry::{
    make_test_eit_rydberg_node, EitRydbergCalibrationEntry, EitRydbergElectrometryDescriptor,
    EitRydbergElectrometryEngine, EitRydbergError, EitRydbergTelemetryEntry,
    EitRydbergTelemetryOutput, DOMAIN_EIT_RYDBERG_ELECTROMETRY,
    DOMAIN_EIT_RYDBERG_ELECTROMETRY_STR, EIT_RYDBERG_ELECTROMETRY_MAGIC,
    EIT_RYDBERG_ELECTROMETRY_VERSION, EIT_RYDBERG_ELECTROMETRY_WIRE_LEN,
    FLAG_ALL_EIT_RYDBERG_STAGES, FLAG_EIT_RYDBERG_AUTLER_TOWNES_MEASURED,
    FLAG_EIT_RYDBERG_CALIBRATED, FLAG_EIT_RYDBERG_DESCRIPTOR_SEALED,
    FLAG_EIT_RYDBERG_STATE_LATCHED, MAX_EIT_RYDBERG_AUTLER_TOWNES_KHZ, MAX_EIT_RYDBERG_CHANNELS,
    MAX_EIT_RYDBERG_EFIELD_UV_PER_CM, MAX_EIT_RYDBERG_LATENCY_NS, MAX_EIT_RYDBERG_PRINCIPAL_N,
    MAX_EIT_RYDBERG_RABI_FREQ_MHZ, MAX_EIT_RYDBERG_TEMP_MK,
    MAX_EIT_RYDBERG_TRANSDUCTION_FIDELITY_PERMILLE, MAX_EIT_RYDBERG_WAVELENGTH_PM,
    MIN_EIT_RYDBERG_AUTLER_TOWNES_KHZ, MIN_EIT_RYDBERG_CHANNELS, MIN_EIT_RYDBERG_EFIELD_UV_PER_CM,
    MIN_EIT_RYDBERG_PRINCIPAL_N, MIN_EIT_RYDBERG_RABI_FREQ_MHZ, MIN_EIT_RYDBERG_TEMP_MK,
    MIN_EIT_RYDBERG_TRANSDUCTION_FIDELITY_PERMILLE, MIN_EIT_RYDBERG_WAVELENGTH_PM,
    PROFILE_CESIUM_133_D1_HIGH_PRINCIPAL_QUANTUM_LATTICE,
    PROFILE_HOLLOW_CORE_PHOTONIC_CRYSTAL_FIBER_RYDBERG_CELL,
    PROFILE_RUBIDIUM_87_D2_RYDBERG_EIT_VAPOR_CELL,
    PROFILE_STRONTIUM_88_ALKALINE_EARTH_RYDBERG_ARRAY,
};

pub mod molmer_sorensen_gate;
pub use molmer_sorensen_gate::{
    make_test_molmer_sorensen_node, MolmerSorensenError, MolmerSorensenGateDescriptor,
    MolmerSorensenGateEngine, MolmerSorensenGateTelemetryEntry,
    MolmerSorensenQubitCalibrationEntry, MolmerSorensenTelemetryOutput,
    DOMAIN_MOLMER_SORENSEN_GATE, DOMAIN_MOLMER_SORENSEN_GATE_STR, FLAG_ALL_MS_STAGES,
    FLAG_MS_DESCRIPTOR_SEALED, FLAG_MS_GATE_DYNAMICS_MEASURED, FLAG_MS_MOTIONAL_MODES_CALIBRATED,
    FLAG_MS_STATE_LATCHED, MAX_MS_ENTANGLEMENT_FIDELITY_PERMILLE, MAX_MS_GATE_DURATION_US,
    MAX_MS_HEATING_RATE_QUANTA_S, MAX_MS_LAMB_DICKE_PERMILLE, MAX_MS_LATENCY_NS,
    MAX_MS_QUBIT_PAIRS, MAX_MS_SECULAR_FREQ_KHZ, MAX_MS_TRAP_TEMP_MK,
    MIN_MS_ENTANGLEMENT_FIDELITY_PERMILLE, MIN_MS_GATE_DURATION_US, MIN_MS_LAMB_DICKE_PERMILLE,
    MIN_MS_QUBIT_PAIRS, MIN_MS_SECULAR_FREQ_KHZ, MIN_MS_TRAP_TEMP_MK, MOLMER_SORENSEN_GATE_MAGIC,
    MOLMER_SORENSEN_GATE_VERSION, MOLMER_SORENSEN_GATE_WIRE_LEN,
    PROFILE_BARIUM_133_OPTICAL_CLOCK_METROLOGY_TRAP,
    PROFILE_BERYLLIUM_9_FAST_TRANSPORT_SHUTTLING_MESH,
    PROFILE_CALCIUM_40_SURFACE_ELECTRODE_PAUL_TRAP, PROFILE_YTTERBIUM_171_HYPERFINE_CRYOGENIC_TRAP,
};

// ============================================================================
// 1. TRAFFIC CLASSES & 16-BYTE HNX v3 SHORT HEADER (ADR-005 & ADR-309)
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum TrafficClass {
    P0Control = 0, // POOL_0_CONTROL: ACK, PING, CRYPTO_MAHE, OP_CANCEL, OP_RECEIPT, EPOCH_DESYNC
    P1RealtimeRpc = 1, // POOL_1_REALTIME_RPC: Unary GET / ACT (OP_REQUEST, OP_RESPONSE, TASK_HANDLE)
    P2Interactive = 2, // POOL_2_INTERACTIVE: WATCH_DELTA, OP_PROGRESS, BADP PipelineBatch, FLOW_DEADLINE
    P3Bulk = 3,        // POOL_3_BULK_FLOW: FLOW_DATA, BLOB_BAO_SLICE, SYNC_CRDT_DELTA
}

impl TrafficClass {
    #[inline]
    pub const fn from_bits(bits: u8) -> Self {
        match bits & 0x03 {
            0 => Self::P0Control,
            1 => Self::P1RealtimeRpc,
            2 => Self::P2Interactive,
            _ => Self::P3Bulk,
        }
    }
}

/// 16-Byte HNX v3 Short Header (+ 16B AEAD Tag = 32B Total Overhead — Section 6.1, ADR-005 & ADR-309).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HnxShortHeaderV3 {
    pub key_phase: bool,
    pub spin_bit: bool,
    pub pn_byte_len: u8, // 1, 2, or 4 bytes
    pub traffic_class: TrafficClass,
    pub path_id: u8, // Independent Per-Path PN Space Identifier (0..=255)
    pub key_epoch_lo: u16,
    pub dcid: u64,
    pub truncated_pn: u32,
}

impl HnxShortHeaderV3 {
    pub const WIRE_SIZE: usize = 16;
    pub const AEAD_TAG_SIZE: usize = 16;
    pub const TOTAL_OVERHEAD: usize = 32;

    pub fn encode(&self, out: &mut [u8; 16]) {
        let pn_code = match self.pn_byte_len {
            1 => 0b00,
            2 => 0b01,
            _ => 0b10,
        };
        let flags = 0b0100_0000u8
            | ((self.key_phase as u8) << 5)
            | ((self.spin_bit as u8) << 4)
            | (pn_code << 2)
            | (self.traffic_class as u8);
        out[0] = flags;
        out[1] = self.path_id;
        out[2..4].copy_from_slice(&self.key_epoch_lo.to_be_bytes());
        out[4..12].copy_from_slice(&self.dcid.to_be_bytes());
        out[12..16].copy_from_slice(&self.truncated_pn.to_be_bytes());
    }

    pub fn decode(buf: &[u8; 16]) -> Result<Self, &'static str> {
        let flags = buf[0];
        if (flags >> 6) != 0b01 {
            return Err("Not an HNX v3 Short Header (expected Form=0, Fixed=1)");
        }
        let pn_byte_len = match (flags >> 2) & 0x03 {
            0 => 1,
            1 => 2,
            2 => 4,
            _ => return Err("Reserved PN length encoding 0b11"),
        };
        Ok(Self {
            key_phase: ((flags >> 5) & 1) != 0,
            spin_bit: ((flags >> 4) & 1) != 0,
            pn_byte_len,
            traffic_class: TrafficClass::from_bits(flags & 0x03),
            path_id: buf[1],
            key_epoch_lo: u16::from_be_bytes([buf[2], buf[3]]),
            dcid: u64::from_be_bytes([
                buf[4], buf[5], buf[6], buf[7], buf[8], buf[9], buf[10], buf[11],
            ]),
            truncated_pn: u32::from_be_bytes([buf[12], buf[13], buf[14], buf[15]]),
        })
    }

    /// Reconstruct full 62-bit Packet Number within `path_id`'s dedicated space (`ADR-309`).
    #[inline]
    pub fn reconstruct_full_pn(&self, largest_acked_on_path: u64) -> u64 {
        let expected = largest_acked_on_path.wrapping_add(1);
        let win = 1u64 << (self.pn_byte_len as u32 * 8);
        let half = win >> 1;
        let mask = win - 1;
        let candidate = (expected & !mask) | ((self.truncated_pn as u64) & mask);
        if candidate + half <= expected && candidate < (1u64 << 62) - win {
            candidate + win
        } else if candidate > expected + half && candidate >= win {
            candidate - win
        } else {
            candidate
        }
    }

    /// Return the 3 candidate Packet Numbers `(cand_0, cand_minus, cand_plus)` for trial-window recovery (`ADR-309`).
    #[inline]
    pub fn trial_window_candidates(&self, largest_acked_on_path: u64) -> [u64; 3] {
        let c0 = self.reconstruct_full_pn(largest_acked_on_path);
        let win = 1u64 << (self.pn_byte_len as u32 * 8);
        [c0, c0.saturating_sub(win), c0.saturating_add(win)]
    }

    /// Construct 96-bit AEAD nonce bound to `path_id` to prevent cross-path nonce reuse (`ADR-309`).
    #[inline]
    pub fn build_aead_nonce(&self, iv_96: &[u8; 12], full_pn: u64) -> [u8; 12] {
        let mut nonce = *iv_96;
        nonce[0] ^= self.path_id;
        let pn_bytes = full_pn.to_be_bytes();
        for i in 0..8 {
            nonce[4 + i] ^= pn_bytes[i];
        }
        nonce
    }
}

// ============================================================================
// 2. 4-POOL CLASS-PARTITIONED CREDIT POOLS (CPCP — ADR-311)
// ============================================================================

pub struct ClassCreditPools {
    pub max_credits: [u64; 4],
    pub consumed: [u64; 4],
}

impl ClassCreditPools {
    pub fn new_standard() -> Self {
        Self {
            // P0: 256 KiB, P1: 4 MiB, P2: 8 MiB, P3: 16 MiB
            max_credits: [262_144, 4_194_304, 8_388_608, 16_777_216],
            consumed: [0; 4],
        }
    }

    pub fn new_micro() -> Self {
        Self {
            // HyperII-Micro MCU profile (<= 48 KiB total RAM budget)
            max_credits: [8_192, 16_384, 16_384, 8_192],
            consumed: [0; 4],
        }
    }

    /// P3 Bulk traffic can never consume P0/P1/P2 reserved credits (Zero L7 Priority Inversion).
    pub fn try_acquire(&mut self, class: TrafficClass, bytes: u64) -> bool {
        let idx = class as usize;
        let next = self.consumed[idx].saturating_add(bytes);
        if next <= self.max_credits[idx] {
            self.consumed[idx] = next;
            true
        } else {
            false
        }
    }

    pub fn release(&mut self, class: TrafficClass, bytes: u64) {
        let idx = class as usize;
        self.consumed[idx] = self.consumed[idx].saturating_sub(bytes);
    }

    pub fn grant_cpcp_credit(&mut self, class: TrafficClass, new_max: u64) {
        let idx = class as usize;
        if new_max > self.max_credits[idx] {
            self.max_credits[idx] = new_max;
        }
    }
}

// ============================================================================
// 3. FENCED LEASE-IDEMPOTENCY PROTOCOL (FLIP — ADR-310)
// ============================================================================

#[derive(Debug, Clone)]
pub struct FlipRecord {
    pub params_digest: [u8; 32],
    pub highest_fencing_token: u64,
    pub lease_active: bool,
    pub completed_response_hash: Option<[u8; 32]>,
}

pub struct FlipGatekeeper {
    highest_authority_fence: u64,
    records: HashMap<u128, FlipRecord>,
}

#[derive(Debug, PartialEq, Eq)]
pub enum FlipDecision {
    ExecuteFirstTime { fencing_token: u64 },
    CoalesceInFlightLease { fencing_token: u64 },
    ReplayCachedResult([u8; 32]),
    RejectParameterMismatch,
    RejectStaleZombieFence { offered: u64, required_min: u64 },
}

impl FlipGatekeeper {
    pub fn new() -> Self {
        Self {
            highest_authority_fence: 0,
            records: HashMap::new(),
        }
    }

    pub fn check_and_fence(
        &mut self,
        idempotency_key: u128,
        params_digest: [u8; 32],
        fencing_token: u64,
    ) -> FlipDecision {
        if fencing_token < self.highest_authority_fence {
            return FlipDecision::RejectStaleZombieFence {
                offered: fencing_token,
                required_min: self.highest_authority_fence,
            };
        }
        self.highest_authority_fence = fencing_token;
        if let Some(rec) = self.records.get_mut(&idempotency_key) {
            if rec.params_digest != params_digest {
                return FlipDecision::RejectParameterMismatch;
            }
            if fencing_token < rec.highest_fencing_token {
                return FlipDecision::RejectStaleZombieFence {
                    offered: fencing_token,
                    required_min: rec.highest_fencing_token,
                };
            }
            rec.highest_fencing_token = fencing_token;
            if let Some(hash) = rec.completed_response_hash {
                return FlipDecision::ReplayCachedResult(hash);
            }
            if rec.lease_active {
                return FlipDecision::CoalesceInFlightLease { fencing_token };
            }
            rec.lease_active = true;
        } else {
            self.records.insert(
                idempotency_key,
                FlipRecord {
                    params_digest,
                    highest_fencing_token: fencing_token,
                    lease_active: true,
                    completed_response_hash: None,
                },
            );
        }
        FlipDecision::ExecuteFirstTime { fencing_token }
    }

    pub fn complete_execution(
        &mut self,
        idempotency_key: u128,
        fencing_token: u64,
        response_hash: [u8; 32],
    ) -> Result<(), &'static str> {
        let rec = self
            .records
            .get_mut(&idempotency_key)
            .ok_or("Unknown FLIP lease")?;
        if fencing_token < rec.highest_fencing_token {
            return Err("FENCE_REJECTED: Zombie replica attempted commit with stale fencing_token");
        }
        rec.lease_active = false;
        rec.completed_response_hash = Some(response_hash);
        Ok(())
    }
}

impl Default for FlipGatekeeper {
    fn default() -> Self {
        Self::new()
    }
}

// ============================================================================
// 4. DUAL-CLOCK ENVELOPE (ADR-320)
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DualClockEnvelope {
    pub remaining_budget_us: u32, // Relative monotonic microsecond budget (MessageEnvelopeV3 field 4)
    pub causal_hlc: u64, // Drift-bounded HLC: upper 48b wall_ms, lower 16b logical (field 5)
}

impl DualClockEnvelope {
    pub const MAX_HLC_DRIFT_MS: u64 = 500; // ±500 ms hard drift rejection bound

    pub fn new(budget_us: u32, wall_ms: u64) -> Self {
        Self {
            remaining_budget_us: budget_us,
            causal_hlc: wall_ms << 16,
        }
    }

    /// Deduct one-way network delay + local dwell time on CLOCK_MONOTONIC; immune to NTP skew.
    pub fn deduct_local_dwell_us(
        &mut self,
        elapsed_local_us: u32,
        one_way_net_us: u32,
    ) -> Result<(), &'static str> {
        let total = elapsed_local_us.saturating_add(one_way_net_us);
        if self.remaining_budget_us <= total {
            self.remaining_budget_us = 0;
            return Err("DEADLINE_BUDGET_EXPIRED");
        }
        self.remaining_budget_us -= total;
        Ok(())
    }

    /// Validate and advance `causal_hlc` with strict 500 ms drift rejection (`ADR-320`).
    pub fn observe_causal_hlc(&self, local_wall_ms: u64) -> Result<u64, &'static str> {
        let peer_wall_ms = self.causal_hlc >> 16;
        let peer_logical = self.causal_hlc & 0xFFFF;
        if peer_wall_ms > local_wall_ms + Self::MAX_HLC_DRIFT_MS {
            return Err("CLOCK_DRIFT_TOO_LARGE");
        }
        if local_wall_ms > peer_wall_ms {
            Ok(local_wall_ms << 16)
        } else {
            Ok((peer_wall_ms << 16) | ((peer_logical + 1) & 0xFFFF))
        }
    }
}

// ============================================================================
// 5. HCACHE ZERO-TRUST BLIND EDGE CACHE (Section 9.4 & ADR-012)
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HCacheManifest {
    pub service_hgei: HgeiV3,
    pub op_id: u32,
    pub params_hash: [u8; 32],
    pub content_id: [u8; 32], // BLAKE3 root of payload
    pub expires_utc_s: u64,
    pub origin_sig: [u8; 64],
}

impl HCacheManifest {
    pub fn canonical_bytes(&self) -> [u8; 108] {
        let mut out = [0u8; 108];
        out[0..32].copy_from_slice(&self.service_hgei.0);
        out[32..36].copy_from_slice(&self.op_id.to_le_bytes());
        out[36..68].copy_from_slice(&self.params_hash);
        out[68..100].copy_from_slice(&self.content_id);
        out[100..108].copy_from_slice(&self.expires_utc_s.to_le_bytes());
        out
    }

    pub fn sign_origin(
        service_hgei: HgeiV3,
        origin_sk: &[u8; 32],
        op_id: u32,
        params_hash: [u8; 32],
        payload: &[u8],
        expires_utc_s: u64,
    ) -> Self {
        let content_id = blake3_hash(payload);
        let mut m = Self {
            service_hgei,
            op_id,
            params_hash,
            content_id,
            expires_utc_s,
            origin_sig: [0u8; 64],
        };
        let body = m.canonical_bytes();
        m.origin_sig = DomainContext::HcacheBlindManifest.sign_domain(origin_sk, &body);
        m
    }

    /// Verified by untrusted Edge Relay (`Mode B`) or End Client without needing private keys.
    pub fn verify(&self, origin_pk: &[u8; 32], payload: &[u8], now_utc_s: u64) -> bool {
        if now_utc_s > self.expires_utc_s {
            return false;
        }
        let body = self.canonical_bytes();
        if !DomainContext::HcacheBlindManifest.verify_domain(origin_pk, &body, &self.origin_sig) {
            return false;
        }
        blake3_hash(payload) == self.content_id
    }
}

// ============================================================================
// 6. POST-PARTITION RECONNECT HERD SUPPRESSION (ADR-321)
// ============================================================================

/// Compute AWS-style decorrelated exponential reconnect jitter (`ADR-321`).
pub fn compute_decorrelated_jitter_ms(
    prev_sleep_ms: u32,
    server_load_factor: u8,
    deterministic_rand_u32: u32,
) -> u32 {
    let t_base = 25u32;
    let t_cap = 30_000u32;
    let upper = prev_sleep_ms.saturating_mul(3).max(t_base + 1);
    let span = upper - t_base;
    let mut sleep = t_base + (deterministic_rand_u32 % span);
    if server_load_factor > 180 {
        let mult_num = 16 + (server_load_factor as u32 - 180);
        sleep = sleep.saturating_mul(mult_num) / 16;
    }
    sleep.min(t_cap)
}

// ============================================================================
// 7. PER-PATH ANTI-REPLAY WINDOW & AUTHENTICATED 32B AEAD WIRE SESSION (ADR-005, ADR-309)
// ============================================================================

/// Per-path packet number and 64-packet sliding anti-replay window (`ADR-309`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HnxPathState {
    pub path_id: u8,
    pub tx_next_pn: u64,
    pub rx_highest_pn: u64,
    pub rx_replay_bitmap_64: u64,
    pub initialized: bool,
}

impl HnxPathState {
    pub fn new(path_id: u8) -> Self {
        Self {
            path_id,
            tx_next_pn: 1,
            rx_highest_pn: 0,
            rx_replay_bitmap_64: 0,
            initialized: false,
        }
    }

    pub fn next_tx_pn(&mut self) -> u64 {
        let pn = self.tx_next_pn;
        self.tx_next_pn = self.tx_next_pn.saturating_add(1);
        pn
    }

    /// Check whether `full_pn` has already been seen or falls behind the 64-packet sliding window.
    pub fn is_replay(&self, full_pn: u64) -> bool {
        if !self.initialized {
            return false;
        }
        if full_pn > self.rx_highest_pn {
            return false;
        }
        let delta = self.rx_highest_pn - full_pn;
        if delta >= 64 {
            return true;
        }
        ((self.rx_replay_bitmap_64 >> delta) & 1) != 0
    }

    /// Commit `full_pn` into the anti-replay window ONLY after AEAD authentication succeeds.
    pub fn record_verified_pn(&mut self, full_pn: u64) {
        if !self.initialized {
            self.initialized = true;
            self.rx_highest_pn = full_pn;
            self.rx_replay_bitmap_64 = 1;
            return;
        }
        if full_pn > self.rx_highest_pn {
            let shift = full_pn - self.rx_highest_pn;
            if shift >= 64 {
                self.rx_replay_bitmap_64 = 1;
            } else {
                self.rx_replay_bitmap_64 = (self.rx_replay_bitmap_64 << shift) | 1;
            }
            self.rx_highest_pn = full_pn;
        } else {
            let delta = self.rx_highest_pn - full_pn;
            if delta < 64 {
                self.rx_replay_bitmap_64 |= 1u64 << delta;
            }
        }
    }
}

#[inline]
fn constant_time_eq_16(a: &[u8; 16], b: &[u8; 16]) -> bool {
    let mut diff = 0u8;
    for i in 0..16 {
        diff |= a[i] ^ b[i];
    }
    diff == 0
}

fn xor_keystream_blake3(traffic_key: &[u8; 32], nonce: &[u8; 12], data: &[u8]) -> Vec<u8> {
    let mut out = vec![0u8; data.len()];
    for (block_idx, (chunk_in, chunk_out)) in data.chunks(32).zip(out.chunks_mut(32)).enumerate() {
        let mut block_in = [0u8; 20];
        block_in[0..12].copy_from_slice(nonce);
        block_in[12..20].copy_from_slice(&(block_idx as u64).to_le_bytes());
        let stream = hyperii_crypto::blake3_keyed_hash(traffic_key, &block_in);
        for (i, &b) in chunk_in.iter().enumerate() {
            chunk_out[i] = b ^ stream[i];
        }
    }
    out
}

fn compute_aead_tag_16(
    traffic_key: &[u8; 32],
    nonce: &[u8; 12],
    aad_header_16: &[u8; 16],
    ciphertext: &[u8],
) -> [u8; 16] {
    let mut mac_input = Vec::with_capacity(16 + 12 + ciphertext.len() + 16);
    mac_input.extend_from_slice(aad_header_16);
    mac_input.extend_from_slice(nonce);
    mac_input.extend_from_slice(ciphertext);
    mac_input.extend_from_slice(&(16u64).to_le_bytes());
    mac_input.extend_from_slice(&(ciphertext.len() as u64).to_le_bytes());
    let full_mac = hyperii_crypto::blake3_keyed_hash(traffic_key, &mac_input);
    let mut tag = [0u8; 16];
    tag.copy_from_slice(&full_mac[..16]);
    tag
}

/// Seal a payload into an authenticated HNX v3 Short Packet (`16B Header + Payload + 16B AEAD Tag = 32B overhead`, `ADR-005`).
pub fn seal_short_packet(
    hdr: &HnxShortHeaderV3,
    full_pn: u64,
    traffic_key: &[u8; 32],
    iv_96: &[u8; 12],
    plaintext: &[u8],
) -> Vec<u8> {
    let mut aad = [0u8; 16];
    hdr.encode(&mut aad);
    let nonce = hdr.build_aead_nonce(iv_96, full_pn);
    let ciphertext = xor_keystream_blake3(traffic_key, &nonce, plaintext);
    let tag = compute_aead_tag_16(traffic_key, &nonce, &aad, &ciphertext);

    let mut packet = Vec::with_capacity(16 + ciphertext.len() + 16);
    packet.extend_from_slice(&aad);
    packet.extend_from_slice(&ciphertext);
    packet.extend_from_slice(&tag);
    packet
}

/// Open and authenticate an HNX v3 Short Packet with bounded 3-candidate trial decryption (`[pn, pn - 2^w, pn + 2^w]`, `ADR-309`).
pub fn open_short_packet(
    packet: &[u8],
    path_state: &mut HnxPathState,
    traffic_key: &[u8; 32],
    iv_96: &[u8; 12],
) -> Result<(HnxShortHeaderV3, u64, Vec<u8>), &'static str> {
    if packet.len() < 32 {
        return Err("PACKET_TOO_SHORT: HNX v3 packet requires >= 32 bytes (16B hdr + 16B tag)");
    }
    let mut aad = [0u8; 16];
    aad.copy_from_slice(&packet[0..16]);
    let hdr = HnxShortHeaderV3::decode(&aad)?;
    if hdr.path_id != path_state.path_id {
        return Err("PATH_ID_MISMATCH: Packet path_id does not match HnxPathState");
    }
    let ct_end = packet.len() - 16;
    let ciphertext = &packet[16..ct_end];
    let mut wire_tag = [0u8; 16];
    wire_tag.copy_from_slice(&packet[ct_end..]);

    let candidates = hdr.trial_window_candidates(path_state.rx_highest_pn);
    for &cand_pn in &candidates {
        if path_state.is_replay(cand_pn) {
            continue;
        }
        let nonce = hdr.build_aead_nonce(iv_96, cand_pn);
        let expected_tag = compute_aead_tag_16(traffic_key, &nonce, &aad, ciphertext);
        if constant_time_eq_16(&wire_tag, &expected_tag) {
            let plaintext = xor_keystream_blake3(traffic_key, &nonce, ciphertext);
            path_state.record_verified_pn(cand_pn);
            return Ok((hdr, cand_pn, plaintext));
        }
    }
    Err("AEAD_TAG_OR_REPLAY_REJECTED")
}

// ============================================================================
// 8. LIVE OS SOCKET I/O RUNTIME (UDP DATAGRAM & TCP CARRIER FALLBACK — Section 6.2)
// ============================================================================

/// Wire operation code carried inside an authenticated HNX v3 RPC frame.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum LiveRpcOp {
    Get = 0x01,
    Act = 0x02,
    BadpBatch = 0x03,
}

impl LiveRpcOp {
    pub fn from_u8(v: u8) -> Result<Self, &'static str> {
        match v {
            0x01 => Ok(Self::Get),
            0x02 => Ok(Self::Act),
            0x03 => Ok(Self::BadpBatch),
            _ => Err("UNKNOWN_LIVE_RPC_OP"),
        }
    }
}

/// Canonical binary RPC request frame inside an authenticated HNX v3 Short Packet.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LiveRpcRequest {
    pub op: LiveRpcOp,
    pub op_id: u32,
    pub idempotency_key: u128,
    pub fencing_token: u64,
    pub deadline_budget_us: u32,
    pub payload: Vec<u8>,
}

impl LiveRpcRequest {
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(1 + 4 + 16 + 8 + 4 + self.payload.len());
        out.push(self.op as u8);
        out.extend_from_slice(&self.op_id.to_le_bytes());
        out.extend_from_slice(&self.idempotency_key.to_le_bytes());
        out.extend_from_slice(&self.fencing_token.to_le_bytes());
        out.extend_from_slice(&self.deadline_budget_us.to_le_bytes());
        out.extend_from_slice(&self.payload);
        out
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, &'static str> {
        if bytes.len() < 33 {
            return Err("LIVE_RPC_REQUEST_TOO_SHORT");
        }
        let op = LiveRpcOp::from_u8(bytes[0])?;
        let op_id = u32::from_le_bytes([bytes[1], bytes[2], bytes[3], bytes[4]]);
        let mut ik = [0u8; 16];
        ik.copy_from_slice(&bytes[5..21]);
        let idempotency_key = u128::from_le_bytes(ik);
        let mut ft = [0u8; 8];
        ft.copy_from_slice(&bytes[21..29]);
        let fencing_token = u64::from_le_bytes(ft);
        let deadline_budget_us = u32::from_le_bytes([bytes[29], bytes[30], bytes[31], bytes[32]]);
        let payload = bytes[33..].to_vec();
        Ok(Self {
            op,
            op_id,
            idempotency_key,
            fencing_token,
            deadline_budget_us,
            payload,
        })
    }
}

/// Canonical binary RPC response frame inside an authenticated HNX v3 Short Packet.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LiveRpcResponse {
    pub status_code: u8, // 0 = OK, 1 = FLIP_FENCE_REJECTED, 2 = DEADLINE_EXPIRED, 3 = BAD_REQUEST
    pub remaining_budget_us: u32,
    pub content_id: [u8; 32],
    pub payload: Vec<u8>,
}

impl LiveRpcResponse {
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(1 + 4 + 32 + self.payload.len());
        out.push(self.status_code);
        out.extend_from_slice(&self.remaining_budget_us.to_le_bytes());
        out.extend_from_slice(&self.content_id);
        out.extend_from_slice(&self.payload);
        out
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, &'static str> {
        if bytes.len() < 37 {
            return Err("LIVE_RPC_RESPONSE_TOO_SHORT");
        }
        let status_code = bytes[0];
        let remaining_budget_us = u32::from_le_bytes([bytes[1], bytes[2], bytes[3], bytes[4]]);
        let mut content_id = [0u8; 32];
        content_id.copy_from_slice(&bytes[5..37]);
        let payload = bytes[37..].to_vec();
        Ok(Self {
            status_code,
            remaining_budget_us,
            content_id,
            payload,
        })
    }
}

/// Live HNX v3 Endpoint Engine managing `HnxPathState`, `ClassCreditPools`, and `FlipGatekeeper` over real OS UDP/TCP sockets.
pub struct HnxLiveEndpoint {
    pub dcid: u64,
    pub traffic_key: [u8; 32],
    pub iv_96: [u8; 12],
    pub path_state: HnxPathState,
    pub credits: ClassCreditPools,
    pub flip: FlipGatekeeper,
}

impl HnxLiveEndpoint {
    pub fn new(dcid: u64, session_secret: &[u8; 32], path_id: u8) -> Self {
        let traffic_key =
            hyperii_crypto::blake3_derive_key("hyperii.hnx.v3.live.traffic.key", session_secret);
        let iv_full =
            hyperii_crypto::blake3_derive_key("hyperii.hnx.v3.live.traffic.iv", session_secret);
        let mut iv_96 = [0u8; 12];
        iv_96.copy_from_slice(&iv_full[..12]);
        Self {
            dcid,
            traffic_key,
            iv_96,
            path_state: HnxPathState::new(path_id),
            credits: ClassCreditPools::new_standard(),
            flip: FlipGatekeeper::new(),
        }
    }

    pub fn seal_rpc_packet(&mut self, class: TrafficClass, plaintext: &[u8]) -> Vec<u8> {
        let full_pn = self.path_state.next_tx_pn();
        let hdr = HnxShortHeaderV3 {
            key_phase: false,
            spin_bit: false,
            pn_byte_len: 2,
            traffic_class: class,
            path_id: self.path_state.path_id,
            key_epoch_lo: 1,
            dcid: self.dcid,
            truncated_pn: (full_pn & 0xFFFF) as u32,
        };
        seal_short_packet(&hdr, full_pn, &self.traffic_key, &self.iv_96, plaintext)
    }

    pub fn open_rpc_packet(
        &mut self,
        wire_packet: &[u8],
    ) -> Result<(HnxShortHeaderV3, u64, Vec<u8>), &'static str> {
        open_short_packet(
            wire_packet,
            &mut self.path_state,
            &self.traffic_key,
            &self.iv_96,
        )
    }

    /// Process a single decrypted `LiveRpcRequest` with full `DualClockEnvelope` and `FlipGatekeeper` enforcement.
    pub fn process_rpc_request(&mut self, req: &LiveRpcRequest) -> LiveRpcResponse {
        let mut clock = DualClockEnvelope::new(req.deadline_budget_us, 1_767_225_600_000);
        if clock.deduct_local_dwell_us(250, 150).is_err() {
            return LiveRpcResponse {
                status_code: 2,
                remaining_budget_us: 0,
                content_id: [0u8; 32],
                payload: b"DEADLINE_BUDGET_EXPIRED".to_vec(),
            };
        }

        match req.op {
            LiveRpcOp::Get => {
                let mut reply = Vec::with_capacity(14 + req.payload.len());
                reply.extend_from_slice(b"HNX_GET_OK:");
                reply.extend_from_slice(&req.op_id.to_le_bytes());
                reply.extend_from_slice(&req.payload);
                let cid = blake3_hash(&reply);
                LiveRpcResponse {
                    status_code: 0,
                    remaining_budget_us: clock.remaining_budget_us,
                    content_id: cid,
                    payload: reply,
                }
            }
            LiveRpcOp::Act => {
                let params_digest = blake3_hash(&req.payload);
                match self.flip.check_and_fence(
                    req.idempotency_key,
                    params_digest,
                    req.fencing_token,
                ) {
                    FlipDecision::ExecuteFirstTime { fencing_token }
                    | FlipDecision::CoalesceInFlightLease { fencing_token } => {
                        let mut reply = Vec::with_capacity(18 + req.payload.len());
                        reply.extend_from_slice(b"HNX_ACT_COMMIT:");
                        reply.extend_from_slice(&fencing_token.to_le_bytes());
                        reply.extend_from_slice(&req.payload);
                        let cid = blake3_hash(&reply);
                        let _ =
                            self.flip
                                .complete_execution(req.idempotency_key, fencing_token, cid);
                        LiveRpcResponse {
                            status_code: 0,
                            remaining_budget_us: clock.remaining_budget_us,
                            content_id: cid,
                            payload: reply,
                        }
                    }
                    FlipDecision::ReplayCachedResult(cached_cid) => {
                        let mut reply = Vec::with_capacity(22 + req.payload.len());
                        reply.extend_from_slice(b"HNX_ACT_REPLAY:");
                        reply.extend_from_slice(&req.fencing_token.to_le_bytes());
                        reply.extend_from_slice(&req.payload);
                        LiveRpcResponse {
                            status_code: 0,
                            remaining_budget_us: clock.remaining_budget_us,
                            content_id: cached_cid,
                            payload: reply,
                        }
                    }
                    FlipDecision::RejectStaleZombieFence { .. }
                    | FlipDecision::RejectParameterMismatch => LiveRpcResponse {
                        status_code: 1,
                        remaining_budget_us: clock.remaining_budget_us,
                        content_id: [0u8; 32],
                        payload: b"FLIP_FENCE_OR_PARAM_REJECTED".to_vec(),
                    },
                }
            }
            LiveRpcOp::BadpBatch => {
                let mut reply = Vec::with_capacity(16 + req.payload.len());
                reply.extend_from_slice(b"HNX_BADP_1RTT:");
                reply.extend_from_slice(&req.payload);
                let cid = blake3_hash(&reply);
                LiveRpcResponse {
                    status_code: 0,
                    remaining_budget_us: clock.remaining_budget_us,
                    content_id: cid,
                    payload: reply,
                }
            }
        }
    }

    /// Serve `count` authenticated HNX v3 requests over a live OS `std::net::UdpSocket`.
    pub fn serve_udp_requests(
        &mut self,
        socket: &std::net::UdpSocket,
        count: usize,
    ) -> Result<usize, String> {
        let mut buf = [0u8; 4096];
        let mut handled = 0usize;
        while handled < count {
            let (n, peer_addr) = socket.recv_from(&mut buf).map_err(|e| e.to_string())?;
            let (_, _, req_bytes) = self.open_rpc_packet(&buf[..n]).map_err(|e| e.to_string())?;
            let req = LiveRpcRequest::decode(&req_bytes).map_err(|e| e.to_string())?;
            let resp = self.process_rpc_request(&req);
            let sealed = self.seal_rpc_packet(TrafficClass::P1RealtimeRpc, &resp.encode());
            socket
                .send_to(&sealed, peer_addr)
                .map_err(|e| e.to_string())?;
            handled += 1;
        }
        Ok(handled)
    }

    /// Execute a live authenticated HNX v3 RPC call over an OS `std::net::UdpSocket`.
    pub fn call_udp(
        &mut self,
        socket: &std::net::UdpSocket,
        server_addr: std::net::SocketAddr,
        req: &LiveRpcRequest,
    ) -> Result<LiveRpcResponse, String> {
        let sealed = self.seal_rpc_packet(TrafficClass::P1RealtimeRpc, &req.encode());
        socket
            .send_to(&sealed, server_addr)
            .map_err(|e| e.to_string())?;
        let mut buf = [0u8; 4096];
        let (n, _) = socket.recv_from(&mut buf).map_err(|e| e.to_string())?;
        let (_, _, resp_bytes) = self.open_rpc_packet(&buf[..n]).map_err(|e| e.to_string())?;
        LiveRpcResponse::decode(&resp_bytes).map_err(|e| e.to_string())
    }

    /// Send an authenticated HNX v3 packet over a TCP Carrier stream (4-byte BE length prefix — `Section 6.2`).
    pub fn send_tcp_framed(stream: &mut std::net::TcpStream, packet: &[u8]) -> Result<(), String> {
        use std::io::Write;
        let len_be = (packet.len() as u32).to_be_bytes();
        stream.write_all(&len_be).map_err(|e| e.to_string())?;
        stream.write_all(packet).map_err(|e| e.to_string())?;
        stream.flush().map_err(|e| e.to_string())
    }

    /// Receive an authenticated HNX v3 packet from a TCP Carrier stream (`Section 6.2`).
    pub fn recv_tcp_framed(stream: &mut std::net::TcpStream) -> Result<Vec<u8>, String> {
        use std::io::Read;
        let mut len_be = [0u8; 4];
        stream.read_exact(&mut len_be).map_err(|e| e.to_string())?;
        let len = u32::from_be_bytes(len_be) as usize;
        if len > 65_536 {
            return Err("TCP_CARRIER_FRAME_TOO_LARGE".to_string());
        }
        let mut buf = vec![0u8; len];
        stream.read_exact(&mut buf).map_err(|e| e.to_string())?;
        Ok(buf)
    }

    /// Serve `count` authenticated HNX v3 requests over a live TCP Carrier `std::net::TcpListener` (`Section 6.2`).
    pub fn serve_tcp_requests(
        &mut self,
        listener: &std::net::TcpListener,
        count: usize,
    ) -> Result<usize, String> {
        let (mut stream, _) = listener.accept().map_err(|e| e.to_string())?;
        for _ in 0..count {
            let pkt = Self::recv_tcp_framed(&mut stream)?;
            let (_, _, req_bytes) = self.open_rpc_packet(&pkt).map_err(|e| e.to_string())?;
            let req = LiveRpcRequest::decode(&req_bytes).map_err(|e| e.to_string())?;
            let resp = self.process_rpc_request(&req);
            let sealed = self.seal_rpc_packet(TrafficClass::P1RealtimeRpc, &resp.encode());
            Self::send_tcp_framed(&mut stream, &sealed)?;
        }
        Ok(count)
    }

    /// Execute a live authenticated HNX v3 RPC call over an established `std::net::TcpStream` (`Section 6.2`).
    pub fn call_tcp(
        &mut self,
        stream: &mut std::net::TcpStream,
        req: &LiveRpcRequest,
    ) -> Result<LiveRpcResponse, String> {
        let sealed = self.seal_rpc_packet(TrafficClass::P1RealtimeRpc, &req.encode());
        Self::send_tcp_framed(stream, &sealed)?;
        let resp_pkt = Self::recv_tcp_framed(stream)?;
        let (_, _, resp_bytes) = self.open_rpc_packet(&resp_pkt).map_err(|e| e.to_string())?;
        LiveRpcResponse::decode(&resp_bytes).map_err(|e| e.to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_tv2_hnx_short_header_16b_and_aead_nonce() {
        let hdr = HnxShortHeaderV3 {
            key_phase: false,
            spin_bit: false,
            pn_byte_len: 4,
            traffic_class: TrafficClass::P1RealtimeRpc,
            path_id: 0x02,
            key_epoch_lo: 0x0007,
            dcid: 0xa1b2c3d4e5f60718,
            truncated_pn: 0x000186a0,
        };
        let mut wire = [0u8; 16];
        hdr.encode(&mut wire);
        assert_eq!(
            wire,
            [
                0x49, 0x02, 0x00, 0x07, 0xa1, 0xb2, 0xc3, 0xd4, 0xe5, 0xf6, 0x07, 0x18, 0x00, 0x01,
                0x86, 0xa0
            ]
        );
        let decoded = HnxShortHeaderV3::decode(&wire).unwrap();
        assert_eq!(decoded, hdr);

        let full_pn = decoded.reconstruct_full_pn(99_999);
        assert_eq!(full_pn, 100_000);

        let iv_96 = [
            0x5f, 0x4e, 0x3d, 0x2c, 0x1b, 0x0a, 0x99, 0x88, 0x77, 0x66, 0x55, 0x44,
        ];
        let nonce = decoded.build_aead_nonce(&iv_96, full_pn);
        assert_eq!(
            nonce,
            [0x5d, 0x4e, 0x3d, 0x2c, 0x1b, 0x0a, 0x99, 0x88, 0x77, 0x67, 0xd3, 0xe4]
        );
    }

    #[test]
    fn test_cpcp_4_pool_isolation_prevents_p1_starvation() {
        let mut pools = ClassCreditPools::new_standard();
        // Exhaust 100% of P3 Bulk pool (16 MiB)
        assert!(pools.try_acquire(TrafficClass::P3Bulk, 16_777_216));
        assert!(!pools.try_acquire(TrafficClass::P3Bulk, 1));
        // P0 Control and P1 Realtime RPC still succeed immediately!
        assert!(pools.try_acquire(TrafficClass::P0Control, 1024));
        assert!(pools.try_acquire(TrafficClass::P1RealtimeRpc, 65_536));
    }

    #[test]
    fn test_flip_fencing_blocks_zombie_writes_and_coalesces_retries() {
        let mut flip = FlipGatekeeper::new();
        let key = 0x1234_5678u128;
        let params = [0xAAu8; 32];

        assert_eq!(
            flip.check_and_fence(key, params, 10),
            FlipDecision::ExecuteFirstTime { fencing_token: 10 }
        );
        // Concurrent retry while lease is active coalesces instead of double-executing
        assert_eq!(
            flip.check_and_fence(key, params, 10),
            FlipDecision::CoalesceInFlightLease { fencing_token: 10 }
        );
        // New leader takes over with fence = 11 and completes
        assert_eq!(
            flip.check_and_fence(key, params, 11),
            FlipDecision::CoalesceInFlightLease { fencing_token: 11 }
        );
        flip.complete_execution(key, 11, [0x77u8; 32]).unwrap();

        // Zombie replica with stale fence = 10 is rejected!
        assert_eq!(
            flip.check_and_fence(key, params, 10),
            FlipDecision::RejectStaleZombieFence {
                offered: 10,
                required_min: 11
            }
        );
        // Retry with valid fence = 11 replays cached result hash
        assert_eq!(
            flip.check_and_fence(key, params, 11),
            FlipDecision::ReplayCachedResult([0x77u8; 32])
        );
    }

    #[test]
    fn test_dual_clock_rejects_viral_hlc_drift_without_killing_deadlines() {
        let mut env = DualClockEnvelope::new(500_000, 1_000_000);
        // Deduct 120ms local + 15ms network -> 365ms left on monotonic clock
        env.deduct_local_dwell_us(120_000, 15_000).unwrap();
        assert_eq!(env.remaining_budget_us, 365_000);

        // Peer with +2000ms poisoned clock is rejected by HLC drift guard (> 500ms)
        let poisoned_env = DualClockEnvelope::new(500_000, 1_002_000);
        assert!(poisoned_env.observe_causal_hlc(1_000_000).is_err());
    }
}
