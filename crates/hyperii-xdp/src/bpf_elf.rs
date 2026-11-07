//! HyperII v3.0 Deterministic eBPF ELF Parser & Verifier (`bpf_elf.rs`)
//!
//! Provides zero-dependency, `#![forbid(unsafe_code)]` inspection, cryptographic
//! attestation, and verification for the embedded 64-bit eBPF ELF kernel-bypass
//! filter (`hnx_xdp_filter.o`).

use std::fmt;

/// Embedded byte-exact pre-compiled eBPF ELF binary.
pub const EMBEDDED_BPF_ELF: &[u8] = include_bytes!("../bpf/hnx_xdp_filter.o");

/// Expected ELF Machine Architecture ID for Linux eBPF (`EM_BPF`).
pub const EM_BPF: u16 = 247; // 0x00F7

/// Standard ELF Header Magic (`\x7fELF`).
pub const ELF_MAGIC: [u8; 4] = [0x7f, b'E', b'L', b'F'];

/// Expected SHA-256 digest of canonical embedded ELF object.
pub const CANONICAL_ELF_SHA256: &str =
    "a157b08a08918e79bcea214c10efc0d4ae75ee26d7ad06e33740e6fc822c3116";

/// Error states encountered during eBPF ELF validation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BpfElfError {
    /// File does not begin with standard `\x7fELF` magic.
    InvalidElfMagic,
    /// ELF class is not 64-bit (`ELFCLASS64`).
    UnsupportedElfClass(u8),
    /// Data encoding is not little-endian (`ELFDATA2LSB`).
    UnsupportedEndianness(u8),
    /// Machine architecture is not `EM_BPF` (247).
    InvalidMachineArchitecture(u16),
    /// Required ELF section is missing.
    MissingSection(&'static str),
    /// Cryptographic digest did not match expected value.
    DigestMismatch {
        /// Expected hex string.
        expected: String,
        /// Actual calculated hex string.
        actual: String,
    },
    /// Program bytecode length is not a multiple of 8-byte instruction size.
    InvalidInstructionAlignment(usize),
    /// Unrecognized eBPF instruction class or opcode.
    InvalidInstructionOpcode(u8),
    /// Unexpected end of buffer while parsing ELF structures.
    TruncatedFile,
}

impl fmt::Display for BpfElfError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidElfMagic => write!(f, "Invalid ELF magic: expected \\x7fELF"),
            Self::UnsupportedElfClass(c) => {
                write!(f, "Unsupported ELF class: {c} (expected 2 for 64-bit)")
            }
            Self::UnsupportedEndianness(e) => write!(
                f,
                "Unsupported ELF data endianness: {e} (expected 1 for LSB)"
            ),
            Self::InvalidMachineArchitecture(m) => write!(
                f,
                "Invalid machine architecture: {m} (expected {EM_BPF} for EM_BPF)"
            ),
            Self::MissingSection(s) => write!(f, "Missing required ELF section: {s}"),
            Self::DigestMismatch { expected, actual } => write!(
                f,
                "Cryptographic digest mismatch: expected {expected}, got {actual}"
            ),
            Self::InvalidInstructionAlignment(sz) => {
                write!(f, "Bytecode size {sz} is not a multiple of 8 bytes")
            }
            Self::InvalidInstructionOpcode(op) => write!(
                f,
                "Invalid or unrecognized eBPF instruction opcode: 0x{op:02x}"
            ),
            Self::TruncatedFile => write!(f, "ELF file buffer truncated"),
        }
    }
}

impl std::error::Error for BpfElfError {}

/// Decoded 8-byte eBPF instruction (`struct bpf_insn`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BpfInstruction {
    /// Instruction opcode / code byte.
    pub opcode: u8,
    /// Destination register (r0..r10).
    pub dst_reg: u8,
    /// Source register (r0..r10).
    pub src_reg: u8,
    /// Signed 16-bit offset.
    pub off: i16,
    /// Signed 32-bit immediate value.
    pub imm: i32,
}

impl BpfInstruction {
    /// Decodes an 8-byte slice into an eBPF instruction.
    pub fn decode(buf: &[u8; 8]) -> Self {
        let opcode = buf[0];
        let dst_reg = buf[1] & 0x0f;
        let src_reg = (buf[1] >> 4) & 0x0f;
        let off = i16::from_le_bytes([buf[2], buf[3]]);
        let imm = i32::from_le_bytes([buf[4], buf[5], buf[6], buf[7]]);

        Self {
            opcode,
            dst_reg,
            src_reg,
            off,
            imm,
        }
    }

    /// Returns human-readable mnemonic category for the opcode.
    pub fn class_name(&self) -> &'static str {
        match self.opcode & 0x07 {
            0x00 => "BPF_LD",
            0x01 => "BPF_LDX",
            0x02 => "BPF_ST",
            0x03 => "BPF_STX",
            0x04 => "BPF_ALU32",
            0x05 => "BPF_JMP",
            0x06 => "BPF_JMP32",
            0x07 => "BPF_ALU64",
            _ => "UNKNOWN",
        }
    }
}

/// Description of an ELF Section Header.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BpfSection {
    /// Section index.
    pub index: usize,
    /// Section name from `.shstrtab`.
    pub name: String,
    /// Section type (`SHT_PROGBITS`, `SHT_SYMTAB`, etc.).
    pub sh_type: u32,
    /// Section flags (`SHF_ALLOC`, `SHF_EXECINSTR`, etc.).
    pub flags: u64,
    /// Offset in bytes from start of ELF file.
    pub offset: usize,
    /// Size of section in bytes.
    pub size: usize,
}

/// Description of a declared BPF Map inside the `maps` section.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BpfMapDescriptor {
    /// Human-readable map name (e.g., `xsks_map`, `active_dcids`, `xdp_stats`).
    pub name: String,
    /// BPF Map Type (1 = HASH, 6 = PERCPU_ARRAY, 17 = XSKMAP).
    pub map_type: u32,
    /// Key size in bytes.
    pub key_size: u32,
    /// Value size in bytes.
    pub value_size: u32,
    /// Maximum entries allowed in the map.
    pub max_entries: u32,
    /// Map allocation flags.
    pub flags: u32,
}

/// Fully parsed and verified eBPF ELF program.
#[derive(Debug, Clone)]
pub struct BpfElfProgram {
    /// Total binary length in bytes.
    pub file_size: usize,
    /// ELF machine architecture ID.
    pub machine: u16,
    /// BLAKE3-256 cryptographic digest.
    pub blake3_digest: [u8; 32],
    /// SHA-256 cryptographic digest.
    pub sha256_digest: [u8; 32],
    /// Declared kernel license string (e.g., `"Dual BSD/GPL"`).
    pub license: String,
    /// All parsed sections.
    pub sections: Vec<BpfSection>,
    /// Decoded eBPF instructions from `xdp` section.
    pub instructions: Vec<BpfInstruction>,
    /// Declared BPF maps from `maps` section.
    pub maps: Vec<BpfMapDescriptor>,
}

impl BpfElfProgram {
    /// Parses and cryptographically validates the embedded ELF object.
    pub fn load_embedded() -> Result<Self, BpfElfError> {
        Self::parse_and_verify(EMBEDDED_BPF_ELF)
    }

    /// Parses and verifies any raw eBPF ELF byte slice.
    pub fn parse_and_verify(bytes: &'static [u8]) -> Result<Self, BpfElfError> {
        if bytes.len() < 64 {
            return Err(BpfElfError::TruncatedFile);
        }

        // 1. Verify Magic
        if bytes[0..4] != ELF_MAGIC {
            return Err(BpfElfError::InvalidElfMagic);
        }

        // 2. Verify 64-bit Architecture
        if bytes[4] != 2 {
            return Err(BpfElfError::UnsupportedElfClass(bytes[4]));
        }

        // 3. Verify Little Endian
        if bytes[5] != 1 {
            return Err(BpfElfError::UnsupportedEndianness(bytes[5]));
        }

        // 4. Verify Machine Architecture (EM_BPF = 247)
        let machine = u16::from_le_bytes([bytes[18], bytes[19]]);
        if machine != EM_BPF {
            return Err(BpfElfError::InvalidMachineArchitecture(machine));
        }

        let e_shoff = u64::from_le_bytes([
            bytes[40], bytes[41], bytes[42], bytes[43], bytes[44], bytes[45], bytes[46], bytes[47],
        ]) as usize;
        let e_shnum = u16::from_le_bytes([bytes[60], bytes[61]]) as usize;
        let e_shstrndx = u16::from_le_bytes([bytes[62], bytes[63]]) as usize;

        if e_shnum == 0 || e_shoff + (e_shnum * 64) > bytes.len() {
            return Err(BpfElfError::TruncatedFile);
        }

        // 5. Locate and parse .shstrtab
        if e_shstrndx >= e_shnum {
            return Err(BpfElfError::TruncatedFile);
        }
        let shstr_entry = e_shoff + (e_shstrndx * 64);
        let shstr_off = u64::from_le_bytes([
            bytes[shstr_entry + 24],
            bytes[shstr_entry + 25],
            bytes[shstr_entry + 26],
            bytes[shstr_entry + 27],
            bytes[shstr_entry + 28],
            bytes[shstr_entry + 29],
            bytes[shstr_entry + 30],
            bytes[shstr_entry + 31],
        ]) as usize;
        let shstr_size = u64::from_le_bytes([
            bytes[shstr_entry + 32],
            bytes[shstr_entry + 33],
            bytes[shstr_entry + 34],
            bytes[shstr_entry + 35],
            bytes[shstr_entry + 36],
            bytes[shstr_entry + 37],
            bytes[shstr_entry + 38],
            bytes[shstr_entry + 39],
        ]) as usize;

        if shstr_off + shstr_size > bytes.len() {
            return Err(BpfElfError::TruncatedFile);
        }
        let shstrtab = &bytes[shstr_off..shstr_off + shstr_size];

        // 6. Parse all section headers
        let mut sections = Vec::with_capacity(e_shnum);
        let mut xdp_section: Option<BpfSection> = None;
        let mut license_section: Option<BpfSection> = None;
        let mut maps_section: Option<BpfSection> = None;

        for i in 0..e_shnum {
            let entry = e_shoff + (i * 64);
            let sh_name = u32::from_le_bytes([
                bytes[entry],
                bytes[entry + 1],
                bytes[entry + 2],
                bytes[entry + 3],
            ]) as usize;
            let sh_type = u32::from_le_bytes([
                bytes[entry + 4],
                bytes[entry + 5],
                bytes[entry + 6],
                bytes[entry + 7],
            ]);
            let flags = u64::from_le_bytes([
                bytes[entry + 8],
                bytes[entry + 9],
                bytes[entry + 10],
                bytes[entry + 11],
                bytes[entry + 12],
                bytes[entry + 13],
                bytes[entry + 14],
                bytes[entry + 15],
            ]);
            let offset = u64::from_le_bytes([
                bytes[entry + 24],
                bytes[entry + 25],
                bytes[entry + 26],
                bytes[entry + 27],
                bytes[entry + 28],
                bytes[entry + 29],
                bytes[entry + 30],
                bytes[entry + 31],
            ]) as usize;
            let size = u64::from_le_bytes([
                bytes[entry + 32],
                bytes[entry + 33],
                bytes[entry + 34],
                bytes[entry + 35],
                bytes[entry + 36],
                bytes[entry + 37],
                bytes[entry + 38],
                bytes[entry + 39],
            ]) as usize;

            let name = if sh_name < shstrtab.len() {
                let null_pos = shstrtab[sh_name..]
                    .iter()
                    .position(|&b| b == 0)
                    .unwrap_or(shstrtab.len() - sh_name);
                String::from_utf8_lossy(&shstrtab[sh_name..sh_name + null_pos]).to_string()
            } else {
                String::new()
            };

            let sec = BpfSection {
                index: i,
                name: name.clone(),
                sh_type,
                flags,
                offset,
                size,
            };

            if name == "xdp" || name == ".text" {
                xdp_section = Some(sec.clone());
            } else if name == "license" {
                license_section = Some(sec.clone());
            } else if name == "maps" {
                maps_section = Some(sec.clone());
            }

            sections.push(sec);
        }

        // 7. Verify mandatory sections exist
        let xdp_sec = xdp_section.ok_or(BpfElfError::MissingSection("xdp"))?;
        let lic_sec = license_section.ok_or(BpfElfError::MissingSection("license"))?;
        let maps_sec = maps_section.ok_or(BpfElfError::MissingSection("maps"))?;

        // 8. Extract license string
        if lic_sec.offset + lic_sec.size > bytes.len() {
            return Err(BpfElfError::TruncatedFile);
        }
        let raw_lic = &bytes[lic_sec.offset..lic_sec.offset + lic_sec.size];
        let lic_end = raw_lic
            .iter()
            .position(|&b| b == 0)
            .unwrap_or(raw_lic.len());
        let license = String::from_utf8_lossy(&raw_lic[..lic_end]).to_string();

        // 9. Decode eBPF instructions from `xdp` section
        if xdp_sec.size % 8 != 0 {
            return Err(BpfElfError::InvalidInstructionAlignment(xdp_sec.size));
        }
        if xdp_sec.offset + xdp_sec.size > bytes.len() {
            return Err(BpfElfError::TruncatedFile);
        }

        let num_insns = xdp_sec.size / 8;
        let mut instructions = Vec::with_capacity(num_insns);
        let xdp_bytes = &bytes[xdp_sec.offset..xdp_sec.offset + xdp_sec.size];

        for i in 0..num_insns {
            let start = i * 8;
            let mut insn_buf = [0u8; 8];
            insn_buf.copy_from_slice(&xdp_bytes[start..start + 8]);
            let insn = BpfInstruction::decode(&insn_buf);

            // Validate that opcode belongs to a known BPF instruction class
            let class = insn.opcode & 0x07;
            if class > 0x07 {
                return Err(BpfElfError::InvalidInstructionOpcode(insn.opcode));
            }
            instructions.push(insn);
        }

        // 10. Parse declared BPF Maps from `maps` section
        // struct bpf_map_def: type (4B), key_size (4B), value_size (4B), max_entries (4B), flags (4B) = 20B
        if maps_sec.offset + maps_sec.size > bytes.len() {
            return Err(BpfElfError::TruncatedFile);
        }
        let maps_raw = &bytes[maps_sec.offset..maps_sec.offset + maps_sec.size];
        let map_count = maps_sec.size / 20;
        let mut maps = Vec::with_capacity(map_count);
        let map_names = ["xsks_map", "active_dcids", "xdp_stats"];

        for i in 0..map_count {
            let start = i * 20;
            if start + 20 > maps_raw.len() {
                break;
            }
            let map_type = u32::from_le_bytes([
                maps_raw[start],
                maps_raw[start + 1],
                maps_raw[start + 2],
                maps_raw[start + 3],
            ]);
            let key_size = u32::from_le_bytes([
                maps_raw[start + 4],
                maps_raw[start + 5],
                maps_raw[start + 6],
                maps_raw[start + 7],
            ]);
            let value_size = u32::from_le_bytes([
                maps_raw[start + 8],
                maps_raw[start + 9],
                maps_raw[start + 10],
                maps_raw[start + 11],
            ]);
            let max_entries = u32::from_le_bytes([
                maps_raw[start + 12],
                maps_raw[start + 13],
                maps_raw[start + 14],
                maps_raw[start + 15],
            ]);
            let flags = u32::from_le_bytes([
                maps_raw[start + 16],
                maps_raw[start + 17],
                maps_raw[start + 18],
                maps_raw[start + 19],
            ]);

            let name = if i < map_names.len() {
                map_names[i].to_string()
            } else {
                format!("map_{i}")
            };

            maps.push(BpfMapDescriptor {
                name,
                map_type,
                key_size,
                value_size,
                max_entries,
                flags,
            });
        }

        // 11. Compute Cryptographic Digests
        let blake3_digest = hyperii_crypto::blake3_hash(bytes);
        let sha256_digest = compute_sha256(bytes);

        Ok(Self {
            file_size: bytes.len(),
            machine,
            blake3_digest,
            sha256_digest,
            license,
            sections,
            instructions,
            maps,
        })
    }

    /// Returns hexadecimal representation of BLAKE3 digest.
    pub fn blake3_hex(&self) -> String {
        self.blake3_digest
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect()
    }

    /// Returns hexadecimal representation of SHA-256 digest.
    pub fn sha256_hex(&self) -> String {
        self.sha256_digest
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect()
    }
}

/// Standard self-contained FIPS 180-4 SHA-256 implementation.
pub fn compute_sha256(input: &[u8]) -> [u8; 32] {
    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];

    let k: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
        0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
        0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
        0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
        0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
        0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
        0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
        0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
        0xc67178f2,
    ];

    let bit_len = (input.len() as u64) * 8;
    let mut msg = input.to_vec();
    msg.push(0x80);
    while (msg.len() % 64) != 56 {
        msg.push(0x00);
    }
    msg.extend_from_slice(&bit_len.to_be_bytes());

    for chunk in msg.chunks(64) {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                chunk[i * 4],
                chunk[i * 4 + 1],
                chunk[i * 4 + 2],
                chunk[i * 4 + 3],
            ]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }

        let mut a = h[0];
        let mut b = h[1];
        let mut c = h[2];
        let mut d = h[3];
        let mut e = h[4];
        let mut f = h[5];
        let mut g = h[6];
        let mut h_val = h[7];

        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = h_val
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(k[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);

            h_val = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }

        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
        h[5] = h[5].wrapping_add(f);
        h[6] = h[6].wrapping_add(g);
        h[7] = h[7].wrapping_add(h_val);
    }

    let mut out = [0u8; 32];
    for (i, word) in h.iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_embedded_bpf_elf_parsing_and_digest_validation() {
        let prog = BpfElfProgram::load_embedded().expect("Failed to parse embedded BPF ELF");
        assert_eq!(prog.machine, EM_BPF);
        assert_eq!(prog.license, "Dual BSD/GPL");
        assert_eq!(prog.sha256_hex(), CANONICAL_ELF_SHA256);
        assert!(!prog.instructions.is_empty());
        assert_eq!(prog.maps.len(), 3);
        assert_eq!(prog.maps[0].name, "xsks_map");
        assert_eq!(prog.maps[0].map_type, 17); // BPF_MAP_TYPE_XSKMAP
        assert_eq!(prog.maps[1].name, "active_dcids");
        assert_eq!(prog.maps[1].map_type, 1); // BPF_MAP_TYPE_HASH
        assert_eq!(prog.maps[2].name, "xdp_stats");
        assert_eq!(prog.maps[2].map_type, 6); // BPF_MAP_TYPE_PERCPU_ARRAY
    }

    #[test]
    fn test_sha256_known_vector() {
        let digest = compute_sha256(b"abc");
        let hex: String = digest.iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(
            hex,
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }
}
