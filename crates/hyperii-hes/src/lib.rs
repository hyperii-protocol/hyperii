#![forbid(unsafe_code)]
//! # `hyperii-hes` — HyperII v3 High-Performance Wire Encoding System
//!
//! 100% `#![forbid(unsafe_code)]` implementation of Chapter 8 of the HyperII v3.0 Master Spec:
//! - **Profile `0x01` (`HES-Compact`):** Tag-delta + 2-bit-prefix varint streaming codec & bitmask projection
//! - **Profile `0x02` (`HES-Aligned`):**
//!   - `HesArenaVerifier`: Monotonic-Forward Arena Cursor (`start >= high_water_mark`, `ADR-315`)
//!   - `HesStructView`: Safe zero-copy struct view with 64-bit `presence_mask` in Word 0 (`ADR-316`)
//!   - `verify_soa_column`: 64-byte AVX-512 cache-line aligned `SoA` column verifier (`ADR-317`)
//! - **Profile `0x03` (`HES-Deterministic`):** Canonical ascending-tag encoder for cryptographic signing
//! - **Profile `0x04` (`HES-Text`):** Human-readable diagnostic formatting

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum HesProfile {
    Compact = 0x01,
    Aligned = 0x02,
    Deterministic = 0x03,
    Text = 0x04,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HesV3Error {
    BufferTooSmall {
        needed: usize,
        actual: usize,
    },
    InvalidPointerType(u8),
    ArithmeticOverflow,
    OutOfBounds {
        start: usize,
        end: usize,
        cap: usize,
    },
    BackwardOrOverlappingAlias {
        target_start: usize,
        high_water_mark: usize,
    },
    TraversalBudgetExceeded,
    UnalignedSimdColumn {
        offset: usize,
        required_align: usize,
    },
    OverlappingSoaColumns {
        prev_end: usize,
        next_start: usize,
    },
    NonCanonicalFieldOrder {
        prev_tag: u32,
        cur_tag: u32,
    },
    InvalidVarint,
    InvalidUtf8,
}

// ============================================================================
// 1. 2-BIT-PREFIX VARIABLE-LENGTH INTEGER CODEC (1/2/4/8 BYTES)
// ============================================================================

/// Encode a 62-bit unsigned integer into 1, 2, 4, or 8 bytes (2-bit length prefix in byte 0).
pub fn encode_varint(val: u64, out: &mut Vec<u8>) {
    if val < (1 << 6) {
        out.push(val as u8);
    } else if val < (1 << 14) {
        let b = ((val as u16) | 0x4000).to_be_bytes();
        out.extend_from_slice(&b);
    } else if val < (1 << 30) {
        let b = ((val as u32) | 0x8000_0000).to_be_bytes();
        out.extend_from_slice(&b);
    } else {
        let b = (val | 0xC000_0000_0000_0000).to_be_bytes();
        out.extend_from_slice(&b);
    }
}

/// Decode a 2-bit-prefix varint, returning `(value, bytes_consumed)`.
pub fn decode_varint(buf: &[u8]) -> Result<(u64, usize), HesV3Error> {
    let first = *buf.first().ok_or(HesV3Error::InvalidVarint)?;
    let prefix = first >> 6;
    let len = 1usize << prefix;
    if buf.len() < len {
        return Err(HesV3Error::BufferTooSmall {
            needed: len,
            actual: buf.len(),
        });
    }
    let val = match len {
        1 => (first & 0x3F) as u64,
        2 => (u16::from_be_bytes([buf[0], buf[1]]) & 0x3FFF) as u64,
        4 => (u32::from_be_bytes([buf[0], buf[1], buf[2], buf[3]]) & 0x3FFF_FFFF) as u64,
        8 => {
            u64::from_be_bytes([
                buf[0], buf[1], buf[2], buf[3], buf[4], buf[5], buf[6], buf[7],
            ]) & 0x3FFF_FFFF_FFFF_FFFF
        }
        _ => unreachable!(),
    };
    Ok((val, len))
}

// ============================================================================
// 2. HES-ALIGNED v3 ZERO-COPY VERIFIER & STRUCT VIEW (ADR-315, ADR-316, ADR-317)
// ============================================================================

/// Monotonic-Forward Arena Verifier (`ADR-315`):
/// Mathematically prevents 256B -> 34 GiB Zero-Copy DAG Pointer-Aliasing Bombs in O(1) time.
pub struct HesArenaVerifier<'a> {
    buf: &'a [u8],
    high_water_mark: usize,
    remaining_ops_budget: u32,
}

impl<'a> HesArenaVerifier<'a> {
    #[inline(always)]
    pub fn new(buf: &'a [u8], root_fixed_bytes: usize, max_ops: u32) -> Result<Self, HesV3Error> {
        if buf.len() < root_fixed_bytes {
            return Err(HesV3Error::BufferTooSmall {
                needed: root_fixed_bytes,
                actual: buf.len(),
            });
        }
        Ok(Self {
            buf,
            high_water_mark: root_fixed_bytes,
            remaining_ops_budget: max_ops,
        })
    }

    #[inline(always)]
    pub fn high_water_mark(&self) -> usize {
        self.high_water_mark
    }

    #[inline(always)]
    pub fn resolve_forward_slice(
        &mut self,
        ptr_field_offset: usize,
        ptr_raw_le: u64,
    ) -> Result<&'a [u8], HesV3Error> {
        if self.remaining_ops_budget == 0 {
            return Err(HesV3Error::TraversalBudgetExceeded);
        }
        self.remaining_ops_budget -= 1;

        let ptr_type = (ptr_raw_le & 0b11) as u8;
        if ptr_type != 0b01 {
            return Err(HesV3Error::InvalidPointerType(ptr_type));
        }
        let rel_offset = ((ptr_raw_le >> 2) & 0x3FFF_FFFF) as usize;
        let length = (ptr_raw_le >> 32) as usize;

        let start = ptr_field_offset
            .checked_add(rel_offset)
            .ok_or(HesV3Error::ArithmeticOverflow)?;
        let end = start
            .checked_add(length)
            .ok_or(HesV3Error::ArithmeticOverflow)?;

        // ADR-315 INVARIANT: Dynamic targets must advance monotonically forward in the arena.
        if start < self.high_water_mark {
            return Err(HesV3Error::BackwardOrOverlappingAlias {
                target_start: start,
                high_water_mark: self.high_water_mark,
            });
        }
        let slice = self.buf.get(start..end).ok_or(HesV3Error::OutOfBounds {
            start,
            end,
            cap: self.buf.len(),
        })?;
        self.high_water_mark = end;
        Ok(slice)
    }
}

/// Encode a 64-bit `HES-Aligned` relative pointer word (`ptr_type = 0b01`, 30-bit `rel_offset`, 32-bit `length`).
#[inline]
pub const fn encode_hes_slice_ptr(rel_offset: u32, length: u32) -> u64 {
    0b01u64 | (((rel_offset & 0x3FFF_FFFF) as u64) << 2) | ((length as u64) << 32)
}

/// Safe Schema-Evolvable Struct View with Explicit 64-Bit Field Presence Bitmap (`ADR-316`).
pub struct HesStructView<'a> {
    data_section: &'a [u8],
    presence_mask: u64,
}

impl<'a> HesStructView<'a> {
    #[inline(always)]
    pub fn parse(buf: &'a [u8], data_words: u16) -> Result<Self, HesV3Error> {
        let byte_len = (data_words as usize)
            .checked_mul(8)
            .ok_or(HesV3Error::ArithmeticOverflow)?;
        if byte_len < 8 || buf.len() < byte_len {
            return Err(HesV3Error::BufferTooSmall {
                needed: byte_len.max(8),
                actual: buf.len(),
            });
        }
        let mask = u64::from_le_bytes([
            buf[0], buf[1], buf[2], buf[3], buf[4], buf[5], buf[6], buf[7],
        ]);
        Ok(Self {
            data_section: &buf[..byte_len],
            presence_mask: mask,
        })
    }

    #[inline(always)]
    pub fn is_present(&self, field_bit: u8) -> bool {
        field_bit < 64 && ((self.presence_mask >> field_bit) & 1) != 0
    }

    #[inline(always)]
    pub fn get_u32(&self, field_bit: u8, byte_offset: usize) -> Option<u32> {
        if !self.is_present(field_bit) {
            return None;
        }
        let end = byte_offset.checked_add(4)?;
        let b = self.data_section.get(byte_offset..end)?;
        Some(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    }

    #[inline(always)]
    pub fn get_u64(&self, field_bit: u8, byte_offset: usize) -> Option<u64> {
        if !self.is_present(field_bit) {
            return None;
        }
        let end = byte_offset.checked_add(8)?;
        let b = self.data_section.get(byte_offset..end)?;
        Some(u64::from_le_bytes([
            b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
        ]))
    }
}

/// 64-Byte Cache-Line Aligned SoA Column Verifier (`ADR-317`).
#[inline(always)]
pub fn verify_soa_column(
    buf: &[u8],
    base_align_rem: usize,
    prev_aligned_end: usize,
    col_offset: usize,
    count: usize,
    elem_size: usize,
) -> Result<(&[u8], usize), HesV3Error> {
    let aligned_pos = base_align_rem
        .checked_add(col_offset)
        .ok_or(HesV3Error::ArithmeticOverflow)?;
    if !aligned_pos.is_multiple_of(64) {
        return Err(HesV3Error::UnalignedSimdColumn {
            offset: col_offset,
            required_align: 64,
        });
    }
    if col_offset < prev_aligned_end {
        return Err(HesV3Error::OverlappingSoaColumns {
            prev_end: prev_aligned_end,
            next_start: col_offset,
        });
    }
    let raw_len = count
        .checked_mul(elem_size)
        .ok_or(HesV3Error::ArithmeticOverflow)?;
    let col_end = col_offset
        .checked_add(raw_len)
        .ok_or(HesV3Error::ArithmeticOverflow)?;
    let slice = buf
        .get(col_offset..col_end)
        .ok_or(HesV3Error::OutOfBounds {
            start: col_offset,
            end: col_end,
            cap: buf.len(),
        })?;
    let next_aligned = col_end
        .checked_add(63)
        .ok_or(HesV3Error::ArithmeticOverflow)?
        & !63;
    Ok((slice, next_aligned))
}

// ============================================================================
// 3. HES-COMPACT & HES-DETERMINISTIC RECORD CODEC + BITMASK PROJECTION
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HesValue {
    Bool(bool),
    U64(u64),
    I64(i64),
    Decimal { unscaled: i128, scale: u8 },
    Text(String),
    Bytes(Vec<u8>),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HesField {
    pub tag: u32,
    pub value: HesValue,
}

/// Encode fields in `HES-Deterministic` (strictly ascending field tags) or `HES-Compact`.
pub fn encode_hes_record(fields: &[HesField], require_sorted: bool) -> Result<Vec<u8>, HesV3Error> {
    let mut out = Vec::new();
    encode_varint(fields.len() as u64, &mut out);
    let mut prev_tag = 0u32;
    for (idx, f) in fields.iter().enumerate() {
        if require_sorted && idx > 0 && f.tag <= prev_tag {
            return Err(HesV3Error::NonCanonicalFieldOrder {
                prev_tag,
                cur_tag: f.tag,
            });
        }
        let delta = if idx == 0 {
            f.tag
        } else {
            f.tag.wrapping_sub(prev_tag)
        };
        prev_tag = f.tag;
        encode_varint(delta as u64, &mut out);
        match &f.value {
            HesValue::Bool(b) => {
                out.push(0x01);
                out.push(if *b { 1 } else { 0 });
            }
            HesValue::U64(v) => {
                out.push(0x02);
                encode_varint(*v, &mut out);
            }
            HesValue::I64(v) => {
                out.push(0x03);
                let zigzag = ((*v << 1) ^ (*v >> 63)) as u64;
                encode_varint(zigzag, &mut out);
            }
            HesValue::Decimal { unscaled, scale } => {
                out.push(0x04);
                out.push(*scale);
                out.extend_from_slice(&unscaled.to_le_bytes());
            }
            HesValue::Text(s) => {
                out.push(0x05);
                encode_varint(s.len() as u64, &mut out);
                out.extend_from_slice(s.as_bytes());
            }
            HesValue::Bytes(b) => {
                out.push(0x06);
                encode_varint(b.len() as u64, &mut out);
                out.extend_from_slice(b);
            }
        }
    }
    Ok(out)
}

/// Decode a `HES-Compact` / `HES-Deterministic` record with optional GraphQL-replacement Bitmask Field Selection!
pub fn decode_hes_record(
    mut buf: &[u8],
    selection_bitmask: Option<u64>,
) -> Result<Vec<HesField>, HesV3Error> {
    let (count, used) = decode_varint(buf)?;
    buf = &buf[used..];
    if count > (buf.len() / 2) as u64 {
        return Err(HesV3Error::BufferTooSmall {
            needed: buf.len().saturating_add(1),
            actual: buf.len(),
        });
    }
    let mut out = Vec::with_capacity(count as usize);
    let mut cur_tag = 0u32;
    for idx in 0..count {
        let (delta, u_tag) = decode_varint(buf)?;
        buf = &buf[u_tag..];
        let delta_u32 = u32::try_from(delta).map_err(|_| HesV3Error::ArithmeticOverflow)?;
        cur_tag = if idx == 0 {
            delta_u32
        } else {
            cur_tag
                .checked_add(delta_u32)
                .ok_or(HesV3Error::ArithmeticOverflow)?
        };
        let kind = *buf.first().ok_or(HesV3Error::InvalidVarint)?;
        buf = &buf[1..];
        let val = match kind {
            0x01 => {
                let b = *buf.first().ok_or(HesV3Error::InvalidVarint)?;
                buf = &buf[1..];
                HesValue::Bool(b != 0)
            }
            0x02 => {
                let (v, u) = decode_varint(buf)?;
                buf = &buf[u..];
                HesValue::U64(v)
            }
            0x03 => {
                let (zz, u) = decode_varint(buf)?;
                buf = &buf[u..];
                let v = ((zz >> 1) as i64) ^ (-((zz & 1) as i64));
                HesValue::I64(v)
            }
            0x04 => {
                if buf.len() < 17 {
                    return Err(HesV3Error::BufferTooSmall {
                        needed: 17,
                        actual: buf.len(),
                    });
                }
                let scale = buf[0];
                let mut b16 = [0u8; 16];
                b16.copy_from_slice(&buf[1..17]);
                buf = &buf[17..];
                HesValue::Decimal {
                    unscaled: i128::from_le_bytes(b16),
                    scale,
                }
            }
            0x05 => {
                let (len, u) = decode_varint(buf)?;
                buf = &buf[u..];
                if len > buf.len() as u64 {
                    return Err(HesV3Error::BufferTooSmall {
                        needed: buf.len().saturating_add(1),
                        actual: buf.len(),
                    });
                }
                let len = len as usize;
                let s = std::str::from_utf8(&buf[..len])
                    .map_err(|_| HesV3Error::InvalidUtf8)?
                    .to_string();
                buf = &buf[len..];
                HesValue::Text(s)
            }
            0x06 => {
                let (len, u) = decode_varint(buf)?;
                buf = &buf[u..];
                if len > buf.len() as u64 {
                    return Err(HesV3Error::BufferTooSmall {
                        needed: buf.len().saturating_add(1),
                        actual: buf.len(),
                    });
                }
                let len = len as usize;
                let b = buf[..len].to_vec();
                buf = &buf[len..];
                HesValue::Bytes(b)
            }
            _ => return Err(HesV3Error::InvalidVarint),
        };
        let keep = match selection_bitmask {
            Some(mask) if cur_tag < 64 => ((mask >> cur_tag) & 1) != 0,
            _ => true,
        };
        if keep {
            out.push(HesField {
                tag: cur_tag,
                value: val,
            });
        }
    }
    Ok(out)
}

// ============================================================================
// 4. PROFILE 0x04 (`HES-TEXT`) HUMAN-READABLE DIAGNOSTIC CODEC
// ============================================================================

fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        s.push(HEX[(b >> 4) as usize] as char);
        s.push(HEX[(b & 0x0F) as usize] as char);
    }
    s
}

fn hex_decode(s: &str) -> Result<Vec<u8>, HesV3Error> {
    if !s.len().is_multiple_of(2) {
        return Err(HesV3Error::InvalidVarint);
    }
    let mut out = Vec::with_capacity(s.len() / 2);
    let bytes = s.as_bytes();
    for pair in bytes.as_chunks::<2>().0 {
        let hi = (pair[0] as char)
            .to_digit(16)
            .ok_or(HesV3Error::InvalidVarint)? as u8;
        let lo = (pair[1] as char)
            .to_digit(16)
            .ok_or(HesV3Error::InvalidVarint)? as u8;
        out.push((hi << 4) | lo);
    }
    Ok(out)
}

/// Encode `HesField` slice into Profile `0x04` (`HES-Text`) line-delimited diagnostic representation.
pub fn encode_hes_text(fields: &[HesField]) -> String {
    let mut out = String::new();
    for f in fields {
        let line = match &f.value {
            HesValue::Bool(b) => format!("{}:bool={}\n", f.tag, if *b { "true" } else { "false" }),
            HesValue::U64(v) => format!("{}:u64={}\n", f.tag, v),
            HesValue::I64(v) => format!("{}:i64={}\n", f.tag, v),
            HesValue::Decimal { unscaled, scale } => {
                format!("{}:dec={},scale={}\n", f.tag, unscaled, scale)
            }
            HesValue::Text(s) => format!("{}:text={}\n", f.tag, hex_encode(s.as_bytes())),
            HesValue::Bytes(b) => format!("{}:bytes={}\n", f.tag, hex_encode(b)),
        };
        out.push_str(&line);
    }
    out
}

/// Decode Profile `0x04` (`HES-Text`) back into `Vec<HesField>`.
pub fn decode_hes_text(input: &str) -> Result<Vec<HesField>, HesV3Error> {
    let mut out = Vec::new();
    for raw_line in input.lines() {
        let line = raw_line.trim();
        if line.is_empty() {
            continue;
        }
        let (tag_str, rest) = line.split_once(':').ok_or(HesV3Error::InvalidVarint)?;
        let tag: u32 = tag_str.parse().map_err(|_| HesV3Error::InvalidVarint)?;
        let (kind, val_str) = rest.split_once('=').ok_or(HesV3Error::InvalidVarint)?;
        let value = match kind {
            "bool" => match val_str {
                "true" => HesValue::Bool(true),
                "false" => HesValue::Bool(false),
                _ => return Err(HesV3Error::InvalidVarint),
            },
            "u64" => HesValue::U64(val_str.parse().map_err(|_| HesV3Error::InvalidVarint)?),
            "i64" => HesValue::I64(val_str.parse().map_err(|_| HesV3Error::InvalidVarint)?),
            "dec" => {
                let (u_str, s_part) = val_str
                    .split_once(",scale=")
                    .ok_or(HesV3Error::InvalidVarint)?;
                let unscaled: i128 = u_str.parse().map_err(|_| HesV3Error::InvalidVarint)?;
                let scale: u8 = s_part.parse().map_err(|_| HesV3Error::InvalidVarint)?;
                HesValue::Decimal { unscaled, scale }
            }
            "text" => {
                let raw = hex_decode(val_str)?;
                let s = String::from_utf8(raw).map_err(|_| HesV3Error::InvalidUtf8)?;
                HesValue::Text(s)
            }
            "bytes" => HesValue::Bytes(hex_decode(val_str)?),
            _ => return Err(HesV3Error::InvalidVarint),
        };
        out.push(HesField { tag, value });
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_tv3_hes_aligned_struct_view_and_monotonic_verifier() {
        let mut buf = vec![0u8; 64];
        // Word 0: presence_mask = 0x03 (fields 0 and 1 present)
        buf[0..8].copy_from_slice(&0x0000_0000_0000_0003u64.to_le_bytes());
        // Word 1 (@ offset 8): ptr_raw_le = 0x00000013_00000021 (type=0b01, rel_offset=8 -> target=16, len=19)
        let ptr_word = encode_hes_slice_ptr(8, 19);
        assert_eq!(ptr_word, 0x0000_0013_0000_0021);
        buf[8..16].copy_from_slice(&ptr_word.to_le_bytes());
        buf[16..35].copy_from_slice(b"HyperII-Zero-Copy!!");

        let view = HesStructView::parse(&buf, 2).unwrap();
        assert!(view.is_present(0));
        assert!(view.is_present(1));
        assert!(!view.is_present(2));

        let mut verifier = HesArenaVerifier::new(&buf, 16, 8).unwrap();
        let resolved = verifier
            .resolve_forward_slice(8, view.get_u64(1, 8).unwrap())
            .unwrap();
        assert_eq!(resolved, b"HyperII-Zero-Copy!!");
        assert_eq!(verifier.high_water_mark(), 35);

        // CRITICAL-315 Test: Attempting to resolve an overlapping/aliasing pointer at offset 16 must FAIL!
        let err = verifier.resolve_forward_slice(8, ptr_word).unwrap_err();
        assert_eq!(
            err,
            HesV3Error::BackwardOrOverlappingAlias {
                target_start: 16,
                high_water_mark: 35
            }
        );
    }

    #[test]
    fn test_soa_64b_aligned_columns_adr317() {
        // Normative Table 8.3: count = 1000 -> Header 0x0000..0x0040, Col0 0x0040..0x1F80, Col1 0x1F80..0x2F40, Col2 0x2F40..0x3F00
        let buf = vec![0u8; 0x3F00];
        let (_, next0) = verify_soa_column(&buf, 0, 0x0040, 0x0040, 1000, 8).unwrap();
        assert_eq!(next0, 0x1F80);
        let (_, next1) = verify_soa_column(&buf, 0, next0, 0x1F80, 1000, 4).unwrap();
        assert_eq!(next1, 0x2F40);
        let (_, next2) = verify_soa_column(&buf, 0, next1, 0x2F40, 1000, 4).unwrap();
        assert_eq!(next2, 0x3F00);

        // Verify Doc 6's broken offset 0x0FC0 (4032) is rejected as overlapping!
        let broken = verify_soa_column(&buf, 0, 0x1F80, 0x0FC0, 1000, 4).unwrap_err();
        assert_eq!(
            broken,
            HesV3Error::OverlappingSoaColumns {
                prev_end: 0x1F80,
                next_start: 0x0FC0
            }
        );
    }

    #[test]
    fn test_hes_compact_and_bitmask_field_selection() {
        let fields = vec![
            HesField {
                tag: 1,
                value: HesValue::Text("ORD-9001".to_string()),
            },
            HesField {
                tag: 2,
                value: HesValue::Decimal {
                    unscaled: 19995,
                    scale: 2,
                },
            },
            HesField {
                tag: 3,
                value: HesValue::U64(42),
            },
        ];
        let encoded = encode_hes_record(&fields, true).unwrap();
        // Select only tag 1 and tag 3 via bitmask (0b1010 = 10)
        let projected = decode_hes_record(&encoded, Some((1 << 1) | (1 << 3))).unwrap();
        assert_eq!(projected.len(), 2);
        assert_eq!(projected[0].tag, 1);
        assert_eq!(projected[1].tag, 3);
    }
}
