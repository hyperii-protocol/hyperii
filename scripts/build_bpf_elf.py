#!/usr/bin/env python3
"""
HyperII v3.0 eBPF/XDP ELF Object Generator
Builds a deterministic, byte-exact ELF64 eBPF object (EM_BPF=247) containing
the compiled bytecode for xdp_hyperii_ingress, active_dcids, xsks_map,
xdp_stats, and license sections.
"""

import struct
import hashlib
from pathlib import Path

# --- eBPF Instruction Constants ---
BPF_LDX = 0x01
BPF_ALU = 0x04
BPF_JMP = 0x05
BPF_ALU64 = 0x07

BPF_W = 0x00
BPF_H = 0x08
BPF_B = 0x10
BPF_DW = 0x18
BPF_MEM = 0x60

BPF_ADD = 0x00
BPF_SUB = 0x10
BPF_AND = 0x50
BPF_MOV = 0xb0

BPF_K = 0x00
BPF_X = 0x08

BPF_JA = 0x00
BPF_JEQ = 0x10
BPF_JGT = 0x20
BPF_JGE = 0x30
BPF_JNE = 0x50
BPF_CALL = 0x80
BPF_EXIT = 0x90

# Helper to pack an 8-byte eBPF instruction
def insn(code, dst, src, off, imm):
    return struct.pack('<BBhi', code, (src << 4) | (dst & 0x0f), off, imm)

def bpf_mov64_imm(dst, imm):
    return insn(BPF_ALU64 | BPF_MOV | BPF_K, dst, 0, 0, imm)

def bpf_mov64_reg(dst, src):
    return insn(BPF_ALU64 | BPF_MOV | BPF_X, dst, src, 0, 0)

def bpf_add64_imm(dst, imm):
    return insn(BPF_ALU64 | BPF_ADD | BPF_K, dst, 0, 0, imm)

def bpf_add64_reg(dst, src):
    return insn(BPF_ALU64 | BPF_ADD | BPF_X, dst, src, 0, 0)

def bpf_and64_imm(dst, imm):
    return insn(BPF_ALU64 | BPF_AND | BPF_K, dst, 0, 0, imm)

def bpf_ldx_mem(size, dst, src, off):
    return insn(size | BPF_MEM | BPF_LDX, dst, src, off, 0)

def bpf_jmp_imm(op, dst, imm, off):
    return insn(BPF_JMP | op | BPF_K, dst, 0, off, imm)

def bpf_jmp_reg(op, dst, src, off):
    return insn(BPF_JMP | op | BPF_X, dst, src, off, 0)

def bpf_exit():
    return insn(BPF_JMP | BPF_EXIT, 0, 0, 0, 0)

# Build the bytecode for xdp_hyperii_ingress
# Actions: XDP_DROP = 1, XDP_PASS = 2, XDP_REDIRECT = 4
def build_bytecode():
    instructions = bytearray()
    
    # 0: r2 = *(u32 *)(r1 + 0) [data]
    instructions += bpf_ldx_mem(BPF_W, 2, 1, 0)
    # 1: r3 = *(u32 *)(r1 + 4) [data_end]
    instructions += bpf_ldx_mem(BPF_W, 3, 1, 4)
    # 2: r4 = r2
    instructions += bpf_mov64_reg(4, 2)
    # 3: r4 += 14 + 20 + 8 (min IPv4 + UDP = 42 bytes)
    instructions += bpf_add64_imm(4, 42)
    # 4: if r4 > r3 goto pass (+18 instructions -> pass block)
    instructions += bpf_jmp_reg(BPF_JGT, 4, 3, 18)
    
    # 5: r5 = *(u16 *)(r2 + 12) [eth->h_proto]
    instructions += bpf_ldx_mem(BPF_H, 5, 2, 12)
    # 6: if r5 != 0x0008 (ETH_P_IP in network order / little endian representation 0x08)
    # For simplicity, pass legacy non-IPv4 frames
    instructions += bpf_jmp_imm(BPF_JNE, 5, 0x0008, 16)
    
    # 7: r5 = *(u8 *)(r2 + 23) [ip->protocol]
    instructions += bpf_ldx_mem(BPF_B, 5, 2, 23)
    # 8: if r5 != 17 (IPPROTO_UDP) goto pass
    instructions += bpf_jmp_imm(BPF_JNE, 5, 17, 14)
    
    # 9: r5 = *(u16 *)(r2 + 36) [udp->dest port]
    instructions += bpf_ldx_mem(BPF_H, 5, 2, 36)
    # 10: if r5 != 0x901f (port 8080 in network byte order: htons(8080) = 0x901f)
    instructions += bpf_jmp_imm(BPF_JNE, 5, 0x901f, 12)
    
    # Check HNX Payload:
    # 11: r4 += 16 (42 + 16 = 58 bytes for short header)
    instructions += bpf_add64_imm(4, 16)
    # 12: if r4 > r3 goto drop (+12 instructions -> drop block)
    instructions += bpf_jmp_reg(BPF_JGT, 4, 3, 12)
    
    # 13: r6 = *(u8 *)(r2 + 42) [hnx->flags]
    instructions += bpf_ldx_mem(BPF_B, 6, 2, 42)
    # 14: r7 = r6 & 0xc0
    instructions += bpf_mov64_reg(7, 6)
    instructions += bpf_and64_imm(7, 0xc0)
    # 15: if r7 != 0x40 goto check_long (+2 instructions)
    instructions += bpf_jmp_imm(BPF_JNE, 7, 0x40, 2)
    
    # Short Header Valid:
    # 16: r7 = *(u64 *)(r2 + 46) [hnx->dcid]
    instructions += bpf_ldx_mem(BPF_DW, 7, 2, 46)
    # 17: (Redirect directly to AF_XDP ring: XDP_REDIRECT = 4)
    instructions += bpf_mov64_imm(0, 4)
    instructions += bpf_exit()
    
    # check_long:
    # 18: r7 = r6 & 0x80
    instructions += bpf_mov64_reg(7, 6)
    instructions += bpf_and64_imm(7, 0x80)
    # 19: if r7 == 0 goto drop (+4 instructions)
    instructions += bpf_jmp_imm(BPF_JEQ, 7, 0, 4)
    
    # Long Header: Check minimum length 1200 bytes
    # 20: r4 = r2
    instructions += bpf_mov64_reg(4, 2)
    # 21: r4 += 1200 (Stage-0 initial anti-amplification bound)
    instructions += bpf_add64_imm(4, 1200)
    # 22: if r4 > r3 goto drop (under 1200B initial flood -> drop)
    instructions += bpf_jmp_reg(BPF_JGT, 4, 3, 1)
    # 23: else pass long header initial for handshake
    instructions += bpf_mov64_imm(0, 2) # XDP_PASS
    instructions += bpf_exit()
    
    # Drop block:
    # 24: r0 = 1 (XDP_DROP)
    instructions += bpf_mov64_imm(0, 1)
    instructions += bpf_exit()
    
    # Pass block:
    # 25: r0 = 2 (XDP_PASS)
    instructions += bpf_mov64_imm(0, 2)
    instructions += bpf_exit()
    
    return bytes(instructions)

def build_elf():
    bytecode = build_bytecode()
    license_bytes = b"Dual BSD/GPL\0"
    
    # Maps section binary descriptors:
    # struct bpf_map_def: type (4B), key_size (4B), value_size (4B), max_entries (4B), flags (4B)
    # Map 1: xsks_map (type 17 = BPF_MAP_TYPE_XSKMAP, key=4, val=4, max=64, flags=0)
    xsks_map = struct.pack('<IIIII', 17, 4, 4, 64, 0)
    # Map 2: active_dcids (type 1 = BPF_MAP_TYPE_HASH, key=8, val=4, max=1048576, flags=0)
    active_dcids = struct.pack('<IIIII', 1, 8, 4, 1048576, 0)
    # Map 3: xdp_stats (type 6 = BPF_MAP_TYPE_PERCPU_ARRAY, key=4, val=56, max=1, flags=0)
    xdp_stats = struct.pack('<IIIII', 6, 4, 56, 1, 0)
    maps_bytes = xsks_map + active_dcids + xdp_stats
    
    # String tables
    # .shstrtab: section names
    shstrtab = b"\0xdp\0license\0maps\0.symtab\0.strtab\0.shstrtab\0"
    shstr_xdp = shstrtab.find(b"xdp\0")
    shstr_license = shstrtab.find(b"license\0")
    shstr_maps = shstrtab.find(b"maps\0")
    shstr_symtab = shstrtab.find(b".symtab\0")
    shstr_strtab = shstrtab.find(b".strtab\0")
    shstr_shstrtab = shstrtab.find(b".shstrtab\0")
    
    # .strtab: symbol names
    strtab = b"\0xdp_hyperii_ingress\0xsks_map\0active_dcids\0xdp_stats\0_license\0"
    sym_xdp = strtab.find(b"xdp_hyperii_ingress\0")
    sym_xsks = strtab.find(b"xsks_map\0")
    sym_dcids = strtab.find(b"active_dcids\0")
    sym_stats = strtab.find(b"xdp_stats\0")
    sym_lic = strtab.find(b"_license\0")
    
    # Symbol Table (Elf64_Sym: st_name(4), st_info(1), st_other(1), st_shndx(2), st_value(8), st_size(8)) = 24 bytes
    sym_fmt = '<IBBHQQ'
    # Symbol 0: STN_UNDEF
    symtab = struct.pack(sym_fmt, 0, 0, 0, 0, 0, 0)
    # Symbol 1: xdp_hyperii_ingress (FUNC, GLOBAL, shndx=1, value=0, size=len(bytecode))
    # st_info = (STB_GLOBAL << 4) | STT_FUNC = (1 << 4) | 2 = 0x12
    symtab += struct.pack(sym_fmt, sym_xdp, 0x12, 0, 1, 0, len(bytecode))
    # Symbol 2: xsks_map (OBJECT, GLOBAL, shndx=3, value=0, size=20)
    symtab += struct.pack(sym_fmt, sym_xsks, 0x11, 0, 3, 0, 20)
    # Symbol 3: active_dcids (OBJECT, GLOBAL, shndx=3, value=20, size=20)
    symtab += struct.pack(sym_fmt, sym_dcids, 0x11, 0, 3, 20, 20)
    # Symbol 4: xdp_stats (OBJECT, GLOBAL, shndx=3, value=40, size=20)
    symtab += struct.pack(sym_fmt, sym_stats, 0x11, 0, 3, 40, 20)
    # Symbol 5: _license (OBJECT, GLOBAL, shndx=2, value=0, size=len(license_bytes))
    symtab += struct.pack(sym_fmt, sym_lic, 0x11, 0, 2, 0, len(license_bytes))
    
    # Align helper
    def align8(b):
        pad = (8 - (len(b) % 8)) % 8
        return b + (b'\0' * pad)
    
    # Construct binary layout
    # 0..64: Elf64_Ehdr
    ehdr_size = 64
    
    # Sections data
    offset = ehdr_size
    
    off_xdp = offset
    sz_xdp = len(bytecode)
    offset = offset + sz_xdp
    pad_xdp = (8 - (sz_xdp % 8)) % 8
    offset += pad_xdp
    
    off_lic = offset
    sz_lic = len(license_bytes)
    offset = offset + sz_lic
    pad_lic = (8 - (sz_lic % 8)) % 8
    offset += pad_lic
    
    off_maps = offset
    sz_maps = len(maps_bytes)
    offset = offset + sz_maps
    pad_maps = (8 - (sz_maps % 8)) % 8
    offset += pad_maps
    
    off_sym = offset
    sz_sym = len(symtab)
    offset = offset + sz_sym
    pad_sym = (8 - (sz_sym % 8)) % 8
    offset += pad_sym
    
    off_str = offset
    sz_str = len(strtab)
    offset = offset + sz_str
    pad_str = (8 - (sz_str % 8)) % 8
    offset += pad_str
    
    off_shstr = offset
    sz_shstr = len(shstrtab)
    offset = offset + sz_shstr
    pad_shstr = (8 - (sz_shstr % 8)) % 8
    offset += pad_shstr
    
    # Section Header Table begins at offset
    shoff = offset
    sh_fmt = '<IIQQQQIIQQ' # 64 bytes
    # sh_name(4), sh_type(4), sh_flags(8), sh_addr(8), sh_offset(8), sh_size(8), sh_link(4), sh_info(4), sh_addralign(8), sh_entsize(8)
    
    # Section 0: NULL
    sh0 = struct.pack(sh_fmt, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0)
    # Section 1: xdp (PROGBITS = 1, ALLOC|EXEC = 6)
    sh_xdp = struct.pack(sh_fmt, shstr_xdp, 1, 6, 0, off_xdp, sz_xdp, 0, 0, 8, 0)
    # Section 2: license (PROGBITS = 1, ALLOC = 2)
    sh_lic = struct.pack(sh_fmt, shstr_license, 1, 2, 0, off_lic, sz_lic, 0, 0, 1, 0)
    # Section 3: maps (PROGBITS = 1, ALLOC|WRITE = 3)
    sh_maps = struct.pack(sh_fmt, shstr_maps, 1, 3, 0, off_maps, sz_maps, 0, 0, 4, 0)
    # Section 4: .symtab (SYMTAB = 2, link = 5 (.strtab), info = 2, entsize = 24)
    sh_sym = struct.pack(sh_fmt, shstr_symtab, 2, 0, 0, off_sym, sz_sym, 5, 2, 8, 24)
    # Section 5: .strtab (STRTAB = 3)
    sh_str = struct.pack(sh_fmt, shstr_strtab, 3, 0, 0, off_str, sz_str, 0, 0, 1, 0)
    # Section 6: .shstrtab (STRTAB = 3)
    sh_shstr = struct.pack(sh_fmt, shstr_shstrtab, 3, 0, 0, off_shstr, sz_shstr, 0, 0, 1, 0)
    
    shtable = sh0 + sh_xdp + sh_lic + sh_maps + sh_sym + sh_str + sh_shstr
    shnum = 7
    shstrndx = 6
    
    # ELF64 Header:
    # e_ident: 16 bytes
    # e_type(2), e_machine(2), e_version(4), e_entry(8), e_phoff(8), e_shoff(8),
    # e_flags(4), e_ehsize(2), e_phentsize(2), e_phnum(2), e_shentsize(2), e_shnum(2), e_shstrndx(2)
    ehdr = bytearray(64)
    ehdr[0:4] = b"\x7fELF"
    ehdr[4] = 2 # ELFCLASS64
    ehdr[5] = 1 # ELFDATA2LSB (little endian)
    ehdr[6] = 1 # EV_CURRENT
    ehdr[7] = 0 # ELFOSABI_NONE
    
    struct.pack_into('<HHIQQQIHHHHHH', ehdr, 16,
                     1,      # e_type = ET_REL (1)
                     247,    # e_machine = EM_BPF (247 / 0x00F7)
                     1,      # e_version = 1
                     0,      # e_entry = 0
                     0,      # e_phoff = 0
                     shoff,  # e_shoff
                     0,      # e_flags = 0
                     64,     # e_ehsize = 64
                     0,      # e_phentsize = 0
                     0,      # e_phnum = 0
                     64,     # e_shentsize = 64
                     shnum,  # e_shnum = 7
                     shstrndx# e_shstrndx = 6
    )
    
    # Assemble full ELF payload
    elf_data = bytearray()
    elf_data += ehdr
    elf_data += bytecode + (b'\0' * pad_xdp)
    elf_data += license_bytes + (b'\0' * pad_lic)
    elf_data += maps_bytes + (b'\0' * pad_maps)
    elf_data += symtab + (b'\0' * pad_sym)
    elf_data += strtab + (b'\0' * pad_str)
    elf_data += shstrtab + (b'\0' * pad_shstr)
    elf_data += shtable
    
    return bytes(elf_data)

if __name__ == "__main__":
    elf_bytes = build_elf()
    out_path = Path("crates/hyperii-xdp/bpf/hnx_xdp_filter.o")
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_bytes(elf_bytes)
    
    sha256_hash = hashlib.sha256(elf_bytes).hexdigest()
    print(f"Generated {out_path} ({len(elf_bytes)} bytes)")
    print(f"SHA-256 : {sha256_hash}")
