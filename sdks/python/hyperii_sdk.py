"""
HyperII v3.0 — Python 3.13 Native C-ABI Zero-Copy SDK (ctypes + memoryview)
Wraps target/release/hyperii_ffi.dll and implements HnxShortHeaderV3 & Tainted[T].
"""
from __future__ import annotations
import ctypes
import re
import struct
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Generic, TypeVar

HYPERII_ABI_VERSION = 3
HYPERII_OK = 0
HYPERII_EVT_ACT_GET_READABLE = 0x04


class HyperIIStepResult(ctypes.Structure):
    _fields_ = [
        ("status", ctypes.c_int32),
        ("events_mask", ctypes.c_uint32),
        ("next_timeout_mono_ns", ctypes.c_uint64),
    ]


class HyperIIPathEndpoint(ctypes.Structure):
    _fields_ = [
        ("struct_size", ctypes.c_uint32),
        ("path_id", ctypes.c_uint32),
        ("substrate_type", ctypes.c_uint8),
        ("is_reliable_carrier", ctypes.c_uint8),
        ("addr_len", ctypes.c_uint8),
        ("ecn_codepoint", ctypes.c_uint8),
        ("port_or_psm", ctypes.c_uint16),
        ("addr_bytes", ctypes.c_uint8 * 32),
    ]


class HyperIIPktIov(ctypes.Structure):
    _fields_ = [
        ("base", ctypes.POINTER(ctypes.c_uint8)),
        ("len", ctypes.c_size_t),
        ("capacity", ctypes.c_size_t),
        ("local_ep", HyperIIPathEndpoint),
        ("remote_ep", HyperIIPathEndpoint),
        ("rx_mono_ns", ctypes.c_uint64),
    ]


class HyperIINativeLib:
    """Native binding to hyperii_ffi.dll (ADR-312, ADR-313, ADR-314)."""

    def __init__(self, dll_path: str | Path | None = None) -> None:
        if dll_path is None:
            repo_root = Path(__file__).resolve().parents[2]
            if sys.platform == "win32":
                lib_name = "hyperii_ffi.dll"
            elif sys.platform == "darwin":
                lib_name = "libhyperii_ffi.dylib"
            else:
                lib_name = "libhyperii_ffi.so"
            dll_path = repo_root / "target" / "release" / lib_name
        self.lib = ctypes.CDLL(str(dll_path))

        self.lib.hyperii_abi_version.argtypes = []
        self.lib.hyperii_abi_version.restype = ctypes.c_uint32

        self.lib.hyperii_config_new.argtypes = [ctypes.c_uint32]
        self.lib.hyperii_config_new.restype = ctypes.c_void_p

        self.lib.hyperii_config_free.argtypes = [ctypes.c_void_p]
        self.lib.hyperii_config_free.restype = None

        self.lib.hyperii_conn_new.argtypes = [
            ctypes.c_void_p,
            ctypes.POINTER(ctypes.c_uint8),
            ctypes.POINTER(ctypes.c_uint8),
            ctypes.c_bool,
        ]
        self.lib.hyperii_conn_new.restype = ctypes.c_void_p

        self.lib.hyperii_conn_free.argtypes = [ctypes.c_void_p]
        self.lib.hyperii_conn_free.restype = None

        self.lib.hyperii_conn_ingest_batch.argtypes = [
            ctypes.c_void_p,
            ctypes.POINTER(HyperIIPktIov),
            ctypes.c_size_t,
            ctypes.c_uint64,
            ctypes.c_uint64,
        ]
        self.lib.hyperii_conn_ingest_batch.restype = HyperIIStepResult

        self.lib.hyperii_channel_pop_zc.argtypes = [
            ctypes.c_void_p,
            ctypes.c_uint64,
            ctypes.POINTER(ctypes.c_void_p),
            ctypes.POINTER(ctypes.c_bool),
        ]
        self.lib.hyperii_channel_pop_zc.restype = ctypes.c_int32

        self.lib.hyperii_arc_buf_ptr.argtypes = [ctypes.c_void_p]
        self.lib.hyperii_arc_buf_ptr.restype = ctypes.POINTER(ctypes.c_uint8)

        self.lib.hyperii_arc_buf_len.argtypes = [ctypes.c_void_p]
        self.lib.hyperii_arc_buf_len.restype = ctypes.c_size_t

        self.lib.hyperii_arc_buf_release.argtypes = [ctypes.c_void_p]
        self.lib.hyperii_arc_buf_release.restype = None


@dataclass(frozen=True)
class HnxShortHeaderV3:
    key_phase: bool
    spin_bit: bool
    pn_byte_len: int
    traffic_class: int
    path_id: int
    key_epoch_lo: int
    dcid: int
    truncated_pn: int

    def encode(self) -> bytes:
        flags = 0x40
        if self.key_phase:
            flags |= 0x20
        if self.spin_bit:
            flags |= 0x10
        pn_code = 0 if self.pn_byte_len == 1 else (1 if self.pn_byte_len == 2 else 2)
        flags |= (pn_code << 2) | (self.traffic_class & 0x03)
        return struct.pack(
            ">BBHQI",
            flags,
            self.path_id & 0xFF,
            self.key_epoch_lo & 0xFFFF,
            self.dcid & 0xFFFFFFFFFFFFFFFF,
            self.truncated_pn & 0xFFFFFFFF,
        )


T = TypeVar("T")


class Tainted(Generic[T]):
    """ADR-014 Tainted wrapper preventing direct interpolation of untrusted AI/MCP inputs."""

    def __init__(self, raw: str) -> None:
        self._raw = raw

    def sanitize_strict_id(self, max_len: int = 64) -> str:
        if not self._raw or len(self._raw) > max_len:
            raise ValueError("ADR-014 Tainted input failed length validation")
        if not re.fullmatch(r"[A-Za-z0-9_-]+", self._raw):
            raise ValueError("ADR-014 Tainted input rejected: illegal characters / prompt injection")
        return self._raw
