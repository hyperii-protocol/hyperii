// =============================================================================
// HyperII v3.0 — .NET 9 / C# Zero-Copy Native P/Invoke & SafeHandle SDK
// Binds to hyperii_ffi.dll (ADR-312 Decoupled Refcounted Slab & ADR-314 Events)
// =============================================================================
using System;
using System.Runtime.InteropServices;

namespace HyperII.Sdk.V3
{
    public static partial class HyperIINative
    {
        public const uint HYPERII_ABI_VERSION_V3 = 0x0003_0000;
        public const int HYPERII_OK = 0;
        public const uint HYPERII_EVT_CHANNEL_READABLE = 1u << 0;

        [StructLayout(LayoutKind.Sequential)]
        public unsafe struct HyperIIIoVec
        {
            public byte* Base;
            public nuint Len;
        }

        [LibraryImport("hyperii_ffi", EntryPoint = "hyperii_abi_version")]
        public static partial uint AbiVersion();

        [LibraryImport("hyperii_ffi", EntryPoint = "hyperii_config_new")]
        public static partial IntPtr ConfigNew(uint abiVersion);

        [LibraryImport("hyperii_ffi", EntryPoint = "hyperii_config_free")]
        public static partial void ConfigFree(IntPtr cfg);

        [LibraryImport("hyperii_ffi", EntryPoint = "hyperii_arc_buf_ptr")]
        public static unsafe partial byte* ArcBufPtr(IntPtr buf);

        [LibraryImport("hyperii_ffi", EntryPoint = "hyperii_arc_buf_len")]
        public static partial nuint ArcBufLen(IntPtr buf);

        [LibraryImport("hyperii_ffi", EntryPoint = "hyperii_arc_buf_release")]
        public static partial void ArcBufRelease(IntPtr buf);
    }

    /// <summary>
    /// SafeHandle wrapping a decoupled <c>hyperii_arc_buf_t*</c> (ADR-312).
    /// Outlives <c>hyperii_conn_t</c> safely via global lock-free slab reference counting.
    /// </summary>
    public sealed class HyperIIArcBufferSafeHandle : SafeHandle
    {
        public HyperIIArcBufferSafeHandle(IntPtr handle) : base(IntPtr.Zero, ownsHandle: true)
        {
            SetHandle(handle);
        }

        public override bool IsInvalid => handle == IntPtr.Zero;

        public unsafe ReadOnlySpan<byte> AsReadOnlySpan()
        {
            if (IsInvalid) return ReadOnlySpan<byte>.Empty;
            byte* ptr = HyperIINative.ArcBufPtr(handle);
            int len = checked((int)HyperIINative.ArcBufLen(handle));
            return new ReadOnlySpan<byte>(ptr, len);
        }

        protected override bool ReleaseHandle()
        {
            HyperIINative.ArcBufRelease(handle);
            return true;
        }
    }
}
