// =============================================================================
// HyperII v3.0 — .NET 9 / C# Zero-Copy Native P/Invoke & SafeHandle SDK
// Binds to hyperii_ffi.dll (ADR-312 Decoupled Refcounted Slab & ADR-314 Events)
// =============================================================================
using System;
using System.IO;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Text;

namespace HyperII.Sdk.V3
{
    public static partial class HyperIINative
    {
        public const uint HYPERII_ABI_VERSION_V3 = 3;
        public const int HYPERII_OK = 0;
        public const uint HYPERII_EVT_ACT_GET_READABLE = 0x04;

        static HyperIINative()
        {
            NativeLibrary.SetDllImportResolver(typeof(HyperIINative).Assembly, ResolveHyperIIFfi);
        }

        private static IntPtr ResolveHyperIIFfi(string libraryName, Assembly assembly, DllImportSearchPath? searchPath)
        {
            if (libraryName != "hyperii_ffi") return IntPtr.Zero;
            string libFile = RuntimeInformation.IsOSPlatform(OSPlatform.Windows)
                ? "hyperii_ffi.dll"
                : RuntimeInformation.IsOSPlatform(OSPlatform.OSX)
                    ? "libhyperii_ffi.dylib"
                    : "libhyperii_ffi.so";
            string[] candidates = new[]
            {
                Path.GetFullPath(Path.Combine(AppContext.BaseDirectory, "..", "..", "..", "..", "..", "target", "release", libFile)),
                Path.GetFullPath(Path.Combine(Directory.GetCurrentDirectory(), "target", "release", libFile)),
                Path.GetFullPath(Path.Combine(Directory.GetCurrentDirectory(), "..", "..", "target", "release", libFile))
            };
            foreach (string path in candidates)
            {
                if (File.Exists(path) && NativeLibrary.TryLoad(path, out IntPtr handle))
                {
                    return handle;
                }
            }
            return IntPtr.Zero;
        }

        [StructLayout(LayoutKind.Sequential)]
        public struct HyperIIStepResult
        {
            public int Status;
            public uint EventsMask;
            public ulong NextTimeoutMonoNs;
        }

        [StructLayout(LayoutKind.Sequential)]
        public unsafe struct HyperIIPathEndpoint
        {
            public uint StructSize;
            public uint PathId;
            public byte SubstrateType;
            public byte IsReliableCarrier;
            public byte AddrLen;
            public byte EcnCodepoint;
            public ushort PortOrPsm;
            public fixed byte AddrBytes[32];
        }

        [StructLayout(LayoutKind.Sequential)]
        public unsafe struct HyperIIPktIov
        {
            public byte* Base;
            public nuint Len;
            public nuint Capacity;
            public HyperIIPathEndpoint LocalEp;
            public HyperIIPathEndpoint RemoteEp;
            public ulong RxMonoNs;
        }

        [LibraryImport("hyperii_ffi", EntryPoint = "hyperii_abi_version")]
        public static partial uint AbiVersion();

        [LibraryImport("hyperii_ffi", EntryPoint = "hyperii_config_new")]
        public static partial IntPtr ConfigNew(uint abiVersion);

        [LibraryImport("hyperii_ffi", EntryPoint = "hyperii_config_free")]
        public static partial void ConfigFree(IntPtr cfg);

        [LibraryImport("hyperii_ffi", EntryPoint = "hyperii_conn_new")]
        public static unsafe partial IntPtr ConnNew(
            IntPtr cfg,
            byte* localHgei32B,
            byte* peerHgei32B,
            [MarshalAs(UnmanagedType.U1)] bool isServer);

        [LibraryImport("hyperii_ffi", EntryPoint = "hyperii_conn_free")]
        public static partial void ConnFree(IntPtr conn);

        [LibraryImport("hyperii_ffi", EntryPoint = "hyperii_conn_ingest_batch")]
        public static unsafe partial HyperIIStepResult ConnIngestBatch(
            IntPtr conn,
            HyperIIPktIov* rxPkts,
            nuint rxCount,
            ulong nowMonoNs,
            ulong vmGenCounter);

        [LibraryImport("hyperii_ffi", EntryPoint = "hyperii_channel_pop_zc")]
        public static unsafe partial int ChannelPopZc(
            IntPtr conn,
            ulong channelId,
            out IntPtr outBuf,
            [MarshalAs(UnmanagedType.U1)] out bool outFin);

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

    /// <summary>
    /// Wire-level AI Taint Tracking wrapper enforcing ADR-014 in .NET 9 / C#.
    /// </summary>
    public sealed class Tainted<T>
    {
        private readonly T _value;
        private readonly bool _sanitized;

        private Tainted(T value, bool sanitized)
        {
            _value = value;
            _sanitized = sanitized;
        }

        public static Tainted<T> Untrusted(T value) => new Tainted<T>(value, false);

        public Tainted<T> Sanitize(Func<T, bool> policy)
        {
            if (!policy(_value))
            {
                throw new InvalidOperationException("TAINT_POLICY_VIOLATION: Prompt injection blocked by policy (ADR-014)");
            }
            return new Tainted<T>(_value, true);
        }

        public T IntoTrustedSink()
        {
            if (!_sanitized)
            {
                throw new InvalidOperationException("TAINT_POLICY_VIOLATION: Unsanitized Tainted<T> cannot enter trusted sink");
            }
            return _value;
        }
    }

    public static class Program
    {
        public static unsafe int Main()
        {
            uint abi = HyperIINative.AbiVersion();
            if (abi != HyperIINative.HYPERII_ABI_VERSION_V3) return 1;

            IntPtr cfg = HyperIINative.ConfigNew(abi);
            if (cfg == IntPtr.Zero) return 2;

            byte* localHgei = stackalloc byte[32];
            byte* peerHgei = stackalloc byte[32];
            for (int i = 0; i < 32; i++) { localHgei[i] = 0x11; peerHgei[i] = 0x22; }

            IntPtr conn = HyperIINative.ConnNew(cfg, localHgei, peerHgei, true);
            if (conn == IntPtr.Zero) return 3;

            // TV-2 16B Short Header + 16B payload ("DotNet9ZeroCopy!")
            byte[] wire = new byte[32]
            {
                0x49, 0x02, 0x00, 0x07, 0xa1, 0xb2, 0xc3, 0xd4,
                0xe5, 0xf6, 0x07, 0x18, 0x00, 0x01, 0x86, 0xa0,
                (byte)'D', (byte)'o', (byte)'t', (byte)'N', (byte)'e', (byte)'t', (byte)'9', (byte)'Z',
                (byte)'e', (byte)'r', (byte)'o', (byte)'C', (byte)'o', (byte)'p', (byte)'y', (byte)'!'
            };

            fixed (byte* wirePtr = wire)
            {
                HyperIINative.HyperIIPathEndpoint ep = default;
                ep.StructSize = (uint)sizeof(HyperIINative.HyperIIPathEndpoint);
                ep.PathId = 2;
                HyperIINative.HyperIIPktIov iov = new HyperIINative.HyperIIPktIov
                {
                    Base = wirePtr,
                    Len = (nuint)wire.Length,
                    Capacity = (nuint)wire.Length,
                    LocalEp = ep,
                    RemoteEp = ep,
                    RxMonoNs = 1000
                };

                var step = HyperIINative.ConnIngestBatch(conn, &iov, 1, 1000, 1);
                if (step.Status != 1 || (step.EventsMask & HyperIINative.HYPERII_EVT_ACT_GET_READABLE) == 0)
                    return 4;
            }

            if (HyperIINative.ChannelPopZc(conn, 0, out IntPtr rawBuf, out _) != HyperIINative.HYPERII_OK)
                return 5;

            using var safeBuf = new HyperIIArcBufferSafeHandle(rawBuf);

            // ADR-312 Proof: Free conn & cfg BEFORE reading safeBuf!
            HyperIINative.ConnFree(conn);
            HyperIINative.ConfigFree(cfg);

            string decoded = Encoding.UTF8.GetString(safeBuf.AsReadOnlySpan());
            if (decoded != "DotNet9ZeroCopy!") return 6;

            // ADR-014 Tainted<T> enforcement in C#
            var clean = Tainted<string>.Untrusted("ORD_9001")
                .Sanitize(s => !s.Contains("DROP TABLE"))
                .IntoTrustedSink();
            if (clean != "ORD_9001") return 7;

            Console.WriteLine("[.NET 9 C# SDK] PASS: Native hyperii_ffi.dll SafeHandle zero-copy slab (ADR-312) & Tainted<T> (ADR-014) verified.");
            return 0;
        }
    }
}
