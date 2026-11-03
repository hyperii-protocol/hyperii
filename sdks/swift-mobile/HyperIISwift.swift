// =============================================================================
// HyperII v3.0 — iOS / macOS Swift Zero-Copy C-ABI Wrapper (ADR-312)
// =============================================================================
import Foundation

public final class HyperIIArcBuffer {
    private var rawHandle: OpaquePointer?
    public let data: Data

    public init(
        rawHandle: OpaquePointer,
        bytesPtr: UnsafeRawPointer,
        length: Int,
        releaseCallback: @escaping (OpaquePointer) -> Void
    ) {
        self.rawHandle = rawHandle
        self.data = Data(
            bytesNoCopy: UnsafeMutableRawPointer(mutating: bytesPtr),
            count: length,
            deallocator: .custom { _, _ in
                releaseCallback(rawHandle)
            }
        )
    }
}
