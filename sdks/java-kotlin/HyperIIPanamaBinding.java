package io.hyperii.sdk.v3;

import java.lang.foreign.Arena;
import java.lang.foreign.FunctionDescriptor;
import java.lang.foreign.Linker;
import java.lang.foreign.MemorySegment;
import java.lang.foreign.SymbolLookup;
import java.lang.foreign.ValueLayout;
import java.lang.invoke.MethodHandle;

/**
 * HyperII v3.0 — JDK 22+ Project Panama Zero-Copy Foreign Function & Memory Binding.
 * Wraps hyperii_arc_buf_t as a native MemorySegment with deterministic Arena cleanup (ADR-312).
 */
public final class HyperIIPanamaBinding {
    private final MethodHandle abiVersionMh;
    private final MethodHandle arcBufPtrMh;
    private final MethodHandle arcBufLenMh;
    private final MethodHandle arcBufReleaseMh;

    public HyperIIPanamaBinding(SymbolLookup lookup) {
        Linker linker = Linker.nativeLinker();
        this.abiVersionMh = linker.downcallHandle(
            lookup.find("hyperii_abi_version").orElseThrow(),
            FunctionDescriptor.of(ValueLayout.JAVA_INT)
        );
        this.arcBufPtrMh = linker.downcallHandle(
            lookup.find("hyperii_arc_buf_ptr").orElseThrow(),
            FunctionDescriptor.of(ValueLayout.ADDRESS, ValueLayout.ADDRESS)
        );
        this.arcBufLenMh = linker.downcallHandle(
            lookup.find("hyperii_arc_buf_len").orElseThrow(),
            FunctionDescriptor.of(ValueLayout.JAVA_LONG, ValueLayout.ADDRESS)
        );
        this.arcBufReleaseMh = linker.downcallHandle(
            lookup.find("hyperii_arc_buf_release").orElseThrow(),
            FunctionDescriptor.ofVoid(ValueLayout.ADDRESS)
        );
    }

    public MemorySegment wrapZeroCopyArcBuffer(MemorySegment rawArcBuf, Arena scopeArena) throws Throwable {
        MemorySegment ptr = (MemorySegment) arcBufPtrMh.invokeExact(rawArcBuf);
        long len = (long) arcBufLenMh.invokeExact(rawArcBuf);
        return ptr.reinterpret(len, scopeArena, ignored -> {
            try {
                arcBufReleaseMh.invokeExact(rawArcBuf);
            } catch (Throwable t) {
                throw new RuntimeException(t);
            }
        });
    }
}
