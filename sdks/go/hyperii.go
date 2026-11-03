// Package hyperii provides Go zero-copy bindings over hyperii_v3.h (ADR-312).
package hyperii

import (
	"runtime"
	"unsafe"
)

// ArcBuffer wraps an atomic reference-counted hyperii_arc_buf_t* slab slot
// whose lifetime is decoupled from hyperii_conn_t (ADR-312).
type ArcBuffer struct {
	rawPtr uintptr
	data   []byte
}

// NewArcBufferFromRaw constructs a zero-copy Go byte slice backed by the Rust
// LockFreeSlabPool and registers a GC finalizer to invoke hyperii_arc_buf_release.
func NewArcBufferFromRaw(rawBuf uintptr, dataPtr unsafe.Pointer, length int, releaseFn func(uintptr)) *ArcBuffer {
	ab := &ArcBuffer{
		rawPtr: rawBuf,
		data:   unsafe.Slice((*byte)(dataPtr), length),
	}
	runtime.SetFinalizer(ab, func(b *ArcBuffer) {
		if b.rawPtr != 0 && releaseFn != nil {
			releaseFn(b.rawPtr)
			b.rawPtr = 0
		}
	})
	return ab
}

func (b *ArcBuffer) Bytes() []byte {
	return b.data
}
