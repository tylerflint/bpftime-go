package kernel

import (
	"errors"
	"time"

	"github.com/cilium/ebpf/ringbuf"
	"github.com/tylerflint/bpftime-go"
)

// kernelRingBufReader wraps a ringbuf.Reader to implement the bpftime.RingBufReader interface.
type kernelRingBufReader struct {
	r *ringbuf.Reader
}

// Read returns the next record, blocking until data is available.
func (kr *kernelRingBufReader) Read() (bpftime.Record, error) {
	rec, err := kr.r.Read()
	if err != nil {
		if errors.Is(err, ringbuf.ErrClosed) {
			return bpftime.Record{}, bpftime.ErrClosed
		}
		return bpftime.Record{}, err
	}
	return bpftime.Record{
		RawSample: rec.RawSample,
		Remaining: 0, // Not available in this version of cilium/ebpf
	}, nil
}

// ReadInto reads into an existing Record, reusing buffers.
func (kr *kernelRingBufReader) ReadInto(rec *bpftime.Record) error {
	var rbRec ringbuf.Record
	// Reuse the buffer from the bpftime.Record
	rbRec.RawSample = rec.RawSample
	err := kr.r.ReadInto(&rbRec)
	if err != nil {
		if errors.Is(err, ringbuf.ErrClosed) {
			return bpftime.ErrClosed
		}
		return err
	}
	rec.RawSample = rbRec.RawSample
	rec.Remaining = 0 // Not available in this version of cilium/ebpf
	return nil
}

// SetDeadline sets a deadline for blocking reads.
// Zero time removes the deadline.
func (kr *kernelRingBufReader) SetDeadline(t time.Time) {
	kr.r.SetDeadline(t)
}

// Close releases resources and unblocks pending reads.
func (kr *kernelRingBufReader) Close() error {
	return kr.r.Close()
}

// BufferSize returns the ring buffer size in bytes.
// Note: This returns 0 as BufferSize is not available in cilium/ebpf v0.12.0.
func (kr *kernelRingBufReader) BufferSize() int {
	return 0
}
