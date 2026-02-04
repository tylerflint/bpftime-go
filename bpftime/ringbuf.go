package bpftime

/*
#include <stdint.h>
#include <stddef.h>
*/
import "C"

import (
	"errors"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unsafe"

	bpftimego "github.com/tylerflint/bpftime-go"
)

// Ring buffer reader errors
var (
	ErrRingBufClosed = errors.New("ring buffer reader closed")
	ErrDeadline      = errors.New("deadline exceeded")
)

// bpftimeRingBufReader implements the bpftime.RingBufReader interface.
type bpftimeRingBufReader struct {
	fd         int
	records    chan bpftimego.Record
	done       chan struct{}
	id         uintptr
	deadline   time.Time
	deadlineMu sync.Mutex
	bufferSize int
	closed     int32 // atomic
	wg         sync.WaitGroup
}

// Global registry for ring buffer readers.
// CGO callbacks can't receive Go pointers, so we use a registry.
var (
	readerRegistry   = make(map[uintptr]*bpftimeRingBufReader)
	readerRegistryMu sync.RWMutex
	readerNextID     uintptr
)

// registerReader adds a reader to the global registry.
func registerReader(r *bpftimeRingBufReader) uintptr {
	readerRegistryMu.Lock()
	defer readerRegistryMu.Unlock()

	readerNextID++
	id := readerNextID
	readerRegistry[id] = r
	return id
}

// unregisterReader removes a reader from the global registry.
func unregisterReader(id uintptr) {
	readerRegistryMu.Lock()
	defer readerRegistryMu.Unlock()

	delete(readerRegistry, id)
}

// getReader retrieves a reader from the global registry.
func getReader(id uintptr) *bpftimeRingBufReader {
	readerRegistryMu.RLock()
	defer readerRegistryMu.RUnlock()

	return readerRegistry[id]
}

// goRingbufCallback is called from C when data is available in the ring buffer.
// It must be exported so CGO can call it.
//
//export goRingbufCallback
func goRingbufCallback(ctx unsafe.Pointer, data unsafe.Pointer, length C.size_t) C.int {
	id := uintptr(ctx)
	reader := getReader(id)
	if reader == nil {
		return -1
	}

	// Check if reader is closed
	if atomic.LoadInt32(&reader.closed) != 0 {
		return -1
	}

	// Copy data immediately (CGO data is only valid during callback)
	record := bpftimego.Record{
		RawSample: C.GoBytes(data, C.int(length)),
	}

	// Non-blocking send to channel
	select {
	case reader.records <- record:
		return 0
	default:
		// Channel full, drop record
		return 0
	}
}

// newRingBufReader creates a new ring buffer reader for the given map.
func newRingBufReader(m bpftimego.Map, bufferSize int) (*bpftimeRingBufReader, error) {
	bm, ok := m.(*bpftimeMap)
	if !ok {
		return nil, errors.New("map is not a bpftime map")
	}

	// Verify this is a ring buffer map
	if !cgoIsRingbuf(bm.fd) {
		return nil, errors.New("map is not a ring buffer")
	}

	r := &bpftimeRingBufReader{
		fd:         bm.fd,
		records:    make(chan bpftimego.Record, 64), // Buffered channel
		done:       make(chan struct{}),
		bufferSize: bufferSize,
	}

	// Register the reader so CGO callbacks can find it
	r.id = registerReader(r)

	// Start polling goroutine
	r.wg.Add(1)
	go r.pollLoop()

	return r, nil
}

// pollLoop continuously polls the ring buffer for new data.
func (r *bpftimeRingBufReader) pollLoop() {
	defer r.wg.Done()

	for {
		select {
		case <-r.done:
			return
		default:
			// Poll the ring buffer
			_, err := cgoRingbufPoll(r.fd, r.id)
			if err != nil {
				// Check if we're closing
				if atomic.LoadInt32(&r.closed) != 0 {
					return
				}
				// Small sleep on error to avoid busy loop
				time.Sleep(time.Millisecond)
				continue
			}

			// Small sleep to avoid busy polling when no data
			time.Sleep(time.Millisecond)
		}
	}
}

// Read returns the next record, blocking until data is available.
func (r *bpftimeRingBufReader) Read() (bpftimego.Record, error) {
	if atomic.LoadInt32(&r.closed) != 0 {
		return bpftimego.Record{}, ErrRingBufClosed
	}

	r.deadlineMu.Lock()
	deadline := r.deadline
	r.deadlineMu.Unlock()

	if !deadline.IsZero() {
		// With deadline
		timeout := time.Until(deadline)
		if timeout <= 0 {
			return bpftimego.Record{}, ErrDeadline
		}

		timer := time.NewTimer(timeout)
		defer timer.Stop()

		select {
		case rec, ok := <-r.records:
			if !ok {
				return bpftimego.Record{}, ErrRingBufClosed
			}
			return rec, nil
		case <-timer.C:
			return bpftimego.Record{}, ErrDeadline
		case <-r.done:
			return bpftimego.Record{}, ErrRingBufClosed
		}
	}

	// Without deadline
	select {
	case rec, ok := <-r.records:
		if !ok {
			return bpftimego.Record{}, ErrRingBufClosed
		}
		return rec, nil
	case <-r.done:
		return bpftimego.Record{}, ErrRingBufClosed
	}
}

// ReadInto reads into an existing Record, reusing buffers.
func (r *bpftimeRingBufReader) ReadInto(rec *bpftimego.Record) error {
	if atomic.LoadInt32(&r.closed) != 0 {
		return ErrRingBufClosed
	}

	newRec, err := r.Read()
	if err != nil {
		return err
	}

	// Reuse buffer if possible
	if cap(rec.RawSample) >= len(newRec.RawSample) {
		rec.RawSample = rec.RawSample[:len(newRec.RawSample)]
		copy(rec.RawSample, newRec.RawSample)
	} else {
		rec.RawSample = newRec.RawSample
	}
	rec.Remaining = newRec.Remaining

	return nil
}

// SetDeadline sets a deadline for blocking reads.
// Zero time removes the deadline.
func (r *bpftimeRingBufReader) SetDeadline(t time.Time) {
	r.deadlineMu.Lock()
	r.deadline = t
	r.deadlineMu.Unlock()
}

// Close releases resources and unblocks pending reads.
func (r *bpftimeRingBufReader) Close() error {
	if !atomic.CompareAndSwapInt32(&r.closed, 0, 1) {
		return nil // Already closed
	}

	// Signal done to stop poll loop
	close(r.done)

	// Wait for poll loop to exit
	r.wg.Wait()

	// Unregister from global registry
	unregisterReader(r.id)

	// Close the records channel
	close(r.records)

	return nil
}

// BufferSize returns the ring buffer size in bytes.
func (r *bpftimeRingBufReader) BufferSize() int {
	if atomic.LoadInt32(&r.closed) != 0 {
		return 0
	}
	return r.bufferSize
}

// Verify that bpftimeRingBufReader implements bpftime.RingBufReader.
var _ bpftimego.RingBufReader = (*bpftimeRingBufReader)(nil)

// Helper to check for syscall.EBADF
func isBadFD(err error) bool {
	return errors.Is(err, syscall.EBADF)
}
