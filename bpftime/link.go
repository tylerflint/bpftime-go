package bpftime

import (
	"syscall"

	bpftimego "github.com/tylerflint/bpftime-go"
)

// bpftimeLink implements the bpftime.Link interface for the bpftime backend.
type bpftimeLink struct {
	perfFD int    // perf event fd
	bpfFD  int    // bpf program fd
	closed bool
}

// Close detaches the program and releases resources.
func (l *bpftimeLink) Close() error {
	if l.closed {
		return nil
	}

	l.closed = true

	// Disable the perf event first
	cgoPerfDisable(l.perfFD)

	// Close the perf event fd
	cgoClose(l.perfFD)

	return nil
}

// FD returns the file descriptor of the link (perf event fd).
func (l *bpftimeLink) FD() int {
	return l.perfFD
}

// Info returns metadata about the link.
func (l *bpftimeLink) Info() (*bpftimego.LinkInfo, error) {
	if l.closed {
		return nil, syscall.EBADF
	}

	// bpftime doesn't provide detailed link info like kernel BPF does,
	// so we return minimal information
	return &bpftimego.LinkInfo{
		Type: 0, // Unknown/generic
		ID:   0, // Not available
	}, nil
}

// Verify that bpftimeLink implements bpftime.Link.
var _ bpftimego.Link = (*bpftimeLink)(nil)
