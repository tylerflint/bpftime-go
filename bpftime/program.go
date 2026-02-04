package bpftime

import (
	"syscall"

	"github.com/cilium/ebpf"
	bpftimego "github.com/tylerflint/bpftime-go"
)

// bpftimeProgram implements the bpftime.Program interface for the bpftime backend.
type bpftimeProgram struct {
	fd       int
	name     string
	progType ebpf.ProgramType
	closed   bool
}

// FD returns the file descriptor of the program.
func (p *bpftimeProgram) FD() int {
	return p.fd
}

// Info returns metadata about the program.
func (p *bpftimeProgram) Info() (*bpftimego.ProgramInfo, error) {
	if p.closed {
		return nil, syscall.EBADF
	}

	return &bpftimego.ProgramInfo{
		Type: p.progType,
		Name: p.name,
		Tag:  "", // bpftime doesn't provide a tag
	}, nil
}

// Close releases resources associated with the program.
func (p *bpftimeProgram) Close() error {
	if p.closed {
		return nil
	}

	p.closed = true
	cgoClose(p.fd)
	return nil
}

// Verify that bpftimeProgram implements bpftime.Program.
var _ bpftimego.Program = (*bpftimeProgram)(nil)
