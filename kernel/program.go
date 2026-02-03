package kernel

import (
	"github.com/cilium/ebpf"
	"github.com/tylerflint/bpftime-go"
)

// kernelProgram wraps an ebpf.Program to implement the bpftime.Program interface.
type kernelProgram struct {
	p *ebpf.Program
}

// FD returns the file descriptor of the program.
func (kp *kernelProgram) FD() int {
	return kp.p.FD()
}

// Info returns metadata about the program.
func (kp *kernelProgram) Info() (*bpftime.ProgramInfo, error) {
	info, err := kp.p.Info()
	if err != nil {
		return nil, err
	}
	return &bpftime.ProgramInfo{
		Type: info.Type,
		Name: info.Name,
		Tag:  info.Tag,
	}, nil
}

// Close releases resources associated with the program.
func (kp *kernelProgram) Close() error {
	return kp.p.Close()
}
