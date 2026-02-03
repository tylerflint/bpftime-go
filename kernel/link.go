package kernel

import (
	"github.com/cilium/ebpf/link"
	"github.com/tylerflint/bpftime-go"
)

// kernelLink wraps a link.Link to implement the bpftime.Link interface.
type kernelLink struct {
	l link.Link
}

// Close detaches the program and releases resources.
func (kl *kernelLink) Close() error {
	return kl.l.Close()
}

// FD returns the file descriptor of the link.
// Returns -1 if the underlying link doesn't expose an FD.
func (kl *kernelLink) FD() int {
	if raw, ok := kl.l.(*link.RawLink); ok {
		return raw.FD()
	}
	return -1
}

// Info returns metadata about the link.
func (kl *kernelLink) Info() (*bpftime.LinkInfo, error) {
	info, err := kl.l.Info()
	if err != nil {
		return nil, err
	}
	return &bpftime.LinkInfo{
		Type: uint32(info.Type),
		ID:   uint32(info.ID),
	}, nil
}
