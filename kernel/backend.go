// Package kernel provides a BPF backend that uses the kernel via cilium/ebpf.
package kernel

import (
	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/ringbuf"
	"github.com/tylerflint/bpftime-go"
)

// KernelBackend implements the bpftime.Backend interface using the kernel BPF subsystem.
type KernelBackend struct{}

// NewKernelBackend creates a new kernel backend.
func NewKernelBackend() *KernelBackend {
	return &KernelBackend{}
}

// LoadCollection loads a collection of BPF maps and programs from the given spec.
func (b *KernelBackend) LoadCollection(spec *ebpf.CollectionSpec) (*bpftime.Collection, error) {
	coll, err := ebpf.NewCollection(spec)
	if err != nil {
		return nil, err
	}

	result := &bpftime.Collection{
		Maps:     make(map[string]bpftime.Map),
		Programs: make(map[string]bpftime.Program),
	}

	for name, m := range coll.Maps {
		result.Maps[name] = &kernelMap{m: m}
	}

	for name, p := range coll.Programs {
		result.Programs[name] = &kernelProgram{p: p}
	}

	return result, nil
}

// AttachUprobe attaches a program to a userspace probe.
func (b *KernelBackend) AttachUprobe(symbol string, executable string, prog bpftime.Program, opts *bpftime.UprobeOptions) (bpftime.Link, error) {
	kp, ok := prog.(*kernelProgram)
	if !ok {
		return nil, ebpf.ErrNotSupported
	}

	exe, err := link.OpenExecutable(executable)
	if err != nil {
		return nil, err
	}

	var linkOpts *link.UprobeOptions
	if opts != nil {
		linkOpts = &link.UprobeOptions{
			Address:      opts.Address,
			Offset:       opts.Offset,
			PID:          opts.PID,
			Cookie:       opts.Cookie,
			RefCtrOffset: opts.RefCtrOffset,
		}
	}

	l, err := exe.Uprobe(symbol, kp.p, linkOpts)
	if err != nil {
		return nil, err
	}
	return &kernelLink{l: l}, nil
}

// AttachUretprobe attaches a program to a userspace return probe.
func (b *KernelBackend) AttachUretprobe(symbol string, executable string, prog bpftime.Program, opts *bpftime.UprobeOptions) (bpftime.Link, error) {
	kp, ok := prog.(*kernelProgram)
	if !ok {
		return nil, ebpf.ErrNotSupported
	}

	exe, err := link.OpenExecutable(executable)
	if err != nil {
		return nil, err
	}

	var linkOpts *link.UprobeOptions
	if opts != nil {
		linkOpts = &link.UprobeOptions{
			Address:      opts.Address,
			Offset:       opts.Offset,
			PID:          opts.PID,
			Cookie:       opts.Cookie,
			RefCtrOffset: opts.RefCtrOffset,
		}
	}

	l, err := exe.Uretprobe(symbol, kp.p, linkOpts)
	if err != nil {
		return nil, err
	}
	return &kernelLink{l: l}, nil
}

// AttachKprobe attaches a program to a kernel probe.
func (b *KernelBackend) AttachKprobe(symbol string, prog bpftime.Program, opts *bpftime.KprobeOptions) (bpftime.Link, error) {
	kp, ok := prog.(*kernelProgram)
	if !ok {
		return nil, ebpf.ErrNotSupported
	}

	var linkOpts *link.KprobeOptions
	if opts != nil {
		linkOpts = &link.KprobeOptions{
			Cookie: opts.Cookie,
			Offset: opts.Offset,
		}
	}

	l, err := link.Kprobe(symbol, kp.p, linkOpts)
	if err != nil {
		return nil, err
	}
	return &kernelLink{l: l}, nil
}

// AttachKretprobe attaches a program to a kernel return probe.
func (b *KernelBackend) AttachKretprobe(symbol string, prog bpftime.Program, opts *bpftime.KprobeOptions) (bpftime.Link, error) {
	kp, ok := prog.(*kernelProgram)
	if !ok {
		return nil, ebpf.ErrNotSupported
	}

	var linkOpts *link.KprobeOptions
	if opts != nil {
		linkOpts = &link.KprobeOptions{
			Cookie: opts.Cookie,
			Offset: opts.Offset,
		}
	}

	l, err := link.Kretprobe(symbol, kp.p, linkOpts)
	if err != nil {
		return nil, err
	}
	return &kernelLink{l: l}, nil
}

// AttachTracepoint attaches a program to a kernel tracepoint.
func (b *KernelBackend) AttachTracepoint(group string, name string, prog bpftime.Program) (bpftime.Link, error) {
	kp, ok := prog.(*kernelProgram)
	if !ok {
		return nil, ebpf.ErrNotSupported
	}

	l, err := link.Tracepoint(group, name, kp.p, nil)
	if err != nil {
		return nil, err
	}
	return &kernelLink{l: l}, nil
}

// AttachTracing attaches a program using fentry/fexit tracing.
func (b *KernelBackend) AttachTracing(prog bpftime.Program, opts *bpftime.TracingOptions) (bpftime.Link, error) {
	kp, ok := prog.(*kernelProgram)
	if !ok {
		return nil, ebpf.ErrNotSupported
	}

	tracingOpts := link.TracingOptions{
		Program: kp.p,
	}
	if opts != nil {
		tracingOpts.Cookie = opts.Cookie
	}

	l, err := link.AttachTracing(tracingOpts)
	if err != nil {
		return nil, err
	}
	return &kernelLink{l: l}, nil
}

// AttachCgroup attaches a program to a cgroup.
func (b *KernelBackend) AttachCgroup(prog bpftime.Program, opts *bpftime.CgroupOptions) (bpftime.Link, error) {
	kp, ok := prog.(*kernelProgram)
	if !ok {
		return nil, ebpf.ErrNotSupported
	}

	if opts == nil {
		return nil, ebpf.ErrNotSupported
	}

	l, err := link.AttachCgroup(link.CgroupOptions{
		Path:    opts.Path,
		Attach:  opts.Attach,
		Program: kp.p,
	})
	if err != nil {
		return nil, err
	}
	return &kernelLink{l: l}, nil
}

// NewRingBufReader creates a reader for a ring buffer map.
func (b *KernelBackend) NewRingBufReader(rb bpftime.Map) (bpftime.RingBufReader, error) {
	km, ok := rb.(*kernelMap)
	if !ok {
		return nil, ebpf.ErrNotSupported
	}

	r, err := ringbuf.NewReader(km.m)
	if err != nil {
		return nil, err
	}
	return &kernelRingBufReader{r: r}, nil
}

// Close releases all resources associated with the backend.
func (b *KernelBackend) Close() error {
	// KernelBackend doesn't hold any resources itself.
	// Resources are managed by the collections, programs, and links.
	return nil
}

// Verify that KernelBackend implements bpftime.Backend.
var _ bpftime.Backend = (*KernelBackend)(nil)
