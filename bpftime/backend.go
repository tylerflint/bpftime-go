// Package bpftime provides a userspace BPF backend using the bpftime runtime.
package bpftime

import (
	"errors"
	"fmt"
	"strings"
	"sync"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
	bpftimego "github.com/tylerflint/bpftime-go"
)

// Options configures the bpftime backend.
type Options struct {
	// ShmMode specifies how shared memory should be handled.
	ShmMode ShmMode
	// UnsupportedMode controls how unsupported operations are handled.
	UnsupportedMode bpftimego.UnsupportedMode
}

// BpftimeBackend implements the bpftime.Backend interface using the bpftime
// userspace eBPF runtime.
type BpftimeBackend struct {
	initialized     bool
	unsupportedMode bpftimego.UnsupportedMode
	mu              sync.Mutex

	// Track all created resources for cleanup
	maps     []*bpftimeMap
	programs []*bpftimeProgram
	links    []*bpftimeLink
}

// NewBpftimeBackend creates a new bpftime backend.
func NewBpftimeBackend(opts Options) (*BpftimeBackend, error) {
	b := &BpftimeBackend{unsupportedMode: opts.UnsupportedMode}

	if err := Initialize(opts.ShmMode); err != nil {
		return nil, fmt.Errorf("failed to initialize bpftime: %w", err)
	}
	b.initialized = true

	return b, nil
}

// handleUnsupported returns an appropriate result for an unsupported operation
// based on the backend's configured UnsupportedMode.
func (b *BpftimeBackend) handleUnsupported(operation string) (bpftimego.Link, error) {
	if b.unsupportedMode == bpftimego.UnsupportedIgnore {
		return bpftimego.NoopLink, nil
	}
	return nil, fmt.Errorf("%s: %w", operation, bpftimego.ErrNotSupported)
}

// LoadCollection loads a collection of BPF maps and programs from the given spec.
func (b *BpftimeBackend) LoadCollection(spec *ebpf.CollectionSpec) (*bpftimego.Collection, error) {
	b.mu.Lock()
	defer b.mu.Unlock()

	if !b.initialized {
		return nil, errors.New("backend not initialized")
	}

	result := &bpftimego.Collection{
		Maps:     make(map[string]bpftimego.Map),
		Programs: make(map[string]bpftimego.Program),
	}

	// Track map FDs by name for relocation
	mapFDs := make(map[string]int)

	// Step 1: Create all maps first
	for name, mapSpec := range spec.Maps {
		m, err := b.createMap(name, mapSpec)
		if err != nil {
			// Cleanup on error
			for _, cm := range result.Maps {
				cm.Close()
			}
			return nil, fmt.Errorf("failed to create map %s: %w", name, err)
		}

		result.Maps[name] = m
		mapFDs[name] = m.FD()
		b.maps = append(b.maps, m.(*bpftimeMap))
	}

	// Step 2: Load all programs with map relocations applied
	for name, progSpec := range spec.Programs {
		p, err := b.loadProgram(name, progSpec, mapFDs)
		if err != nil {
			// Cleanup on error
			for _, cp := range result.Programs {
				cp.Close()
			}
			for _, cm := range result.Maps {
				cm.Close()
			}
			return nil, fmt.Errorf("failed to load program %s: %w", name, err)
		}

		result.Programs[name] = p
		b.programs = append(b.programs, p.(*bpftimeProgram))
	}

	return result, nil
}

// createMap creates a single BPF map from a spec.
func (b *BpftimeBackend) createMap(name string, spec *ebpf.MapSpec) (bpftimego.Map, error) {
	// Convert map type
	mapType := ebpfMapType(int(spec.Type))

	fd, err := cgoMapCreate(name, mapType, spec.KeySize, spec.ValueSize, spec.MaxEntries, uint64(spec.Flags))
	if err != nil {
		return nil, err
	}

	return &bpftimeMap{
		fd:        fd,
		name:      name,
		keySize:   spec.KeySize,
		valueSize: spec.ValueSize,
		maxEnts:   spec.MaxEntries,
		mapType:   spec.Type,
		flags:     spec.Flags,
	}, nil
}

// loadProgram loads a single BPF program from a spec.
func (b *BpftimeBackend) loadProgram(name string, spec *ebpf.ProgramSpec, mapFDs map[string]int) (bpftimego.Program, error) {
	// Clone instructions to avoid modifying the original spec
	insns := make(asm.Instructions, len(spec.Instructions))
	copy(insns, spec.Instructions)

	// Apply map relocations
	if err := applyMapRelocations(insns, mapFDs); err != nil {
		return nil, fmt.Errorf("failed to apply map relocations: %w", err)
	}

	// Marshal instructions to raw bytes
	insnBytes, err := marshalInstructions(insns)
	if err != nil {
		return nil, err
	}

	// Convert program type
	progType := ebpfProgramType(int(spec.Type))

	fd, err := cgoProgLoad(name, insnBytes, progType)
	if err != nil {
		return nil, err
	}

	return &bpftimeProgram{
		fd:       fd,
		name:     name,
		progType: spec.Type,
	}, nil
}

// AttachUprobe attaches a program to a userspace probe.
func (b *BpftimeBackend) AttachUprobe(symbol string, executable string, prog bpftimego.Program, opts *bpftimego.UprobeOptions) (bpftimego.Link, error) {
	b.mu.Lock()
	defer b.mu.Unlock()

	bp, ok := prog.(*bpftimeProgram)
	if !ok {
		return nil, errors.New("program is not a bpftime program")
	}

	// Determine offset
	var offset uint64
	var pid int
	var refCtrOff uint64

	if opts != nil {
		offset = opts.Offset
		pid = opts.PID
		refCtrOff = opts.RefCtrOffset
	}

	// If Address is set, use it as offset and skip symbol resolution
	if opts != nil && opts.Address != 0 {
		offset = opts.Address
	} else if offset == 0 && symbol != "" {
		// If no offset specified, resolve symbol
		resolved, err := resolveSymbolOffset(executable, symbol)
		if err != nil {
			return nil, fmt.Errorf("failed to resolve symbol %s: %w", symbol, err)
		}
		offset = resolved
	}

	// Create uprobe perf event
	perfFD, err := cgoUprobeCreate(pid, executable, offset, false, refCtrOff)
	if err != nil {
		return nil, fmt.Errorf("failed to create uprobe: %w", err)
	}

	// Attach perf event to BPF program
	if opts != nil && opts.Cookie != 0 {
		err = cgoAttachPerfToBpfWithCookie(perfFD, bp.fd, opts.Cookie)
	} else {
		err = cgoAttachPerfToBpf(perfFD, bp.fd)
	}
	if err != nil {
		cgoClose(perfFD)
		return nil, fmt.Errorf("failed to attach uprobe to program: %w", err)
	}

	// Enable the perf event
	if err := cgoPerfEnable(perfFD); err != nil {
		cgoClose(perfFD)
		return nil, fmt.Errorf("failed to enable uprobe: %w", err)
	}

	link := &bpftimeLink{
		perfFD: perfFD,
		bpfFD:  bp.fd,
	}
	b.links = append(b.links, link)

	return link, nil
}

// AttachUretprobe attaches a program to a userspace return probe.
func (b *BpftimeBackend) AttachUretprobe(symbol string, executable string, prog bpftimego.Program, opts *bpftimego.UprobeOptions) (bpftimego.Link, error) {
	b.mu.Lock()
	defer b.mu.Unlock()

	bp, ok := prog.(*bpftimeProgram)
	if !ok {
		return nil, errors.New("program is not a bpftime program")
	}

	// Determine offset
	var offset uint64
	var pid int
	var refCtrOff uint64

	if opts != nil {
		offset = opts.Offset
		pid = opts.PID
		refCtrOff = opts.RefCtrOffset
	}

	// If Address is set, use it as offset and skip symbol resolution
	if opts != nil && opts.Address != 0 {
		offset = opts.Address
	} else if offset == 0 && symbol != "" {
		// If no offset specified, resolve symbol
		resolved, err := resolveSymbolOffset(executable, symbol)
		if err != nil {
			return nil, fmt.Errorf("failed to resolve symbol %s: %w", symbol, err)
		}
		offset = resolved
	}

	// Create uretprobe perf event (retprobe=true)
	perfFD, err := cgoUprobeCreate(pid, executable, offset, true, refCtrOff)
	if err != nil {
		return nil, fmt.Errorf("failed to create uretprobe: %w", err)
	}

	// Attach perf event to BPF program
	if opts != nil && opts.Cookie != 0 {
		err = cgoAttachPerfToBpfWithCookie(perfFD, bp.fd, opts.Cookie)
	} else {
		err = cgoAttachPerfToBpf(perfFD, bp.fd)
	}
	if err != nil {
		cgoClose(perfFD)
		return nil, fmt.Errorf("failed to attach uretprobe to program: %w", err)
	}

	// Enable the perf event
	if err := cgoPerfEnable(perfFD); err != nil {
		cgoClose(perfFD)
		return nil, fmt.Errorf("failed to enable uretprobe: %w", err)
	}

	link := &bpftimeLink{
		perfFD: perfFD,
		bpfFD:  bp.fd,
	}
	b.links = append(b.links, link)

	return link, nil
}

// AttachKprobe attaches a program to a kernel probe.
// Kprobes are not supported in userspace mode; this delegates to handleUnsupported.
func (b *BpftimeBackend) AttachKprobe(symbol string, prog bpftimego.Program, opts *bpftimego.KprobeOptions) (bpftimego.Link, error) {
	return b.handleUnsupported("AttachKprobe")
}

// AttachKretprobe attaches a program to a kernel return probe.
// Kretprobes are not supported in userspace mode; this delegates to handleUnsupported.
func (b *BpftimeBackend) AttachKretprobe(symbol string, prog bpftimego.Program, opts *bpftimego.KprobeOptions) (bpftimego.Link, error) {
	return b.handleUnsupported("AttachKretprobe")
}

// AttachTracing attaches a program using fentry/fexit tracing.
// Tracing is not supported in userspace mode; this delegates to handleUnsupported.
func (b *BpftimeBackend) AttachTracing(prog bpftimego.Program, opts *bpftimego.TracingOptions) (bpftimego.Link, error) {
	return b.handleUnsupported("AttachTracing")
}

// AttachCgroup attaches a program to a cgroup.
// Cgroup attachment is not supported in userspace mode; this delegates to handleUnsupported.
func (b *BpftimeBackend) AttachCgroup(prog bpftimego.Program, opts *bpftimego.CgroupOptions) (bpftimego.Link, error) {
	return b.handleUnsupported("AttachCgroup")
}

// AttachTracepoint attaches a program to a kernel tracepoint.
// In userspace mode, only syscall tracepoints (syscalls/sys_enter_* and syscalls/sys_exit_*)
// are supported. Non-syscall tracepoints are handled via handleUnsupported.
func (b *BpftimeBackend) AttachTracepoint(group string, name string, prog bpftimego.Program) (bpftimego.Link, error) {
	b.mu.Lock()
	defer b.mu.Unlock()

	// Only syscall tracepoints are supported in userspace mode
	if group != "syscalls" {
		return b.handleUnsupported(fmt.Sprintf("AttachTracepoint(%s/%s)", group, name))
	}

	// Validate syscall tracepoint name format
	if !strings.HasPrefix(name, "sys_enter_") && !strings.HasPrefix(name, "sys_exit_") {
		return nil, fmt.Errorf("invalid syscall tracepoint name: %s; "+
			"expected sys_enter_<syscall> or sys_exit_<syscall>", name)
	}

	bp, ok := prog.(*bpftimeProgram)
	if !ok {
		return nil, errors.New("program is not a bpftime program")
	}

	// Get tracepoint ID from sysfs - the bpftime agent will recognize this as a
	// syscall tracepoint and use the text segment transformer for userspace interception
	tpID, err := getTracepointID(group, name)
	if err != nil {
		return nil, fmt.Errorf("failed to get tracepoint ID: %w", err)
	}

	// Create tracepoint perf event (pid -1 means all processes)
	perfFD, err := cgoTracepointCreate(-1, tpID)
	if err != nil {
		return nil, fmt.Errorf("failed to create tracepoint: %w", err)
	}

	// Attach perf event to BPF program
	if err := cgoAttachPerfToBpf(perfFD, bp.fd); err != nil {
		cgoClose(perfFD)
		return nil, fmt.Errorf("failed to attach tracepoint to program: %w", err)
	}

	// Enable the perf event
	if err := cgoPerfEnable(perfFD); err != nil {
		cgoClose(perfFD)
		return nil, fmt.Errorf("failed to enable tracepoint: %w", err)
	}

	link := &bpftimeLink{
		perfFD: perfFD,
		bpfFD:  bp.fd,
	}
	b.links = append(b.links, link)

	return link, nil
}

// NewRingBufReader creates a reader for a ring buffer map.
func (b *BpftimeBackend) NewRingBufReader(rb bpftimego.Map) (bpftimego.RingBufReader, error) {
	bm, ok := rb.(*bpftimeMap)
	if !ok {
		return nil, errors.New("map is not a bpftime map")
	}

	// Get buffer size from map info
	info, err := bm.Info()
	if err != nil {
		return nil, fmt.Errorf("failed to get map info: %w", err)
	}

	return newRingBufReader(rb, int(info.MaxEntries))
}

// Close releases all resources associated with the backend.
func (b *BpftimeBackend) Close() error {
	b.mu.Lock()
	defer b.mu.Unlock()

	if !b.initialized {
		return nil
	}

	var firstErr error

	// Close all links first (they reference programs)
	for _, l := range b.links {
		if err := l.Close(); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	b.links = nil

	// Close all programs (they reference maps)
	for _, p := range b.programs {
		if err := p.Close(); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	b.programs = nil

	// Close all maps
	for _, m := range b.maps {
		if err := m.Close(); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	b.maps = nil

	// Destroy the shared memory
	Destroy()
	b.initialized = false

	return firstErr
}

// Verify that BpftimeBackend implements bpftime.Backend.
var _ bpftimego.Backend = (*BpftimeBackend)(nil)
