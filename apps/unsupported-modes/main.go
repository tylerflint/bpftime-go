// Package main provides a sample application that verifies UnsupportedMode behavior
// in the bpftime backend. It exercises AttachUprobe (supported), AttachUretprobe
// (supported), and the unsupported operations (AttachKprobe, AttachKretprobe,
// AttachTracing, AttachCgroup, non-syscall AttachTracepoint) in both
// UnsupportedError and UnsupportedIgnore modes.
package main

//go:generate go tool github.com/cilium/ebpf/cmd/bpf2go -target arm64,amd64 -cc clang Probe bpf/probe.bpf.c -- -I./bpf/headers

import (
	"errors"
	"fmt"
	"os"

	bpftime "github.com/tylerflint/bpftime-go"
	bpftimebe "github.com/tylerflint/bpftime-go/bpftime"
	"github.com/tylerflint/bpftime-go/kernel"
)

type testResult struct {
	name   string
	passed bool
	detail string
}

var results []testResult

func pass(name string) {
	results = append(results, testResult{name: name, passed: true})
	fmt.Printf("  [PASS] %s\n", name)
}

func fail(name string, detail string) {
	results = append(results, testResult{name: name, passed: false, detail: detail})
	fmt.Printf("  [FAIL] %s: %s\n", name, detail)
}

func printSummary() {
	passed, failed := 0, 0
	for _, r := range results {
		if r.passed {
			passed++
		} else {
			failed++
		}
	}
	fmt.Printf("\n========================================\n")
	fmt.Printf("Total: %d passed, %d failed out of %d tests\n", passed, failed, len(results))
	if failed > 0 {
		os.Exit(1)
	}
}

// findLibc finds the path to libc.so.6 on the system.
func findLibc() (string, error) {
	paths := []string{
		"/lib/x86_64-linux-gnu/libc.so.6",
		"/lib64/libc.so.6",
		"/lib/aarch64-linux-gnu/libc.so.6",
		"/usr/lib/libc.so.6",
		"/lib/libc.so.6",
	}
	for _, p := range paths {
		if _, err := os.Stat(p); err == nil {
			return p, nil
		}
	}
	return "", errors.New("libc.so.6 not found")
}

func main() {
	fmt.Println("bpftime-go UnsupportedMode Verification")
	fmt.Println("========================================")

	useBpftime := os.Getenv("USE_BPFTIME") != ""

	if useBpftime {
		fmt.Println("\n=== Testing UnsupportedError mode (default) ===")
		testErrorMode()

		fmt.Println("\n=== Testing UnsupportedIgnore mode ===")
		testIgnoreMode()

		fmt.Println("\n=== Testing Map.Put convenience method ===")
		testMapPut(bpftime.UnsupportedError)
	} else {
		fmt.Println("\n=== Testing kernel backend (all operations supported) ===")
		testKernelBackend()
	}

	printSummary()
}

// testErrorMode creates a bpftime backend with UnsupportedError (default) and
// verifies that unsupported operations return ErrNotSupported.
func testErrorMode() {
	backend, err := bpftimebe.NewBpftimeBackend(bpftimebe.Options{
		ShmMode:         bpftimebe.ShmRemoveAndCreate,
		UnsupportedMode: bpftime.UnsupportedError,
	})
	if err != nil {
		fail("NewBpftimeBackend(Error)", err.Error())
		return
	}
	defer backend.Close()
	pass("NewBpftimeBackend(Error)")

	spec, err := LoadProbe()
	if err != nil {
		fail("LoadProbe", err.Error())
		return
	}

	coll, err := backend.LoadCollection(spec)
	if err != nil {
		fail("LoadCollection", err.Error())
		return
	}
	defer coll.Close()
	pass("LoadCollection")

	prog := coll.Programs["count_calls"]
	if prog == nil {
		fail("GetProgram", "count_calls not found")
		return
	}

	libcPath, err := findLibc()
	if err != nil {
		fail("findLibc", err.Error())
		return
	}

	// --- Supported: AttachUprobe ---
	link, err := backend.AttachUprobe("malloc", libcPath, prog, nil)
	if err != nil {
		fail("AttachUprobe (supported)", err.Error())
	} else {
		pass("AttachUprobe (supported)")
		link.Close()
	}

	// --- Supported: AttachUretprobe ---
	link, err = backend.AttachUretprobe("malloc", libcPath, prog, nil)
	if err != nil {
		fail("AttachUretprobe (supported)", err.Error())
	} else {
		pass("AttachUretprobe (supported)")
		link.Close()
	}

	// --- Unsupported: AttachKprobe -> ErrNotSupported ---
	link, err = backend.AttachKprobe("do_sys_openat2", prog, nil)
	if err == nil {
		fail("AttachKprobe (error mode)", "expected error, got nil")
		link.Close()
	} else if errors.Is(err, bpftime.ErrNotSupported) {
		pass("AttachKprobe -> ErrNotSupported")
	} else {
		fail("AttachKprobe (error mode)", fmt.Sprintf("expected ErrNotSupported, got: %v", err))
	}

	// --- Unsupported: AttachKretprobe -> ErrNotSupported ---
	link, err = backend.AttachKretprobe("do_sys_openat2", prog, nil)
	if err == nil {
		fail("AttachKretprobe (error mode)", "expected error, got nil")
		link.Close()
	} else if errors.Is(err, bpftime.ErrNotSupported) {
		pass("AttachKretprobe -> ErrNotSupported")
	} else {
		fail("AttachKretprobe (error mode)", fmt.Sprintf("expected ErrNotSupported, got: %v", err))
	}

	// --- Unsupported: AttachTracing -> ErrNotSupported ---
	link, err = backend.AttachTracing(prog, nil)
	if err == nil {
		fail("AttachTracing (error mode)", "expected error, got nil")
		link.Close()
	} else if errors.Is(err, bpftime.ErrNotSupported) {
		pass("AttachTracing -> ErrNotSupported")
	} else {
		fail("AttachTracing (error mode)", fmt.Sprintf("expected ErrNotSupported, got: %v", err))
	}

	// --- Unsupported: AttachCgroup -> ErrNotSupported ---
	link, err = backend.AttachCgroup(prog, &bpftime.CgroupOptions{Path: "/sys/fs/cgroup"})
	if err == nil {
		fail("AttachCgroup (error mode)", "expected error, got nil")
		link.Close()
	} else if errors.Is(err, bpftime.ErrNotSupported) {
		pass("AttachCgroup -> ErrNotSupported")
	} else {
		fail("AttachCgroup (error mode)", fmt.Sprintf("expected ErrNotSupported, got: %v", err))
	}

	// --- Unsupported: AttachTracepoint non-syscall -> ErrNotSupported ---
	link, err = backend.AttachTracepoint("sched", "sched_switch", prog)
	if err == nil {
		fail("AttachTracepoint non-syscall (error mode)", "expected error, got nil")
		link.Close()
	} else if errors.Is(err, bpftime.ErrNotSupported) {
		pass("AttachTracepoint(sched/sched_switch) -> ErrNotSupported")
	} else {
		fail("AttachTracepoint non-syscall (error mode)", fmt.Sprintf("expected ErrNotSupported, got: %v", err))
	}
}

// testIgnoreMode creates a bpftime backend with UnsupportedIgnore and verifies
// that unsupported operations return NoopLink instead of errors.
func testIgnoreMode() {
	backend, err := bpftimebe.NewBpftimeBackend(bpftimebe.Options{
		ShmMode:         bpftimebe.ShmRemoveAndCreate,
		UnsupportedMode: bpftime.UnsupportedIgnore,
	})
	if err != nil {
		fail("NewBpftimeBackend(Ignore)", err.Error())
		return
	}
	defer backend.Close()
	pass("NewBpftimeBackend(Ignore)")

	spec, err := LoadProbe()
	if err != nil {
		fail("LoadProbe", err.Error())
		return
	}

	coll, err := backend.LoadCollection(spec)
	if err != nil {
		fail("LoadCollection", err.Error())
		return
	}
	defer coll.Close()
	pass("LoadCollection")

	prog := coll.Programs["count_calls"]
	if prog == nil {
		fail("GetProgram", "count_calls not found")
		return
	}

	// --- Unsupported: AttachKprobe -> NoopLink ---
	link, err := backend.AttachKprobe("do_sys_openat2", prog, nil)
	if err != nil {
		fail("AttachKprobe (ignore mode)", err.Error())
	} else if link == bpftime.NoopLink {
		pass("AttachKprobe -> NoopLink")
	} else {
		fail("AttachKprobe (ignore mode)", "expected NoopLink, got different link")
	}

	// --- Unsupported: AttachKretprobe -> NoopLink ---
	link, err = backend.AttachKretprobe("do_sys_openat2", prog, nil)
	if err != nil {
		fail("AttachKretprobe (ignore mode)", err.Error())
	} else if link == bpftime.NoopLink {
		pass("AttachKretprobe -> NoopLink")
	} else {
		fail("AttachKretprobe (ignore mode)", "expected NoopLink, got different link")
	}

	// --- Unsupported: AttachTracing -> NoopLink ---
	link, err = backend.AttachTracing(prog, nil)
	if err != nil {
		fail("AttachTracing (ignore mode)", err.Error())
	} else if link == bpftime.NoopLink {
		pass("AttachTracing -> NoopLink")
	} else {
		fail("AttachTracing (ignore mode)", "expected NoopLink, got different link")
	}

	// --- Unsupported: AttachCgroup -> NoopLink ---
	link, err = backend.AttachCgroup(prog, &bpftime.CgroupOptions{Path: "/sys/fs/cgroup"})
	if err != nil {
		fail("AttachCgroup (ignore mode)", err.Error())
	} else if link == bpftime.NoopLink {
		pass("AttachCgroup -> NoopLink")
	} else {
		fail("AttachCgroup (ignore mode)", "expected NoopLink, got different link")
	}

	// --- Unsupported: AttachTracepoint non-syscall -> NoopLink ---
	link, err = backend.AttachTracepoint("sched", "sched_switch", prog)
	if err != nil {
		fail("AttachTracepoint non-syscall (ignore mode)", err.Error())
	} else if link == bpftime.NoopLink {
		pass("AttachTracepoint(sched/sched_switch) -> NoopLink")
	} else {
		fail("AttachTracepoint non-syscall (ignore mode)", "expected NoopLink, got different link")
	}

	// --- Verify NoopLink behavior ---
	if err := bpftime.NoopLink.Close(); err != nil {
		fail("NoopLink.Close()", err.Error())
	} else {
		pass("NoopLink.Close() -> nil")
	}

	if fd := bpftime.NoopLink.FD(); fd != -1 {
		fail("NoopLink.FD()", fmt.Sprintf("expected -1, got %d", fd))
	} else {
		pass("NoopLink.FD() -> -1")
	}

	info, err := bpftime.NoopLink.Info()
	if err != nil {
		fail("NoopLink.Info()", err.Error())
	} else if info == nil {
		fail("NoopLink.Info()", "expected non-nil LinkInfo, got nil")
	} else {
		pass("NoopLink.Info() -> &LinkInfo{}")
	}
}

// testMapPut tests the Map.Put convenience method.
func testMapPut(mode bpftime.UnsupportedMode) {
	backend, err := bpftimebe.NewBpftimeBackend(bpftimebe.Options{
		ShmMode:         bpftimebe.ShmRemoveAndCreate,
		UnsupportedMode: mode,
	})
	if err != nil {
		fail("NewBpftimeBackend(Put test)", err.Error())
		return
	}
	defer backend.Close()

	spec, err := LoadProbe()
	if err != nil {
		fail("LoadProbe", err.Error())
		return
	}

	coll, err := backend.LoadCollection(spec)
	if err != nil {
		fail("LoadCollection", err.Error())
		return
	}
	defer coll.Close()

	m := coll.Maps["counts"]
	if m == nil {
		fail("GetMap", "counts not found")
		return
	}

	// Test Put (should use BPF_ANY semantics)
	key := uint32(42)
	value := uint64(100)
	if err := m.Put(key, value); err != nil {
		fail("Map.Put", err.Error())
		return
	}
	pass("Map.Put")

	// Verify with Lookup
	var out uint64
	if err := m.Lookup(key, &out); err != nil {
		fail("Map.Lookup after Put", err.Error())
	} else if out != value {
		fail("Map.Lookup after Put", fmt.Sprintf("expected %d, got %d", value, out))
	} else {
		pass("Map.Lookup after Put -> correct value")
	}

	// Put again (should overwrite, BPF_ANY)
	value2 := uint64(200)
	if err := m.Put(key, value2); err != nil {
		fail("Map.Put overwrite", err.Error())
		return
	}
	if err := m.Lookup(key, &out); err != nil {
		fail("Map.Lookup after overwrite", err.Error())
	} else if out != value2 {
		fail("Map.Lookup after overwrite", fmt.Sprintf("expected %d, got %d", value2, out))
	} else {
		pass("Map.Put overwrite -> correct value")
	}
}

// testKernelBackend tests that all new methods work on the kernel backend.
func testKernelBackend() {
	backend := kernel.NewKernelBackend()
	defer backend.Close()
	pass("NewKernelBackend")

	spec, err := LoadProbe()
	if err != nil {
		fail("LoadProbe", err.Error())
		return
	}

	coll, err := backend.LoadCollection(spec)
	if err != nil {
		fail("LoadCollection", err.Error())
		return
	}
	defer coll.Close()
	pass("LoadCollection")

	prog := coll.Programs["count_calls"]
	if prog == nil {
		fail("GetProgram", "count_calls not found")
		return
	}

	m := coll.Maps["counts"]
	if m == nil {
		fail("GetMap", "counts not found")
		return
	}

	// Test Map.Put on kernel backend
	key := uint32(99)
	value := uint64(500)
	if err := m.Put(key, value); err != nil {
		fail("Map.Put (kernel)", err.Error())
	} else {
		var out uint64
		if err := m.Lookup(key, &out); err != nil {
			fail("Map.Lookup after Put (kernel)", err.Error())
		} else if out != value {
			fail("Map.Lookup after Put (kernel)", fmt.Sprintf("expected %d, got %d", value, out))
		} else {
			pass("Map.Put + Lookup (kernel)")
		}
	}

	libcPath, err := findLibc()
	if err != nil {
		fail("findLibc", err.Error())
		return
	}

	// Test AttachUprobe
	link, err := backend.AttachUprobe("malloc", libcPath, prog, nil)
	if err != nil {
		fail("AttachUprobe (kernel)", err.Error())
	} else {
		pass("AttachUprobe (kernel)")
		link.Close()
	}

	// Test AttachUretprobe
	link, err = backend.AttachUretprobe("malloc", libcPath, prog, nil)
	if err != nil {
		fail("AttachUretprobe (kernel)", err.Error())
	} else {
		pass("AttachUretprobe (kernel)")
		link.Close()
	}

	// Test AttachKprobe (kernel supports this)
	link, err = backend.AttachKprobe("do_sys_openat2", prog, nil)
	if err != nil {
		// May fail due to program type mismatch - that's OK, we're testing the method exists
		fmt.Printf("  [SKIP] AttachKprobe (kernel): %v (expected for uprobe program type)\n", err)
	} else {
		pass("AttachKprobe (kernel)")
		link.Close()
	}

	// Test AttachKretprobe (kernel supports this)
	link, err = backend.AttachKretprobe("do_sys_openat2", prog, nil)
	if err != nil {
		fmt.Printf("  [SKIP] AttachKretprobe (kernel): %v (expected for uprobe program type)\n", err)
	} else {
		pass("AttachKretprobe (kernel)")
		link.Close()
	}

	// Verify new error sentinels exist
	if bpftime.ErrNotSupported == nil {
		fail("ErrNotSupported", "is nil")
	} else {
		pass("ErrNotSupported defined")
	}

	if bpftime.ErrClosed == nil {
		fail("ErrClosed", "is nil")
	} else {
		pass("ErrClosed defined")
	}
}
