//go:build linux

// symbols_linux.go - Linux-specific functions for symbol resolution and tracepoints
package bpftime

import (
	"fmt"
	"syscall"
)

// getTracepointID reads the tracepoint ID from the debugfs/tracefs.
// The tracepoint ID is needed to create a tracepoint perf event.
func getTracepointID(group, name string) (int32, error) {
	// Try tracefs first (newer systems)
	paths := []string{
		fmt.Sprintf("/sys/kernel/tracing/events/%s/%s/id", group, name),
		fmt.Sprintf("/sys/kernel/debug/tracing/events/%s/%s/id", group, name),
	}

	for _, path := range paths {
		id, err := readTracepointIDFromFile(path)
		if err == nil {
			return id, nil
		}
	}

	return 0, fmt.Errorf("tracepoint %s/%s not found", group, name)
}

// readTracepointIDFromFile reads a tracepoint ID from a file.
func readTracepointIDFromFile(path string) (int32, error) {
	data, err := readSmallFile(path)
	if err != nil {
		return 0, err
	}

	// Parse the integer
	var id int32
	for _, b := range data {
		if b >= '0' && b <= '9' {
			id = id*10 + int32(b-'0')
		} else if b == '\n' || b == '\r' {
			break
		} else {
			return 0, fmt.Errorf("invalid tracepoint ID format")
		}
	}

	return id, nil
}

// readSmallFile reads a small file (like /sys files) into memory.
func readSmallFile(path string) ([]byte, error) {
	f, err := openFile(path)
	if err != nil {
		return nil, err
	}
	defer closeFile(f)

	buf := make([]byte, 64)
	n, err := readFile(f, buf)
	if err != nil {
		return nil, err
	}

	return buf[:n], nil
}

// openFile opens a file for reading using syscalls.
func openFile(path string) (int, error) {
	fd, err := syscall.Open(path, syscall.O_RDONLY, 0)
	if err != nil {
		return -1, err
	}
	return fd, nil
}

// readFile reads from a file descriptor.
func readFile(fd int, buf []byte) (int, error) {
	n, err := syscall.Read(fd, buf)
	if err != nil {
		return 0, err
	}
	return n, nil
}

// closeFile closes a file descriptor.
func closeFile(fd int) {
	syscall.Close(fd)
}
