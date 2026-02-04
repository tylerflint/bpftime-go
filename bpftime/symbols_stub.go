//go:build !linux

// symbols_stub.go - Stub implementations for non-Linux platforms
package bpftime

import "errors"

// getTracepointID reads the tracepoint ID from the debugfs/tracefs.
// This is a stub for non-Linux platforms.
func getTracepointID(group, name string) (int32, error) {
	return 0, errors.New("tracepoints are only supported on Linux")
}
