package bpftime

import "errors"

var (
	// ErrNotFound is returned when a key or entry is not found.
	ErrNotFound = errors.New("key not found")

	// ErrKeyExist is returned when trying to create a key that already exists.
	ErrKeyExist = errors.New("key already exists")

	// ErrMapFull is returned when a map has reached its maximum capacity.
	ErrMapFull = errors.New("map is full")

	// ErrNotSupported is returned when an operation is not supported by the backend.
	ErrNotSupported = errors.New("operation not supported by backend")

	// ErrClosed is returned when an operation is attempted on a closed resource.
	ErrClosed = errors.New("resource closed")
)
