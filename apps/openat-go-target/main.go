// Package main is a Go target binary for testing syscall interception.
// Run with LD_PRELOAD=libbpftime-agent-transformer.so to verify
// that Go's syscall patterns (orr x8, ldr x8, etc.) are intercepted.
package main

/*
// Force CGO so the binary is dynamically linked (required for LD_PRELOAD).
#include <stdlib.h>
*/
import "C"

import (
	"fmt"
	"os"
	"path/filepath"
	"syscall"
)

func main() {
	fmt.Println("=== Go openat target ===")

	// 1. os.Open uses Go runtime's openat syscall path
	files := []string{"/etc/hostname", "/etc/resolv.conf", "/etc/os-release"}
	for _, path := range files {
		f, err := os.Open(path)
		if err != nil {
			fmt.Printf("Open %s: %v\n", path, err)
			continue
		}
		buf := make([]byte, 64)
		n, _ := f.Read(buf)
		f.Close()
		first := string(buf[:n])
		if len(first) > 40 {
			first = first[:40] + "..."
		}
		fmt.Printf("Open %s: OK (%d bytes)\n", path, n)
	}

	// 2. os.ReadDir triggers openat via getdents
	entries, err := os.ReadDir("/etc")
	if err != nil {
		fmt.Printf("ReadDir /etc: %v\n", err)
	} else {
		fmt.Printf("ReadDir /etc: %d entries\n", len(entries))
	}

	// 3. os.CreateTemp exercises openat with O_CREAT
	tmp, err := os.CreateTemp("", "bpftime-go-test-*")
	if err != nil {
		fmt.Printf("CreateTemp: %v\n", err)
	} else {
		name := tmp.Name()
		tmp.WriteString("hello from go target\n")
		tmp.Close()
		os.Remove(name)
		fmt.Printf("CreateTemp+Remove: OK (%s)\n", filepath.Base(name))
	}

	// 4. Raw syscall.Open to exercise the Syscall6 path directly
	fd, err := syscall.Open("/etc/passwd", syscall.O_RDONLY, 0)
	if err != nil {
		fmt.Printf("syscall.Open /etc/passwd: %v\n", err)
	} else {
		var buf [64]byte
		n, _ := syscall.Read(fd, buf[:])
		syscall.Close(fd)
		fmt.Printf("syscall.Open /etc/passwd: OK (%d bytes)\n", n)
	}

	// 5. Openat via syscall.Openat (AT_FDCWD = -100)
	fd, err = syscall.Openat(-100, "/etc/group", syscall.O_RDONLY, 0)
	if err != nil {
		fmt.Printf("syscall.Openat /etc/group: %v\n", err)
	} else {
		var buf [64]byte
		n, _ := syscall.Read(fd, buf[:])
		syscall.Close(fd)
		fmt.Printf("syscall.Openat /etc/group: OK (%d bytes)\n", n)
	}

	fmt.Println("=== Done ===")
}
