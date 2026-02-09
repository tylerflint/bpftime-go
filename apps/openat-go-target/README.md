# openat-go-target - Go Syscall Target for bpftime

A Go target binary for testing bpftime's syscall interception on Go programs. This is **not** a BPF loader — it's a target process that exercises various `openat` syscall patterns used by the Go runtime.

## Purpose

Go makes syscalls directly via assembly (not through libc), using patterns like `orr x8, xzr, #N` and `movz x8, #N` on arm64. This binary verifies that bpftime's agent-transformer correctly intercepts these Go-specific syscall patterns.

## Building

```bash
make build
```

The binary is built with CGO enabled (`import "C"`) to force dynamic linking, which is required for `LD_PRELOAD` to work.

## Running

This binary is meant to be run **as a target** alongside a bpftime loader (e.g., the `openat` example app).

**Terminal 1 - Start the openat loader:**
```bash
cd ../openat
make test-bpftime-loader
```

**Terminal 2 - Run this target with the agent-transformer:**
```bash
make run
```

Or manually:
```bash
LD_PRELOAD=/dist/linux-arm64/lib/libbpftime-agent-transformer.so \
AGENT_SO=/dist/linux-arm64/lib/libbpftime-agent.so \
./openat-go-target
```

## What It Exercises

| Syscall Pattern | Go API | Description |
|-----------------|--------|-------------|
| `openat` | `os.Open` | Standard file open via Go runtime |
| `openat` + `getdents` | `os.ReadDir` | Directory listing |
| `openat` with `O_CREAT` | `os.CreateTemp` | File creation + removal |
| `openat` | `syscall.Open` | Direct `Syscall6` path |
| `openat` | `syscall.Openat` | Explicit `Openat` with `AT_FDCWD` |

## Output Format

```
=== Go openat target ===
Open /etc/hostname: OK (12 bytes)
Open /etc/resolv.conf: OK (64 bytes)
Open /etc/os-release: OK (64 bytes)
ReadDir /etc: 42 entries
CreateTemp+Remove: OK (bpftime-go-test-1234567)
syscall.Open /etc/passwd: OK (64 bytes)
syscall.Openat /etc/group: OK (64 bytes)
=== Done ===
```

When run with the agent-transformer, the loader process should capture openat events from each of these operations.

## Architecture Support

- x86_64 (amd64)
- aarch64 (arm64)

## Files

```
apps/openat-go-target/
├── Makefile        # Build automation
├── main.go         # Target binary exercising openat syscalls
├── go.mod          # Go module definition
└── README.md       # This file
```

## Notes

- CGO is imported solely to force dynamic linking — no C code is actually used.
- Syscall tracepoints require the **agent-transformer** (not just the agent) because they need binary rewriting to intercept syscalls.
- This is different from uprobes (like the malloc example) which only need `libbpftime-agent.so`.
