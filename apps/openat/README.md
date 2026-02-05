# openat - bpftime-go Example (Syscall Tracepoint)

This example demonstrates bpftime-go's syscall tracepoint support by tracing `openat()` syscalls.

## What it does

- Attaches to the `syscalls/sys_enter_openat` tracepoint
- Captures file open events via ring buffer (PID, UID, filename, comm)
- Runs 28 API verification tests covering tracepoint attachment

## Building

```bash
make build
```

## Running

### Kernel Backend (requires root/CAP_BPF + tracefs)

```bash
# Ensure tracefs is mounted
mount -t tracefs tracefs /sys/kernel/tracing 2>/dev/null || true

make test-kernel
```

Events are captured from all processes on the system.

### bpftime Backend (userspace)

Run in **two terminals**:

**Terminal 1 - Start the loader:**
```bash
make test-bpftime-loader
```

**Terminal 2 - Run target processes:**
```bash
make test-bpftime-target
```

The loader captures events only from processes started with the agent-transformer.

## How bpftime Works (Syscall Tracepoints)

Syscall tracepoints require the **agent-transformer** (not just the agent) because they need binary rewriting to intercept syscalls:

```bash
LD_PRELOAD=/dist/linux-amd64/lib/libbpftime-agent-transformer.so \
AGENT_SO=/dist/linux-amd64/lib/libbpftime-agent.so \
<command>
```

This is different from uprobes (like the malloc example) which only need:

```bash
LD_PRELOAD=/dist/linux-amd64/lib/libbpftime-agent.so <command>
```

## Output Format

```
bpftime-go API Verification Sample: openat (tracepoint)
========================================================
Using bpftime backend (userspace)

--- Backend Tests ---
  [OK]   Backend.LoadCollection
  [OK]   Collection.Maps
  [OK]   Collection.Programs

--- Tracepoint Attachment Tests ---
  [OK]   Backend.AttachTracepoint(syscalls/sys_enter_openat)
  ...

--- Live Event Capture ---
Capturing openat events for 30 seconds...
  Event: PID=1234 UID=0 Comm=ls File=/tmp
  Event: PID=1234 UID=0 Comm=cat File=/etc/hostname
Total events captured: 2

========================================
Total: 28 passed, 0 failed out of 28 tests
```

## BPF Program Details

The BPF program (`openat.bpf.c`) contains:

- **Ring buffer map** (`events`): `BPF_MAP_TYPE_RINGBUF`, 256KB
- **Hash map** (`openat_count`): `BPF_MAP_TYPE_HASH`, key=u32 (PID), value=u64 (count)
- **Tracepoint handler** (`tracepoint__syscalls__sys_enter_openat`): Captures openat calls

Event structure:
```c
struct openat_event {
    __u32 pid;
    __u32 uid;
    char comm[16];
    char fname[256];
};
```

## Architecture Support

- x86_64 (amd64)
- aarch64 (arm64)

## Files

```
apps/openat/
├── Makefile             # Build automation
├── main.go              # Main application
├── bpf/
│   ├── openat.bpf.c     # BPF C program
│   └── headers/
│       └── vmlinux.h    # Kernel type definitions
└── README.md            # This file
```
