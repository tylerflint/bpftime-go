# unsupported-modes Sample Application

This sample application verifies the `UnsupportedMode` behavior in the bpftime backend, ensuring that unsupported operations (kprobe, kretprobe, fentry/fexit tracing, cgroup attachment) are handled correctly in both error and ignore modes.

## Overview

The bpftime userspace backend cannot support kernel-only operations like kprobes or cgroup attachments. The `UnsupportedMode` setting controls how these are handled:

- **`UnsupportedError`** (default): Returns `ErrNotSupported`, forcing callers to handle the error explicitly.
- **`UnsupportedIgnore`**: Returns `NoopLink` (a no-op link), allowing callers to proceed without error handling.

This app also tests:
- `AttachUretprobe` (supported in bpftime via `retprobe=true`)
- `Map.Put` convenience method
- `NoopLink` behavior (`Close()` -> nil, `FD()` -> -1, `Info()` -> `&LinkInfo{}`)
- New error sentinels (`ErrNotSupported`, `ErrClosed`)

## Building

```bash
# Generate BPF object files and build
make build

# Or step by step:
make generate  # Generate BPF object files with bpf2go
go build -buildvcs=false -o unsupported-modes .
```

## Running

### Kernel Backend (requires root/sudo)

Tests that all new Backend methods exist and the kernel backend handles them:

```bash
make test-kernel
# Or:
sudo ./unsupported-modes
```

### Bpftime Backend (userspace)

Runs both `UnsupportedError` and `UnsupportedIgnore` mode tests sequentially:

```bash
make test-bpftime
# Or:
USE_BPFTIME=1 ./unsupported-modes
```

No target process is needed — this app only tests attachment behavior, not event capture.

## Test Coverage

### UnsupportedError Mode
| Operation | Expected Result |
|---|---|
| `AttachUprobe` | Success (supported) |
| `AttachUretprobe` | Success (supported) |
| `AttachKprobe` | `ErrNotSupported` |
| `AttachKretprobe` | `ErrNotSupported` |
| `AttachTracing` | `ErrNotSupported` |
| `AttachCgroup` | `ErrNotSupported` |
| `AttachTracepoint("sched", ...)` | `ErrNotSupported` |

### UnsupportedIgnore Mode
| Operation | Expected Result |
|---|---|
| `AttachKprobe` | `NoopLink` |
| `AttachKretprobe` | `NoopLink` |
| `AttachTracing` | `NoopLink` |
| `AttachCgroup` | `NoopLink` |
| `AttachTracepoint("sched", ...)` | `NoopLink` |

### NoopLink Verification
| Method | Expected Result |
|---|---|
| `Close()` | `nil` |
| `FD()` | `-1` |
| `Info()` | `&LinkInfo{}` |

### Map.Put
| Operation | Expected Result |
|---|---|
| `Put(key, value)` | Success |
| `Lookup` after `Put` | Correct value |
| `Put` overwrite | Success, new value |

### Kernel Backend
| Operation | Expected Result |
|---|---|
| `Map.Put` + `Lookup` | Correct value |
| `AttachUprobe` | Success |
| `AttachUretprobe` | Success |
| `AttachKprobe` | May fail (program type mismatch, not an error) |
| `ErrNotSupported` defined | Yes |
| `ErrClosed` defined | Yes |

## Output Format

```
bpftime-go UnsupportedMode Verification
========================================

=== Testing UnsupportedError mode (default) ===
  [PASS] NewBpftimeBackend(Error)
  [PASS] LoadCollection
  [PASS] AttachUprobe (supported)
  [PASS] AttachUretprobe (supported)
  [PASS] AttachKprobe -> ErrNotSupported
  [PASS] AttachKretprobe -> ErrNotSupported
  [PASS] AttachTracing -> ErrNotSupported
  [PASS] AttachCgroup -> ErrNotSupported
  [PASS] AttachTracepoint(sched/sched_switch) -> ErrNotSupported

=== Testing UnsupportedIgnore mode ===
  [PASS] NewBpftimeBackend(Ignore)
  [PASS] LoadCollection
  [PASS] AttachKprobe -> NoopLink
  [PASS] AttachKretprobe -> NoopLink
  [PASS] AttachTracing -> NoopLink
  [PASS] AttachCgroup -> NoopLink
  [PASS] AttachTracepoint(sched/sched_switch) -> NoopLink
  [PASS] NoopLink.Close() -> nil
  [PASS] NoopLink.FD() -> -1
  [PASS] NoopLink.Info() -> &LinkInfo{}

=== Testing Map.Put convenience method ===
  [PASS] Map.Put
  [PASS] Map.Lookup after Put -> correct value
  [PASS] Map.Put overwrite -> correct value

========================================
Total: 22 passed, 0 failed out of 22 tests
```

## BPF Program Details

The BPF program (`probe.bpf.c`) is intentionally minimal:

- **Hash map** (`counts`): `BPF_MAP_TYPE_HASH`, key=u32 (PID), value=u64 (count), max 256 entries
- **Uprobe handler** (`count_calls`): Increments per-PID count

This is sufficient to test attachment and map operations without needing ring buffers or event capture.

## Architecture Support

- x86_64 (amd64)
- aarch64 (arm64)

The Makefile automatically detects the architecture and sets appropriate flags.

## Files

```
apps/unsupported-modes/
├── Makefile             # Build automation
├── main.go              # Test application
├── bpf/
│   ├── probe.bpf.c      # Minimal BPF uprobe program
│   └── headers/
│       └── vmlinux.h    # Minimal kernel type definitions
├── .gitignore           # Ignores binary and generated BPF files
└── README.md            # This file
```

## Notes

- This app does not capture live events — it only tests attachment behavior and mode handling.
- When running with the bpftime backend, `AttachUprobe` and `AttachUretprobe` succeed because bpftime supports userspace probes natively.
- `AttachKprobe` was changed from a broken CGO implementation (that wrote to shared memory but couldn't actually intercept kernel functions) to properly use `handleUnsupported`.
