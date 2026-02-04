# bpftime-go

Go bindings for [bpftime](https://github.com/eunomia-bpf/bpftime), a userspace eBPF runtime.

## Installation

```bash
go get github.com/tylerflint/bpftime-go
```

## Build System

### Directory Structure

```
bpftime-go/
├── bpftime/
│   ├── cgo.go                    # Go CGO bindings
│   ├── cgo_linux.h               # C header (pure C interface)
│   ├── cgo_linux.cpp             # C++ wrapper (inline bpftime declarations)
│   ├── cgo_linux_amd64.go        # CGO flags: glibc amd64
│   ├── cgo_linux_arm64.go        # CGO flags: glibc arm64
│   └── deps/
│       ├── linux-amd64/lib/libbpftime.a        # Bundled: glibc amd64
│       └── linux-arm64/lib/libbpftime.a        # Bundled: glibc arm64
├── docker/
│   └── Dockerfile.release        # glibc build (Debian-based)
├── scripts/
│   ├── build-release.sh          # Builds bpftime via Docker
│   └── update-deps.sh            # Copies from dist/ to deps/
└── dist/                         # Build output (gitignored)
```

### Bundled Dependencies

The `bpftime/deps/` directory contains pre-built static libraries (`libbpftime.a`) for each supported platform. These are committed to the repository so users can `go get` the module without any additional setup.

**Supported platforms:**
- `linux-amd64` - glibc (Debian, Ubuntu, RHEL, etc.)
- `linux-arm64` - glibc

> **Note:** musl/Alpine support is pending upstream bpftime changes. The bpftime library currently uses glibc-specific type definitions (`__aligned_u64`, `__u32`, etc.) that are not available in musl.

### Why No Headers Are Bundled

The bpftime headers require Boost, which would be a heavy dependency. Instead, `cgo_linux.cpp` declares the bpftime types and functions inline:

```cpp
// Instead of: #include "bpftime_shm.hpp" (requires Boost!)

namespace bpftime {
    struct bpf_map_attr { int type; uint32_t key_size; ... };
    enum class shm_open_type { SHM_REMOVE_AND_CREATE, ... };
}

extern "C" {
    void bpftime_initialize_global_shm(bpftime::shm_open_type type);
    int bpftime_maps_create(int fd, const char *name, bpftime::bpf_map_attr attr);
    // ...
}
```

This allows us to bundle only `libbpftime.a` without any header dependencies.

### CGO Platform Selection

Go automatically selects the correct CGO file based on build tags:

| Platform | Build Command | CGO File Selected |
|----------|---------------|-------------------|
| Linux amd64 (glibc) | `go build` | `cgo_linux_amd64.go` |
| Linux arm64 (glibc) | `go build` | `cgo_linux_arm64.go` |

Each CGO file points to the appropriate library path using `${SRCDIR}`:

```go
#cgo LDFLAGS: -L${SRCDIR}/deps/linux-amd64/lib -lbpftime ...
```

`${SRCDIR}` expands to wherever the module is checked out, making the paths portable.

## Building bpftime Libraries

### Prerequisites

- Docker with buildx support
- Multi-platform builds require QEMU (for cross-architecture)

### Makefile Targets

| Target | Description |
|--------|-------------|
| `make release-current` | Build glibc for current architecture |
| `make release` | Build all platform variants (amd64 + arm64) |
| `make update-deps` | Copy libraries from `dist/` to `bpftime/deps/` |

### Full Release Build

```bash
# Build all platforms (amd64 + arm64)
make release

# Libraries are automatically copied to bpftime/deps/
# Commit the updated deps
git add bpftime/deps/
git commit -m "Update bpftime libraries"
```

### Build Flow

```
make release
    │
    ▼
scripts/build-release.sh --all
    │
    └─► docker buildx build (Dockerfile.release)
        └─► Builds glibc variants (amd64, arm64)
    │
    ▼
dist/
├── linux-amd64/lib/libbpftime.a
└── linux-arm64/lib/libbpftime.a
    │
    ▼
scripts/update-deps.sh
    │
    ▼
bpftime/deps/  (committed to repo)
```

### Updating bpftime Version

1. Update `BPFTIME_VERSION` in `Makefile` (default: `v0.2.0`)
2. Run `make release`
3. Commit the updated `bpftime/deps/`

```bash
# Build with a specific version
BPFTIME_VERSION=v0.3.0 make release
```

## Development

### Dev Container

```bash
# Start development environment
make dev

# This runs release-current first, then starts the dev container
```

### Testing

```bash
go test ./...
```
