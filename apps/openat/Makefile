# Detect architecture for agent library path
ARCH := $(shell uname -m)
ifeq ($(ARCH),x86_64)
    PLATFORM := linux-amd64
else ifeq ($(ARCH),aarch64)
    PLATFORM := linux-arm64
else
    $(error Unsupported architecture: $(ARCH))
endif

# Paths - syscall tracepoints need the transformer, not just the agent
AGENT_TRANSFORMER := /dist/$(PLATFORM)/lib/libbpftime-agent-transformer.so
AGENT_LIB := /dist/$(PLATFORM)/lib/libbpftime-agent.so

.PHONY: all generate build clean test-kernel test-bpftime

all: build

generate:
	go generate .

build: generate
	go build -buildvcs=false -o openat .

clean:
	rm -f openat openat_bpfel*.go openat_bpfel*.o openat_bpfeb*.go openat_bpfeb*.o

# Test with kernel backend (requires privileges)
test-kernel: build
	./openat

# Test with bpftime backend
# Run in one terminal: make test-bpftime-loader
# Run in another terminal: make test-bpftime-target
test-bpftime-loader: build
	USE_BPFTIME=1 ./openat

# Syscall tracepoints require the agent-transformer (not just agent)
test-bpftime-target:
	@echo "Running test commands with bpftime syscall tracing..."
	LD_PRELOAD=$(AGENT_TRANSFORMER) AGENT_SO=$(AGENT_LIB) ls -la
	LD_PRELOAD=$(AGENT_TRANSFORMER) AGENT_SO=$(AGENT_LIB) cat /etc/hostname
