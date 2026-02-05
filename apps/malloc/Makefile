# Detect architecture for agent library path
ARCH := $(shell uname -m)
ifeq ($(ARCH),x86_64)
    PLATFORM := linux-amd64
else ifeq ($(ARCH),aarch64)
    PLATFORM := linux-arm64
else
    $(error Unsupported architecture: $(ARCH))
endif

# Paths
AGENT_LIB := /dist/$(PLATFORM)/lib/libbpftime-agent.so

.PHONY: all generate build clean test-kernel test-bpftime

all: build

generate:
	go generate .

build: generate
	go build -buildvcs=false -o malloc .

clean:
	rm -f malloc malloc_bpfel*.go malloc_bpfel*.o malloc_bpfeb*.go malloc_bpfeb*.o

# Test with kernel backend (requires privileges)
test-kernel: build
	./malloc

# Test with bpftime backend
# Run in one terminal: make test-bpftime-loader
# Run in another terminal: make test-bpftime-target
test-bpftime-loader: build
	USE_BPFTIME=1 ./malloc

test-bpftime-target:
	@echo "Running test commands with bpftime agent..."
	LD_PRELOAD=$(AGENT_LIB) ls -la
	LD_PRELOAD=$(AGENT_LIB) bash -c 'for i in 1 2 3; do echo "malloc test $$i"; done'
