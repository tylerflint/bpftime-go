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
	go build -buildvcs=false -o unsupported-modes .

clean:
	rm -f unsupported-modes Probe_bpfel*.go Probe_bpfel*.o Probe_bpfeb*.go Probe_bpfeb*.o

# Test with kernel backend (requires privileges)
test-kernel: build
	./unsupported-modes

# Test with bpftime backend (UnsupportedError + UnsupportedIgnore modes)
test-bpftime: build
	USE_BPFTIME=1 ./unsupported-modes
