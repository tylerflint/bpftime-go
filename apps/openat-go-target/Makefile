# Detect architecture for agent library path
ARCH := $(shell uname -m)
ifeq ($(ARCH),x86_64)
    PLATFORM := linux-amd64
else ifeq ($(ARCH),aarch64)
    PLATFORM := linux-arm64
else
    $(error Unsupported architecture: $(ARCH))
endif

AGENT_TRANSFORMER := /dist/$(PLATFORM)/lib/libbpftime-agent-transformer.so
AGENT_LIB := /dist/$(PLATFORM)/lib/libbpftime-agent.so

.PHONY: build clean run

build:
	go build -buildvcs=false -o openat-go-target .

clean:
	rm -f openat-go-target

# Run as bpftime target with syscall interception
run: build
	LD_PRELOAD=$(AGENT_TRANSFORMER) AGENT_SO=$(AGENT_LIB) ./openat-go-target
