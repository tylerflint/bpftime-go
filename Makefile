.PHONY: build test deps clean generate dev dev-build dev-down release release-current release-clean update-deps

# Source .env if it exists (optional local config)
-include .env

# bpftime source configuration
BPFTIME_REPO ?= https://github.com/eunomia-bpf/bpftime.git
BPFTIME_REF ?= $(or $(BPFTIME_VERSION),v0.2.0)

build: deps
	go build -buildvcs=false ./...

test:
	go test -v ./...

deps:
	./scripts/build-deps.sh

generate:
	go generate ./...

clean:
	rm -rf lib/ include/ .build/

# Release build targets
# Build current platform only (fast, for dev)
release-current:
	BPFTIME_REPO=$(BPFTIME_REPO) BPFTIME_REF=$(BPFTIME_REF) ./scripts/build-release.sh --current
	./scripts/update-deps.sh

# Build all Linux platforms (slow, for distribution)
release:
	BPFTIME_REPO=$(BPFTIME_REPO) BPFTIME_REF=$(BPFTIME_REF) ./scripts/build-release.sh --all
	./scripts/update-deps.sh

# Copy built libraries to bpftime/deps for bundling
update-deps:
	./scripts/update-deps.sh

release-clean:
	rm -rf dist/

# Docker development environment
dev-build:
	docker compose build

# Build current platform release, then start dev container
dev: release-current dev-build
	docker compose run --rm dev

dev-down:
	docker compose down
