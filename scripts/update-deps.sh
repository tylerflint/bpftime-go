#!/bin/bash
# Copy bpftime static library into the Go module for distribution
#
# This script copies pre-built libbpftime.a from /workspace/dist to
# the bpftime/deps directory where it's bundled with the Go module.
#
# Run this after building bpftime to update the bundled libraries.
#
# Supported platforms:
#   - linux-amd64       (glibc - Debian, Ubuntu, etc.)
#   - linux-arm64       (glibc)
#
# Note: musl/Alpine support pending upstream bpftime changes (glibc-specific types)

set -e

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
PROJECT_ROOT="$(dirname "$SCRIPT_DIR")"

echo "Updating bpftime dependencies..."

for PLATFORM in linux-amd64 linux-arm64; do
    SRC="/workspace/dist/${PLATFORM}"
    DEST="${PROJECT_ROOT}/bpftime/deps/${PLATFORM}"

    if [ -d "$SRC" ]; then
        echo "Copying ${PLATFORM} library..."
        mkdir -p "${DEST}/lib"
        cp "${SRC}/lib/libbpftime.a" "${DEST}/lib/"
        echo "  -> ${DEST}/lib/libbpftime.a ($(du -h "${DEST}/lib/libbpftime.a" | cut -f1))"
    else
        echo "Skipping ${PLATFORM} (not built)"
    fi
done

echo "Done."
