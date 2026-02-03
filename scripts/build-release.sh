#!/bin/bash
# Build bpftime release artifacts for distribution
# Builds static/shared libraries and binaries for Linux platform matrix

set -e

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"

BPFTIME_VERSION="${BPFTIME_VERSION:-v0.2.0}"
DIST_DIR="${PROJECT_ROOT}/dist"

# Platform configurations
PLATFORMS_GLIBC="linux/amd64 linux/arm64"
PLATFORMS_MUSL="linux/amd64 linux/arm64"

usage() {
    echo "Usage: $0 [--current|--all]"
    echo ""
    echo "Options:"
    echo "  --current    Build only for the current platform (default)"
    echo "  --all        Build for all Linux platforms (amd64, arm64, glibc, musl)"
    echo ""
    echo "Environment variables:"
    echo "  BPFTIME_VERSION    bpftime release tag (default: v0.2.0)"
    echo ""
    echo "Output:"
    echo "  dist/linux-amd64/       glibc amd64"
    echo "  dist/linux-arm64/       glibc arm64"
    echo "  dist/linux-amd64-musl/  musl amd64"
    echo "  dist/linux-arm64-musl/  musl arm64"
    exit 1
}

# Detect current platform
detect_platform() {
    local arch
    arch=$(uname -m)
    case "$arch" in
        x86_64|amd64)
            echo "amd64"
            ;;
        aarch64|arm64)
            echo "arm64"
            ;;
        *)
            echo "Unsupported architecture: $arch" >&2
            exit 1
            ;;
    esac
}

# Build for a specific platform
build_platform() {
    local platform="$1"  # e.g., linux/amd64
    local libc="$2"      # glibc or musl
    local dockerfile
    local output_dir
    local arch

    arch="${platform#linux/}"

    if [ "$libc" = "musl" ]; then
        dockerfile="docker/Dockerfile.release-musl"
        output_dir="${DIST_DIR}/linux-${arch}-musl"
    else
        dockerfile="docker/Dockerfile.release"
        output_dir="${DIST_DIR}/linux-${arch}"
    fi

    echo "==> Building bpftime ${BPFTIME_VERSION} for ${platform} (${libc})"
    echo "    Output: ${output_dir}"

    # Create output directory
    mkdir -p "${output_dir}"

    # Build using docker buildx
    local image_tag="bpftime-release:${BPFTIME_VERSION}-${arch}-${libc}"

    docker buildx build \
        --platform "${platform}" \
        --build-arg "BPFTIME_VERSION=${BPFTIME_VERSION}" \
        --file "${PROJECT_ROOT}/${dockerfile}" \
        --tag "${image_tag}" \
        --load \
        "${PROJECT_ROOT}"

    # Extract artifacts from the image
    echo "==> Extracting artifacts to ${output_dir}"
    local container_id
    container_id=$(docker create --platform "${platform}" "${image_tag}")

    # Copy lib, bin, and include directories
    docker cp "${container_id}:/out/lib" "${output_dir}/"
    docker cp "${container_id}:/out/bin" "${output_dir}/"
    docker cp "${container_id}:/out/include" "${output_dir}/"

    # Cleanup
    docker rm "${container_id}" > /dev/null

    # Show what was extracted
    echo "    Libraries:"
    ls -1 "${output_dir}/lib/" 2>/dev/null | sed 's/^/      /'
    echo "    Binaries:"
    ls -1 "${output_dir}/bin/" 2>/dev/null | sed 's/^/      /'

    echo "==> Completed ${platform} (${libc})"
    echo ""
}

# Build current platform only
build_current() {
    local arch
    arch=$(detect_platform)

    echo "==> Detected platform: linux/${arch}"
    echo "==> Building bpftime ${BPFTIME_VERSION}"
    echo ""

    # Build glibc variant for current platform
    build_platform "linux/${arch}" "glibc"
}

# Build all platforms
build_all() {
    echo "==> Building bpftime ${BPFTIME_VERSION} for all platforms"
    echo ""

    # Ensure buildx is available with multi-platform support
    docker buildx inspect --bootstrap > /dev/null 2>&1 || {
        echo "==> Setting up docker buildx for multi-platform builds"
        docker buildx create --use --name bpftime-builder --driver docker-container
        docker buildx inspect --bootstrap
    }

    # Build glibc variants
    for platform in $PLATFORMS_GLIBC; do
        build_platform "$platform" "glibc"
    done

    # Build musl variants
    for platform in $PLATFORMS_MUSL; do
        build_platform "$platform" "musl"
    done

    echo "==> All platforms built successfully"
}

# Parse arguments
MODE="current"
while [[ $# -gt 0 ]]; do
    case "$1" in
        --current)
            MODE="current"
            shift
            ;;
        --all)
            MODE="all"
            shift
            ;;
        --help|-h)
            usage
            ;;
        *)
            echo "Unknown option: $1"
            usage
            ;;
    esac
done

# Execute
echo "=========================================="
echo "bpftime Release Build"
echo "Version: ${BPFTIME_VERSION}"
echo "Mode: ${MODE}"
echo "=========================================="
echo ""

case "$MODE" in
    current)
        build_current
        ;;
    all)
        build_all
        ;;
esac

echo "==> Build complete!"
echo "==> Artifacts in: ${DIST_DIR}"
ls -la "${DIST_DIR}" 2>/dev/null || true
