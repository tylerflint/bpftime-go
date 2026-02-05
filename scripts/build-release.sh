#!/bin/bash
# Build bpftime release artifacts for distribution
# Builds static/shared libraries and binaries for Linux platform matrix

set -e

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"

# Source .env if it exists (optional local config)
if [ -f "${PROJECT_ROOT}/.env" ]; then
    source "${PROJECT_ROOT}/.env"
fi

# bpftime source configuration
BPFTIME_REPO="${BPFTIME_REPO:-https://github.com/eunomia-bpf/bpftime.git}"
BPFTIME_REF="${BPFTIME_REF:-${BPFTIME_VERSION:-v0.2.0}}"
DIST_DIR="${PROJECT_ROOT}/dist"

# Platform configurations
# Note: musl/Alpine support pending upstream bpftime changes (glibc-specific types)
PLATFORMS_GLIBC="linux/amd64 linux/arm64"

usage() {
    echo "Usage: $0 [--current|--all]"
    echo ""
    echo "Options:"
    echo "  --current    Build only for the current platform (default)"
    echo "  --all        Build for all Linux platforms (amd64, arm64)"
    echo ""
    echo "Environment variables:"
    echo "  TARGET_ARCH     Override platform detection (amd64 or arm64)"
    echo "  BPFTIME_REPO    bpftime git repository URL (default: official repo)"
    echo "  BPFTIME_REF     bpftime git ref - tag, branch, or commit (default: v0.2.0)"
    echo ""
    echo "Output:"
    echo "  dist/linux-amd64/       glibc amd64"
    echo "  dist/linux-arm64/       glibc arm64"
    exit 1
}

# Detect current platform
detect_platform() {
    # Allow override via TARGET_ARCH (useful when Docker context differs from local arch)
    if [ -n "${TARGET_ARCH}" ]; then
        case "${TARGET_ARCH}" in
            x86_64|amd64)
                echo "amd64"
                ;;
            aarch64|arm64)
                echo "arm64"
                ;;
            *)
                echo "Unsupported TARGET_ARCH: ${TARGET_ARCH}" >&2
                exit 1
                ;;
        esac
        return
    fi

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
    local libc="$2"      # glibc (musl support pending upstream bpftime changes)
    local dockerfile="docker/Dockerfile.release"
    local output_dir
    local arch

    arch="${platform#linux/}"
    output_dir="${DIST_DIR}/linux-${arch}"

    echo "==> Building bpftime ${BPFTIME_REF} for ${platform} (${libc})"
    echo "    Repo: ${BPFTIME_REPO}"
    echo "    Output: ${output_dir}"

    # Create output directory
    mkdir -p "${output_dir}"

    # Build using docker buildx
    # Sanitize ref for use in image tag (replace / with -)
    local ref_sanitized="${BPFTIME_REF//\//-}"
    local image_tag="bpftime-release:${ref_sanitized}-${arch}-${libc}"

    docker buildx build \
        --platform "${platform}" \
        --build-arg "BPFTIME_REPO=${BPFTIME_REPO}" \
        --build-arg "BPFTIME_REF=${BPFTIME_REF}" \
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
    echo "==> Building bpftime ${BPFTIME_REF} from ${BPFTIME_REPO}"
    echo ""

    # Build glibc variant for current platform
    build_platform "linux/${arch}" "glibc"
}

# Build all platforms
build_all() {
    echo "==> Building bpftime ${BPFTIME_REF} from ${BPFTIME_REPO} for all platforms"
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
echo "Repo: ${BPFTIME_REPO}"
echo "Ref: ${BPFTIME_REF}"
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
