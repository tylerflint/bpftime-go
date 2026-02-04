#!/bin/bash
# Build bpftime dependencies for bpftime-go
# This script copies pre-built bpftime from dist/ or /opt/bpftime, or builds from source

set -e

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"

# Source .env if it exists (optional local config)
if [ -f "${PROJECT_ROOT}/.env" ]; then
    source "${PROJECT_ROOT}/.env"
fi

# bpftime source configuration
BPFTIME_REPO="${BPFTIME_REPO:-https://github.com/eunomia-bpf/bpftime.git}"
BPFTIME_REF="${BPFTIME_REF:-${BPFTIME_VERSION:-master}}"

LIB_DIR="${PROJECT_ROOT}/lib"
INCLUDE_DIR="${PROJECT_ROOT}/include"

# Detect current platform for dist directory
detect_dist_platform() {
    local arch
    arch=$(uname -m)
    case "$arch" in
        x86_64|amd64)
            echo "linux-amd64"
            ;;
        aarch64|arm64)
            echo "linux-arm64"
            ;;
        *)
            echo ""
            ;;
    esac
}

echo "==> Building bpftime dependencies"

# Create output directories
mkdir -p "${LIB_DIR}" "${INCLUDE_DIR}"

# Check for pre-built libraries in dist/ (release build artifacts)
DIST_PLATFORM=$(detect_dist_platform)
DIST_DIR="${PROJECT_ROOT}/dist/${DIST_PLATFORM}"

if [ -n "${DIST_PLATFORM}" ] && [ -d "${DIST_DIR}/lib" ] && [ -d "${DIST_DIR}/include" ]; then
    echo "==> Found pre-built bpftime at ${DIST_DIR}"
    echo "==> Copying to workspace..."

    cp -r "${DIST_DIR}/lib/"* "${LIB_DIR}/" 2>/dev/null || true
    cp -r "${DIST_DIR}/include/"* "${INCLUDE_DIR}/" 2>/dev/null || true

    echo "==> bpftime dependencies copied successfully"
    exit 0
fi

# Check if pre-built bpftime exists at /opt/bpftime (legacy Docker environment)
BPFTIME_INSTALL_DIR="/opt/bpftime"
if [ -d "${BPFTIME_INSTALL_DIR}/lib" ] && [ -d "${BPFTIME_INSTALL_DIR}/include" ]; then
    echo "==> Found pre-built bpftime at ${BPFTIME_INSTALL_DIR}"
    echo "==> Copying to workspace..."

    cp -r "${BPFTIME_INSTALL_DIR}/lib/"* "${LIB_DIR}/" 2>/dev/null || true
    cp -r "${BPFTIME_INSTALL_DIR}/include/"* "${INCLUDE_DIR}/" 2>/dev/null || true

    echo "==> bpftime dependencies copied successfully"
    exit 0
fi

# Build bpftime from source
echo "==> Pre-built bpftime not found, building from source..."
echo "==> Using bpftime repo: ${BPFTIME_REPO}"
echo "==> Using bpftime ref: ${BPFTIME_REF}"

BUILD_DIR="${PROJECT_ROOT}/.build/bpftime"

# Clone bpftime
if [ ! -d "${BUILD_DIR}" ]; then
    echo "==> Cloning bpftime..."
    mkdir -p "$(dirname "${BUILD_DIR}")"
    git clone --depth 1 --branch "${BPFTIME_REF}" "${BPFTIME_REPO}" "${BUILD_DIR}"
    cd "${BUILD_DIR}"
    git submodule update --init --recursive
else
    echo "==> Using existing bpftime source at ${BUILD_DIR}"
    cd "${BUILD_DIR}"
fi

# Build bpftime
echo "==> Configuring bpftime..."
cmake -B build \
    -DCMAKE_BUILD_TYPE=Release \
    -DBUILD_SHARED_LIBS=OFF \
    -DCMAKE_INSTALL_PREFIX="${PROJECT_ROOT}" \
    -DBPFTIME_BUILD_STATIC_LIB=ON

echo "==> Building bpftime..."
cmake --build build -j"$(nproc 2>/dev/null || sysctl -n hw.ncpu 2>/dev/null || echo 4)"

echo "==> Installing bpftime..."
cmake --install build

echo "==> bpftime dependencies built successfully"
