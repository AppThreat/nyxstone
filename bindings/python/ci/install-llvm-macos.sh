#!/bin/sh
# Provides static LLVM 18 libraries for the macOS wheels.
#
# arm64:  the official release archive clang+llvm-18.1.8-arm64-apple-macos11.tar.xz. Its archives
#         are built for macOS 11, so the wheels can be tagged macosx_11_0_arm64. Only llvm-config,
#         the headers and the static libraries are unpacked (about 205 MB). The archive is checked
#         against a pinned SHA-256.
# x86_64: there is no official x86_64 macOS archive for 18.1.8, so Homebrew's llvm@18 is used. Its
#         archives carry the minimum macOS version of the bottle (the runner's macOS version), and
#         MACOSX_DEPLOYMENT_TARGET in pyproject.toml has to be at least that.
#
# zstd is installed from Homebrew for both: llvm-config lists -lzstd and setup.py links the static
# libzstd.a (NYXSTONE_STATIC_SYSTEM_LIBS=1), so the wheel does not depend on a Homebrew dylib.
#
# Environment:
#   NYXSTONE_LLVM_PREFIX  install prefix of the arm64 archive, default $HOME/llvm18
#   NYXSTONE_LLVM_CACHE   directory that may already hold the archive
set -eu

VERSION=18.1.8
PREFIX="${NYXSTONE_LLVM_PREFIX:-$HOME/llvm18}"
CACHE="${NYXSTONE_LLVM_CACHE:-}"

brew install zstd

if [ "$(uname -m)" = arm64 ]; then
    NAME="clang+llvm-${VERSION}-arm64-apple-macos11"
    SHA256=4573b7f25f46d2a9c8882993f091c52f416c83271db6f5b213c93f0bd0346a10
    URL="https://github.com/llvm/llvm-project/releases/download/llvmorg-${VERSION}/${NAME}.tar.xz"
    if [ -n "${CACHE}" ] && [ -f "${CACHE}/${NAME}.tar.xz" ]; then
        TARBALL="${CACHE}/${NAME}.tar.xz"
        echo "using cached ${TARBALL}"
    else
        TARBALL="$(mktemp -d)/llvm.tar.xz"
        curl -fsSL --retry 5 --retry-delay 5 -o "${TARBALL}" "${URL}"
    fi
    echo "${SHA256}  ${TARBALL}" | shasum -a 256 -c -
    mkdir -p "${PREFIX}"
    # bsdtar (the macOS tar) takes --include patterns instead of GNU tar's --wildcards
    tar -xJf "${TARBALL}" -C "${PREFIX}" --strip-components=1 \
        --include "${NAME}/bin/llvm-config" \
        --include "${NAME}/include/llvm/*" \
        --include "${NAME}/include/llvm-c/*" \
        --include "${NAME}/lib/libLLVM*.a"
    "${PREFIX}/bin/llvm-config" --version
else
    brew install llvm@18
    "$(brew --prefix llvm@18)/bin/llvm-config" --version
fi
