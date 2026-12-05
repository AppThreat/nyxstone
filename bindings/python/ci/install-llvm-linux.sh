#!/bin/sh
# Provides the static LLVM 23 libraries for the manylinux wheels, inside the manylinux container.
#
# build-llvm.sh builds the libraries from the official source archive without zlib, zstd, libxml2 and terminfo, so the
# wheel needs none of them on the target system. A finished build is kept in $NYXSTONE_LLVM_CACHE (default /llvm-cache,
# which a CI job or a local run can mount from the host), so only the first wheel build per architecture pays for it.
#
# Environment:
#   NYXSTONE_LLVM_PREFIX  install prefix, default /opt/llvm
#   NYXSTONE_LLVM_CACHE   cache directory, default /llvm-cache
set -eu

HERE="$(cd "$(dirname "$0")" && pwd)"

# cmake and ninja from PyPI: the cmake of the manylinux_2_28 image is older than LLVM 23 wants.
PYBIN=/opt/python/cp312-cp312/bin
"${PYBIN}/python" -m pip install --quiet cmake==4.5.1 ninja==1.13.2
PATH="${PYBIN}:${PATH}"
export PATH

NYXSTONE_LLVM_PREFIX="${NYXSTONE_LLVM_PREFIX:-/opt/llvm}"
NYXSTONE_LLVM_CACHE="${NYXSTONE_LLVM_CACHE:-/llvm-cache}"
NYXSTONE_LLVM_TAG="manylinux_2_28-$(uname -m)"
export NYXSTONE_LLVM_PREFIX NYXSTONE_LLVM_CACHE NYXSTONE_LLVM_TAG

sh "${HERE}/build-llvm.sh"
cat "${NYXSTONE_LLVM_PREFIX}/VERSION"
