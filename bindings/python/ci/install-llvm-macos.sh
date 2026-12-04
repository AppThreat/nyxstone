#!/bin/sh
# Provides the static LLVM 20 libraries for the macOS wheels.
#
# The official binary archives of LLVM 20 are ThinLTO bitcode, which Xcode's linker cannot read, so build-llvm.sh builds
# the libraries from the official source archive for the deployment target of the wheel. The libraries do not use
# zlib, zstd or libxml2.
#
# Environment:
#   MACOSX_DEPLOYMENT_TARGET  minimum macOS version of the libraries and the wheel (required)
#   NYXSTONE_OSX_ARCH         the architecture to build, default the host's (arm64 or x86_64)
#   NYXSTONE_LLVM_PREFIX      install prefix, default $HOME/llvm20
#   NYXSTONE_LLVM_CACHE       directory that keeps the finished build between runs (optional)
set -eu

HERE="$(cd "$(dirname "$0")" && pwd)"
: "${MACOSX_DEPLOYMENT_TARGET:?set MACOSX_DEPLOYMENT_TARGET}"

NYXSTONE_LLVM_PREFIX="${NYXSTONE_LLVM_PREFIX:-$HOME/llvm20}"
# before-all runs on the host, so a build for x86_64 on an Apple silicon Mac names its architecture here.
NYXSTONE_OSX_ARCH="${NYXSTONE_OSX_ARCH:-$(uname -m)}"
NYXSTONE_LLVM_TAG="macos-${NYXSTONE_OSX_ARCH}-${MACOSX_DEPLOYMENT_TARGET}"
export NYXSTONE_LLVM_PREFIX NYXSTONE_LLVM_TAG MACOSX_DEPLOYMENT_TARGET NYXSTONE_OSX_ARCH

command -v ninja > /dev/null 2>&1 || brew install ninja
command -v cmake > /dev/null 2>&1 || brew install cmake

sh "${HERE}/build-llvm.sh"
cat "${NYXSTONE_LLVM_PREFIX}/VERSION"
