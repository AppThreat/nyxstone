#!/bin/sh
# Builds the static LLVM 20 libraries that the Linux (glibc) and macOS wheels link, from the official source archive.
#
# Why not the official binary archives: the LLVM 20 release archives for Linux and macOS (LLVM-20.1.8-Linux-*.tar.xz,
# LLVM-20.1.8-macOS-*.tar.xz) are built with ThinLTO, so every object in their libLLVM*.a files is LLVM bitcode.
# Only a linker with an LLVM 20 LTO plugin can use them, which the manylinux images and Xcode do not have. The
# Windows archive and Alpine's llvm20-static package hold ordinary objects and are used as they are.
#
# What it builds: only the libraries the binding needs (the MC layer, and the Desc, Info, AsmParser, Disassembler and
# CodeGen libraries of every target; nyxstone registers every target's assembly printer, which lives in CodeGen),
# without zlib, zstd, libxml2 and terminfo, so the module depends on no system library beyond libc and libm. The sources are the official llvm-project-20.1.8.src.tar.xz, whose SHA-256 is pinned below. It
# equals the digest GitHub publishes for the release asset, and the archive's GPG signature (llvm-project-20.1.8.src.tar.xz.sig,
# made by Tom Stellard, key 474E22316ABF4785A88C6E8EA2C794A986419D8A from https://releases.llvm.org/release-keys.asc)
# was checked against it.
#
# Environment:
#   NYXSTONE_LLVM_PREFIX  install prefix (required): include/ and lib/ end up here
#   NYXSTONE_LLVM_TAG     names the platform in the cache file, f. i. manylinux_2_28-x86_64 (required with a cache)
#   NYXSTONE_LLVM_CACHE   directory for the finished prefix as llvm-static-<version>-<tag>.tar.xz. A hit skips the
#                         build; a miss builds and stores the result. Optional.
#   NYXSTONE_LLVM_SOURCE  directory that may already hold llvm-project-<version>.src.tar.xz. Optional.
#   NYXSTONE_LLVM_WORK    build directory, default $TMPDIR/nyxstone-llvm
#   NYXSTONE_LLVM_JOBS    parallel jobs, default: the number of processors
#   MACOSX_DEPLOYMENT_TARGET, NYXSTONE_OSX_ARCH   macOS only: minimum macOS version and the architecture to build
set -eu

VERSION=20.1.8
SRC_NAME="llvm-project-${VERSION}.src"
SRC_SHA256=6898f963c8e938981e6c4a302e83ec5beb4630147c7311183cf61069af16333d
SRC_URL="https://github.com/llvm/llvm-project/releases/download/llvmorg-${VERSION}/${SRC_NAME}.tar.xz"

PREFIX="${NYXSTONE_LLVM_PREFIX:?set NYXSTONE_LLVM_PREFIX}"
CACHE="${NYXSTONE_LLVM_CACHE:-}"
TAG="${NYXSTONE_LLVM_TAG:-}"
WORK="${NYXSTONE_LLVM_WORK:-${TMPDIR:-/tmp}/nyxstone-llvm}"

sha256_check() {
    # sha256_check <hash> <file>
    if command -v sha256sum > /dev/null 2>&1; then
        echo "$1  $2" | sha256sum -c -
    else
        echo "$1  $2" | shasum -a 256 -c -
    fi
}

if [ -n "${CACHE}" ] && [ -z "${TAG}" ]; then
    echo "NYXSTONE_LLVM_CACHE needs NYXSTONE_LLVM_TAG" >&2
    exit 1
fi

CACHED="${CACHE}/llvm-static-${VERSION}-${TAG}.tar.xz"
if [ -n "${CACHE}" ] && [ -f "${CACHED}" ]; then
    echo "using cached ${CACHED}"
    mkdir -p "${PREFIX}"
    tar -xJf "${CACHED}" -C "${PREFIX}"
    exit 0
fi

if [ -n "${NYXSTONE_LLVM_JOBS:-}" ]; then
    JOBS="${NYXSTONE_LLVM_JOBS}"
elif command -v nproc > /dev/null 2>&1; then
    JOBS="$(nproc)"
else
    JOBS="$(sysctl -n hw.ncpu)"
fi

mkdir -p "${WORK}"
SRC_TARBALL="${NYXSTONE_LLVM_SOURCE:-${WORK}}/${SRC_NAME}.tar.xz"
if [ ! -f "${SRC_TARBALL}" ]; then
    curl -fsSL --retry 5 --retry-delay 5 -o "${SRC_TARBALL}" "${SRC_URL}"
fi
sha256_check "${SRC_SHA256}" "${SRC_TARBALL}"

SRC="${WORK}/src"
BUILD="${WORK}/build"
rm -rf "${SRC}" "${BUILD}"
mkdir -p "${SRC}"
# Only the three directories that the build of the libraries needs.
tar -xJf "${SRC_TARBALL}" -C "${SRC}" --strip-components=1 \
    "${SRC_NAME}/llvm" "${SRC_NAME}/cmake" "${SRC_NAME}/third-party"

PLATFORM_ARGS=""
if [ "$(uname -s)" = Darwin ]; then
    PLATFORM_ARGS="-DCMAKE_OSX_DEPLOYMENT_TARGET=${MACOSX_DEPLOYMENT_TARGET:?set MACOSX_DEPLOYMENT_TARGET}"
    PLATFORM_ARGS="${PLATFORM_ARGS} -DCMAKE_OSX_ARCHITECTURES=${NYXSTONE_OSX_ARCH:-$(uname -m)}"
fi

# shellcheck disable=SC2086
cmake -S "${SRC}/llvm" -B "${BUILD}" -G Ninja \
    -DCMAKE_BUILD_TYPE=Release \
    -DCMAKE_POSITION_INDEPENDENT_CODE=ON \
    -DLLVM_TARGETS_TO_BUILD=all \
    -DLLVM_ENABLE_PROJECTS= \
    -DLLVM_ENABLE_RTTI=OFF \
    -DLLVM_ENABLE_ASSERTIONS=OFF \
    -DLLVM_ENABLE_ZLIB=OFF \
    -DLLVM_ENABLE_ZSTD=OFF \
    -DLLVM_ENABLE_LIBXML2=OFF \
    -DLLVM_ENABLE_TERMINFO=OFF \
    -DLLVM_ENABLE_LIBEDIT=OFF \
    -DLLVM_ENABLE_CURL=OFF \
    -DLLVM_ENABLE_HTTPLIB=OFF \
    -DLLVM_ENABLE_Z3_SOLVER=OFF \
    -DLLVM_ENABLE_BINDINGS=OFF \
    -DLLVM_ENABLE_WARNINGS=OFF \
    -DLLVM_INCLUDE_TOOLS=OFF \
    -DLLVM_INCLUDE_TESTS=OFF \
    -DLLVM_INCLUDE_EXAMPLES=OFF \
    -DLLVM_INCLUDE_BENCHMARKS=OFF \
    -DLLVM_INCLUDE_DOCS=OFF \
    ${PLATFORM_ARGS}

# The libraries to build: the MC layer and its base libraries, and for every target its Desc, Info, AsmParser,
# Disassembler, Utils and CodeGen libraries. Ninja builds what they depend on (and the table generator).
TARGET_LIBS="$(ninja -C "${BUILD}" -t targets all |
    sed -n 's/^\(lib\/libLLVM[A-Za-z0-9_]*\.a\): .*/\1/p' |
    grep -E '^lib/libLLVM(Core|MC|MCParser|MCDisassembler|Support|TargetParser|BinaryFormat|Demangle|Remarks|BitstreamReader|DebugInfoDWARF|DebugInfoCodeView|Object|TextAPI)\.a$|^lib/libLLVM(AArch64|AMDGPU|ARM|AVR|BPF|Hexagon|Lanai|LoongArch|M68k|Mips|MSP430|NVPTX|PowerPC|RISCV|Sparc|SPIRV|SystemZ|VE|WebAssembly|X86|XCore|Xtensa|ARC|CSKY|DirectX)(Desc|Info|AsmParser|Disassembler|Utils|CodeGen)\.a$')"
echo "$(echo "${TARGET_LIBS}" | wc -l) libraries"
# shellcheck disable=SC2086
ninja -C "${BUILD}" -j "${JOBS}" ${TARGET_LIBS}

# The headers are installed by hand: the generated ones (llvm/Config, the .inc files) are in the build directory.
rm -rf "${PREFIX}"
mkdir -p "${PREFIX}/include" "${PREFIX}/lib"
cp -R "${SRC}/llvm/include/llvm" "${SRC}/llvm/include/llvm-c" "${PREFIX}/include/"
cp -R "${BUILD}/include/llvm/." "${PREFIX}/include/llvm/"
cp "${BUILD}"/lib/libLLVM*.a "${PREFIX}/lib/"
echo "${VERSION}" > "${PREFIX}/VERSION"
ls "${PREFIX}/lib" | wc -l

if [ -n "${CACHE}" ]; then
    mkdir -p "${CACHE}"
    tar -cJf "${CACHED}" -C "${PREFIX}" .
    echo "stored ${CACHED}"
fi
