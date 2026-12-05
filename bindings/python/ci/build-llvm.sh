#!/bin/sh
# Builds the static LLVM 23 libraries that the Linux (glibc), macOS and Windows wheels link, from the official source
# archive.
#
# Why not the official binary archives: LLVM 23 publishes no macOS archive. Building from source leaves out zlib, zstd,
# libxml2 and terminfo, which the wheels would otherwise need on the target system. The Windows archive mixes libraries
# built against the static C runtime (/MT) with those of AMDGPU, AVR, Hexagon, Lanai, LoongArch, Mips, MSP430,
# PowerPC and others built against the DLL runtime (/MD), and the linker rejects the mix (LNK2038). The musllinux
# image's llvm23-static package holds ordinary objects and is used as it is.
#
# On Windows the script runs in Git Bash with the MSVC environment set (ci/install-llvm-windows.ps1), and builds
# against the DLL runtime that CPython uses.
#
# What it builds: only the libraries the binding needs (the MC layer, and the Desc, Info, AsmParser, Disassembler and
# CodeGen libraries of every target; nyxstone registers every target's assembly printer, which lives in CodeGen),
# without zlib, zstd, libxml2 and terminfo, so the module depends only on the C and C++ runtimes and, on Linux, on libm,
# libpthread, libdl and librt, which are part of glibc. The sources are the official llvm-project-23.1.7.src.tar.xz,
# whose SHA-256 is pinned below. It equals the digest GitHub publishes for the release asset, and the archive's GPG
# signature (llvm-project-23.1.7.src.tar.xz.sig, made by Douglas Yung, key FFB3368980F3E6BB5737145A316C56D064CACBA5
# from https://releases.llvm.org/release-keys.asc) was checked against it.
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

VERSION=23.1.7
SRC_NAME="llvm-project-${VERSION}.src"
SRC_SHA256=dad1251bcc0b96000c6dc68097b571b7de9794cb77c30c0adbd35d297de6923c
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

# Git Bash on Windows: tar reads "C:" as a host name, so work with POSIX forms of the paths.
if command -v cygpath > /dev/null 2>&1; then
    PREFIX="$(cygpath -u "${PREFIX}")"
    WORK="$(cygpath -u "${WORK}")"
    [ -n "${CACHE}" ] && CACHE="$(cygpath -u "${CACHE}")"
    [ -n "${NYXSTONE_LLVM_SOURCE:-}" ] && NYXSTONE_LLVM_SOURCE="$(cygpath -u "${NYXSTONE_LLVM_SOURCE}")"
fi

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
# LLVM 23's llvm/CMakeLists.txt requires the libc sources beside cmake/
# (FindLibcCommonUtils defines a target from them even with no runtime
# projects enabled) and adds the utils/mlgo-utils subdirectory. The archive
# ships the extract_ir.py and make_corpus.py entries of mlgo-utils as
# symlinks into mlgo/corpus, which the tar of Git Bash cannot create on
# Windows; the extraction runs past those two entries, the script copies
# their targets into place when they are missing, and the essential
# directories are checked afterwards so real extraction failures still
# stop the build.
tar -xJf "${SRC_TARBALL}" -C "${SRC}" --strip-components=1 \
    "${SRC_NAME}/llvm" "${SRC_NAME}/cmake" "${SRC_NAME}/third-party" "${SRC_NAME}/libc" \
|| true
for name in extract_ir.py make_corpus.py; do
    if [ ! -e "${SRC}/llvm/utils/mlgo-utils/$name" ] \
        && [ -e "${SRC}/llvm/utils/mlgo/corpus/$name" ]; then
        cp "${SRC}/llvm/utils/mlgo/corpus/$name" "${SRC}/llvm/utils/mlgo-utils/$name"
    fi
done
[ -d "${SRC}/llvm" ] && [ -d "${SRC}/cmake" ] && [ -d "${SRC}/libc" ]

PLATFORM_ARGS=""
LIB_PATTERN='libLLVM*.a'
case "$(uname -s)" in
    Darwin)
        PLATFORM_ARGS="-DCMAKE_OSX_DEPLOYMENT_TARGET=${MACOSX_DEPLOYMENT_TARGET:?set MACOSX_DEPLOYMENT_TARGET}"
        PLATFORM_ARGS="${PLATFORM_ARGS} -DCMAKE_OSX_ARCHITECTURES=${NYXSTONE_OSX_ARCH:-$(uname -m)}"
        ;;
    MINGW* | MSYS* | CYGWIN*)
        PLATFORM_ARGS="-DCMAKE_C_COMPILER=cl -DCMAKE_CXX_COMPILER=cl -DLLVM_USE_CRT_RELEASE=MD -DLLVM_ENABLE_DIA_SDK=OFF"
        LIB_PATTERN='LLVM*.lib'
        ;;
esac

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
# sed -E and grep -E only, so that the BSD tools of macOS, GNU sed and busybox read the patterns the same way. Under
# set -e an empty match would end the script without a message, hence "|| true" and the check below.
TARGET_LIBS="$(ninja -C "${BUILD}" -t targets all |
    sed -E -n 's/^(lib\/(lib)?LLVM[A-Za-z0-9_]+\.(a|lib)): .*/\1/p' |
    grep -E '^lib/(lib)?LLVM(Core|MC|MCParser|MCDisassembler|Support|TargetParser|BinaryFormat|Demangle|Remarks|BitstreamReader|DebugInfoDWARF|DebugInfoCodeView|Object|TextAPI)\.(a|lib)$|^lib/(lib)?LLVM(AArch64|AMDGPU|ARM|AVR|BPF|Hexagon|Lanai|LoongArch|M68k|Mips|MSP430|NVPTX|PowerPC|RISCV|Sparc|SPIRV|SystemZ|VE|WebAssembly|X86|XCore|Xtensa|ARC|CSKY|DirectX)(Desc|Info|AsmParser|Disassembler|Utils|CodeGen)\.(a|lib)$' || true)"
if [ -z "${TARGET_LIBS}" ]; then
    echo "no LLVM library targets found in ${BUILD}/build.ninja" >&2
    exit 1
fi
echo "$(echo "${TARGET_LIBS}" | wc -l) libraries"
# shellcheck disable=SC2086
ninja -C "${BUILD}" -j "${JOBS}" ${TARGET_LIBS}

# The headers are installed by hand: the generated ones (llvm/Config, the .inc files) are in the build directory.
rm -rf "${PREFIX}"
mkdir -p "${PREFIX}/include" "${PREFIX}/lib"
cp -R "${SRC}/llvm/include/llvm" "${SRC}/llvm/include/llvm-c" "${PREFIX}/include/"
cp -R "${BUILD}/include/llvm/." "${PREFIX}/include/llvm/"
cp "${BUILD}"/lib/${LIB_PATTERN} "${PREFIX}/lib/"
echo "${VERSION}" > "${PREFIX}/VERSION"
ls "${PREFIX}/lib" | wc -l

if [ -n "${CACHE}" ]; then
    mkdir -p "${CACHE}"
    tar -cJf "${CACHED}" -C "${PREFIX}" .
    echo "stored ${CACHED}"
fi
