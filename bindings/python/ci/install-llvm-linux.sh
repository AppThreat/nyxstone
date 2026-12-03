#!/bin/sh
# Installs the static LLVM 18 libraries and headers used to build the manylinux wheels.
#
# Source: the official LLVM release archives from https://github.com/llvm/llvm-project/releases
# (clang+llvm-18.1.8-*.tar.xz, about 1 GB each). Only llvm-config, the headers and the static
# libraries are unpacked (about 270 MB). The archive is checked against a pinned SHA-256.
#
# Environment:
#   NYXSTONE_LLVM_PREFIX  install prefix, default /opt/llvm
#   NYXSTONE_LLVM_CACHE   directory that may already hold the archive, default /llvm-cache
#                         (a local run can mount a download directory there)
set -eu

VERSION=18.1.8
PREFIX="${NYXSTONE_LLVM_PREFIX:-/opt/llvm}"
CACHE="${NYXSTONE_LLVM_CACHE:-/llvm-cache}"

case "$(uname -m)" in
    x86_64)
        NAME="clang+llvm-${VERSION}-x86_64-linux-gnu-ubuntu-18.04"
        SHA256=54ec30358afcc9fb8aa74307db3046f5187f9fb89fb37064cdde906e062ebf36
        ;;
    aarch64)
        NAME="clang+llvm-${VERSION}-aarch64-linux-gnu"
        SHA256=dcaa1bebbfbb86953fdfbdc7f938800229f75ad26c5c9375ef242edad737d999
        ;;
    *)
        echo "unsupported architecture $(uname -m)" >&2
        exit 1
        ;;
esac

URL="https://github.com/llvm/llvm-project/releases/download/llvmorg-${VERSION}/${NAME}.tar.xz"

if [ -f "${CACHE}/${NAME}.tar.xz" ]; then
    TARBALL="${CACHE}/${NAME}.tar.xz"
    echo "using cached ${TARBALL}"
else
    TARBALL=/tmp/llvm.tar.xz
    curl -fsSL --retry 5 --retry-delay 5 -o "${TARBALL}" "${URL}"
fi

echo "${SHA256}  ${TARBALL}" | sha256sum -c -

mkdir -p "${PREFIX}"
tar -xJf "${TARBALL}" -C "${PREFIX}" --strip-components=1 --wildcards \
    '*/bin/llvm-config' '*/include/llvm' '*/include/llvm-c' '*/lib/libLLVM*.a'
if [ "${TARBALL}" = /tmp/llvm.tar.xz ]; then rm -f "${TARBALL}"; fi

# llvm-config --system-libs lists -lz -ltinfo -lxml2 for this build, and the linker has to find
# them. ncurses (libtinfo) is the only one that ends up in the wheel (auditwheel bundles it).
# ncurses-compat-libs provides libtinfo.so.5, which the x86_64 llvm-config binary (built on
# Ubuntu 18.04) is linked against; AlmaLinux 8 only has libtinfo.so.6.
yum install -y ncurses-devel ncurses-compat-libs libxml2-devel zlib-devel

"${PREFIX}/bin/llvm-config" --version
