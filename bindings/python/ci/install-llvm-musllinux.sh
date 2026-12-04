#!/bin/sh
# Installs LLVM 23 with static libraries from Alpine (the musllinux images are Alpine based). Alpine builds the
# libraries without LTO, so they link like any other static library.
#
# The version is whatever the llvm23 package of the image's Alpine release provides (23.1.6-r0 on Alpine edge;
# Alpine 3.22 still carries only llvm20). The script stops when it is not a 23.x release. Static zlib and zstd
# let the module avoid libz.so and libzstd.so.
set -eu

apk add --no-cache llvm23-dev llvm23-static zlib-dev zlib-static zstd-dev zstd-static libxml2-dev

VERSION="$(/usr/lib/llvm23/bin/llvm-config --version)"
echo "${VERSION}"
case "${VERSION}" in
    23.*) ;;
    *) echo "expected LLVM 23, got ${VERSION}" >&2; exit 1 ;;
esac
