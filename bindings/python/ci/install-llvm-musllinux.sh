#!/bin/sh
# Installs LLVM 20 with static libraries from Alpine (the musllinux images are Alpine based). Alpine builds the
# libraries without LTO, so they link like any other static library.
#
# The version is whatever the llvm20 package of the image's Alpine release provides (20.1.8-r0 on Alpine 3.22). The
# script stops when it is not a 20.x release. Static zlib and zstd let the module avoid libz.so and libzstd.so.
set -eu

apk add --no-cache llvm20-dev llvm20-static zlib-dev zlib-static zstd-dev zstd-static libxml2-dev

VERSION="$(/usr/lib/llvm20/bin/llvm-config --version)"
echo "${VERSION}"
case "${VERSION}" in
    20.*) ;;
    *) echo "expected LLVM 20, got ${VERSION}" >&2; exit 1 ;;
esac
