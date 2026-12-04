#!/bin/sh
# Installs LLVM 23 with static libraries from Alpine (the musllinux images are Alpine based). Alpine builds the
# libraries without LTO, so they link like any other static library.
#
# The llvm23 packages (23.1.6-r0) live in Alpine edge; the musllinux_1_2 images are older releases whose zstd
# static library is not built with LTO, while the edge one is, and the image's GCC cannot read it. zlib, zstd and
# libxml2 are therefore installed from the image's own release first, and only the llvm23 packages are pulled from
# the edge repository. The script stops when it is not a 23.x release.
set -eu

apk add --no-cache zlib-dev zlib-static zstd-dev zstd-static libxml2-dev
apk add --no-cache llvm23-dev llvm23-static \
    --repository https://dl-cdn.alpinelinux.org/alpine/edge/main

VERSION="$(/usr/lib/llvm23/bin/llvm-config --version)"
echo "${VERSION}"
case "${VERSION}" in
    23.*) ;;
    *) echo "expected LLVM 23, got ${VERSION}" >&2; exit 1 ;;
esac
