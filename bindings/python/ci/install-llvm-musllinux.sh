#!/bin/sh
# Installs LLVM 23 with static libraries from Alpine (the musllinux images are Alpine based). Alpine builds the
# libraries without LTO, so they link like any other static library.
#
# The llvm23 packages live in Alpine edge (23.1.7-r0 when this was written) and follow its current 23.x release. The
# musllinux_1_2 images run an older Alpine release, whose static zstd library is built without LTO; the edge one is
# built with LTO, which the image's GCC cannot read. zlib, zstd and libxml2 are therefore installed from the image's
# own release first, and only the llvm23 packages come from edge. The script stops when it is not a 23.x release.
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
