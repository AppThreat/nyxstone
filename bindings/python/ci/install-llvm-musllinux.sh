#!/bin/sh
# Installs LLVM 18 with static libraries from Alpine (the musllinux images are Alpine based).
# The LLVM version is whatever the llvm18 package of the image's Alpine release provides
# (18.1.8-r5 on Alpine 3.22). Static zlib and zstd let the module avoid libz.so and libzstd.so.
set -eu

apk add --no-cache llvm18-dev llvm18-static zlib-dev zlib-static zstd-dev zstd-static libxml2-dev

/usr/lib/llvm18/bin/llvm-config --version
