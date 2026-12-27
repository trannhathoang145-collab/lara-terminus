#!/bin/bash
# Builds the XPF symbol-resolution harness (macOS runner):
#   build/harness      — resolves kernel offsets from an exact kernelcache
#   build/test_guard   — CI unit test of lara/kexploit/offset_guard.h (mock data)
#
# XPF source: vendored from https://github.com/34306/FilzaJailed27 (XPF/src),
# the XPF fork proven on-device on iOS 27.2.1, plus its ChOma dependency.
# kernproc/rootvnode finders are ported from lara's vendored libxpf.dylib
# (harness/xpfh_kernproc_rootvnode.c).
set -euo pipefail
cd "$(dirname "$0")/.."

CHOMA_SRC="harness/XPF/external/ChOma/src"
XPF_SRC="harness/XPF/src"

# <choma/Foo.h> resolves through XPF/external/ChOma/include/choma -> ../src
# (a symlink in upstream; materialized as a text file on some checkouts).
# Build our own include dir with real per-file links so it always resolves.
rm -rf build/choma_include
mkdir -p build/choma_include/choma
for h in "$CHOMA_SRC"/*.h; do
  ln -sf "../../../$h" "build/choma_include/choma/$(basename "$h")"
done

CHOMA_SRCS=$(ls "$CHOMA_SRC"/*.c)
XPF_SRCS="$XPF_SRC/xpf.c $XPF_SRC/common.c $XPF_SRC/ppl.c $XPF_SRC/non_ppl.c $XPF_SRC/bad_recovery.c $XPF_SRC/decompress.c"

mkdir -p build

echo "[build] harness..."
clang -fblocks -O1 \
  -I"$XPF_SRC" -Ibuild/choma_include -I"$CHOMA_SRC" \
  -Iharness \
  harness/main.c harness/xpfh_kernproc_rootvnode.c \
  $XPF_SRCS $CHOMA_SRCS \
  # macOS SDK has no libxpc.tbd for -lxpc; Foundation re-exports libxpc.
  -framework Compression -framework Foundation \
  -o build/harness

echo "[build] test_guard..."
clang -O1 harness/test_guard.c -o build/test_guard

echo "[build] done"
