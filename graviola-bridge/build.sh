#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
set -eu

cargo=$1
source_dir=$2
target_dir=$3
output=$4
target=${CARGO_BUILD_TARGET:-}
if [ -z "$target" ]; then
    target=$(rustc --print host-tuple)
fi
export RUSTFLAGS="${RUSTFLAGS:+$RUSTFLAGS }-C relocation-model=pic"
"$cargo" build --locked --release --lib --manifest-path "$source_dir/Cargo.toml" \
    --target "$target" --target-dir "$target_dir"
cp "$target_dir/$target/release/libapk_graviola.a" "$output"
