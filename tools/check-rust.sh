#!/bin/sh
# Formatting, Clippy and tests for the binding crate.
set -eu
RUSTUP_TOOLCHAIN=${RUSTUP_TOOLCHAIN:-1.95.0}
export RUSTUP_TOOLCHAIN
root=$(cd "$(dirname "$0")/.." && pwd)
# The binding SDK is not on crates.io. Take it where the projects gos
# generates do: GOSSAMER_BINDING_PATH when set, else what `gos env` reports,
# the checkout gos was built from or its release tag (URL@TAG).
sdk=${GOSSAMER_BINDING_PATH:-$("${GOS:-gos}" env | awk '$1 == "binding_sdk" { print $2 }')}
case "$sdk" in
    https://*@*)
        set -- --config "patch.crates-io.gossamer-binding.git=\"${sdk%@*}\"" \
            --config "patch.crates-io.gossamer-binding.tag=\"${sdk##*@}\""
        ;;
    *)
        # A TOML literal string: a Windows path's backslashes are no escapes.
        set -- --config "patch.crates-io.gossamer-binding.path='$sdk'"
        ;;
esac
cd "$root/rust/binding"
cargo fmt --all --check
# Without and with `h3`, the crate's one feature.
cargo clippy "$@" --all-targets -- -D warnings
cargo clippy "$@" --all-targets --all-features -- -D warnings
cargo test "$@" --all-targets --all-features
