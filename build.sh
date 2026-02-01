#!/bin/bash

cargo +nightly build -p atra-ebpf --target bpfel-unknown-none -Z build-std=core --release
cargo build -p atra --release
RUST_LOG=info sudo ./target/release/atra
