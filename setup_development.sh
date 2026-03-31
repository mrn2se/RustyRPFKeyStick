
#!/usr/bin/env bash
# setup_dev.sh
# --------------
# Prepare a development environment for the rustyRPFKey firmware project.
# - Sync Rust toolchain with upstream
# - Add the Thumbv8-M Cortex-M target used by the RP2350 firmware
# - Install helper tooling for faster builds and flashing

uv sync

rustup target add thumbv8m.main-none-eabihf

cargo install cargo-binstall


cargo binstall probe-rs-tools
