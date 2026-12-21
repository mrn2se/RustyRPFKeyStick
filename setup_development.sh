#!/usr/bin/env bash
# =============================================================================
# setup_development.sh — Install the tools needed to build and flash
# =============================================================================
#
# - Adds the Rust target for the RP2350's Cortex-M33 cores (needs rustup).
# - Installs probe-rs (only needed with an SWD debug probe).
# - Checks for picotool (needed to flash over USB with ./flash_usb.sh).
# =============================================================================
set -euo pipefail

if ! command -v rustup &>/dev/null; then
    echo "ERROR: rustup not found.  Install Rust first: https://rustup.rs"
    exit 1
fi

echo "Adding Rust target thumbv8m.main-none-eabihf…"
rustup target add thumbv8m.main-none-eabihf

if command -v probe-rs &>/dev/null; then
    echo "✓ probe-rs found: $(probe-rs --version)"
else
    read -r -p "Install probe-rs (only needed with an SWD debug probe)? [y/N] " answer
    if [[ "$answer" =~ ^[Yy]$ ]]; then
        if ! command -v cargo-binstall &>/dev/null; then
            cargo install cargo-binstall
        fi
        cargo binstall -y probe-rs-tools
    fi
fi

if command -v picotool &>/dev/null \
    || [[ -n "$(find "$HOME/.pico-sdk/picotool" -name picotool -type f 2>/dev/null | head -1)" ]]; then
    echo "✓ picotool found"
else
    echo "⚠ picotool not found — needed for ./flash_usb.sh."
    echo "  Install it from https://github.com/raspberrypi/picotool, your"
    echo "  distribution's package, or the Raspberry Pi Pico VS Code extension."
fi

echo ""
echo "Done.  Next: see docs/QUICKSTART.md"
