#!/usr/bin/env bash
# =============================================================================
# flash_debug.sh — Build a debug firmware, flash it via SWD and show the log
# =============================================================================
#
# Needs an SWD debug probe (e.g. the Raspberry Pi Debug Probe) and probe-rs
# (cargo install probe-rs-tools).  The defmt log is printed until Ctrl-C.
#
# Extra arguments go to cargo, e.g.:
#   ./flash_debug.sh --features dev-mode
#
# Without a debug probe, use ./flash_usb.sh instead.
# =============================================================================
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "$0")" && pwd)"
cd "$REPO_ROOT"
# shellcheck source=scripts/build_common.sh
source "$REPO_ROOT/scripts/build_common.sh"

if ! command -v probe-rs &>/dev/null; then
    echo "ERROR: probe-rs not found.  Install: cargo install probe-rs-tools"
    exit 1
fi

echo "Building firmware…"
build_firmware "$@"

echo ""
echo "Flashing via SWD — press Ctrl-C to stop the log."
probe-rs run --chip RP235x --protocol swd \
    "$ELF"
