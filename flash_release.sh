#!/usr/bin/env bash
# =============================================================================
# flash_release.sh — Build, sign (if set up) and flash the release firmware
# =============================================================================
#
# 1. Builds the release firmware (cargo build --release, logging off).
# 2. If keys/signing-key.pem exists, seals (hashes + signs) it
#    with scripts/seal_firmware.sh and flashes the signed ELF with
#    scripts/flash_signed.sh.  Otherwise flashes the unsigned ELF.
# 3. Flashes via SWD with probe-rs.
#
# Signing only matters once secure boot is set up (docs/SECURE_BOOT.md).
# For a first try, ./flash_usb.sh is simpler and needs no debug probe.
#
# Extra arguments go to cargo, e.g.:  ./flash_release.sh --features dev-mode
# =============================================================================
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "$0")" && pwd)"
UNSIGNED_ELF="$REPO_ROOT/target/thumbv8m.main-none-eabihf/release/rusty_rpf_key_stick"
PRIVATE_KEY="$REPO_ROOT/keys/signing-key.pem"
cd "$REPO_ROOT"

if ! command -v probe-rs &>/dev/null; then
    echo "ERROR: probe-rs not found.  Install: cargo install probe-rs-tools"
    exit 1
fi

if [[ -f "$PRIVATE_KEY" ]]; then
    # Signing needs picotool.  Stop here if it is missing: a board with secure
    # boot does not start unsigned firmware.
    # shellcheck source=scripts/picotool_common.sh
    source "$REPO_ROOT/scripts/picotool_common.sh"
    export PICOTOOL
fi

echo "Step 1/2: Building firmware (release)…"
DEFMT_LOG=off cargo build --release "$@"

echo ""
if [[ -f "$PRIVATE_KEY" ]]; then
    echo "Step 2/2: Sealing and flashing signed firmware…"
    bash "$REPO_ROOT/scripts/seal_firmware.sh" release
    bash "$REPO_ROOT/scripts/flash_signed.sh"
else
    echo "Step 2/2: Flashing UNSIGNED firmware"
    echo "  (no keys/signing-key.pem; fine unless secure boot is on)"
    probe-rs run --chip RP235x --protocol swd --speed 4000 "$UNSIGNED_ELF"
fi
