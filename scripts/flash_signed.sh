#!/usr/bin/env bash
# =============================================================================
# flash_signed.sh — Flash the pre-sealed signed ELF using probe-rs
# =============================================================================
#
# Flashes dist/rusty_rpf_key_stick-signed.elf (produced by scripts/seal_firmware.sh)
# onto a connected RP2350 via SWD debug probe.
#
# Use this script when:
#   • The device has been provisioned with the code-signing public key hash
#   • You have already run scripts/seal_firmware.sh to produce the signed ELF
#   • probe-rs is installed and the J-Link/CMSIS-DAP probe is connected
#
# Usage:
#   bash scripts/flash_signed.sh
# =============================================================================
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "$0")/.." && pwd)"
DIST_DIR="$REPO_ROOT/dist"
SIGNED_ELF="$DIST_DIR/rusty_rpf_key_stick-signed.elf"

if [[ ! -f "$SIGNED_ELF" ]]; then
    echo "ERROR: Signed ELF not found at $SIGNED_ELF"
    echo "       Run:  bash scripts/seal_firmware.sh"
    exit 1
fi

if ! command -v probe-rs &>/dev/null; then
    echo "ERROR: probe-rs not found.  Install: cargo install probe-rs-tools"
    exit 1
fi

echo "========================================"
echo "FIDO2 Security Stick - Flash Signed"
echo "========================================"
echo ""
echo "Binary: $SIGNED_ELF"
echo "SHA256: $(sha256sum "$SIGNED_ELF" | awk '{print $1}')"
echo ""

# Verify checksum if reference file exists
if [[ -f "$SIGNED_ELF.sha256" ]]; then
    sha256sum --check "$SIGNED_ELF.sha256" && echo "✓ Checksum verified"
fi

echo ""
echo "Flashing to RP2350 via SWD…"
echo "Press Ctrl+C to abort."
echo ""

probe-rs run \
    --chip RP235x \
    --protocol swd \
    --speed 4000 \
    "$SIGNED_ELF"
