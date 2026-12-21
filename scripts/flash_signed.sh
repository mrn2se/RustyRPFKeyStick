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
#   bash scripts/flash_signed.sh            # via SWD (probe-rs)
#   bash scripts/flash_signed.sh --bootsel  # via USB BOOTSEL (picotool)
#
# Use --bootsel on devices with DEBUG_DISABLE set: SWD is gone for good, but
# the USB bootloader still accepts images signed with the provisioned key.
# =============================================================================
set -euo pipefail

USE_BOOTSEL=false
for arg in "$@"; do
    case "$arg" in
        --bootsel) USE_BOOTSEL=true ;;
        -h|--help) awk '/^# =====/{n++; next} n==1 || n==2' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
        *) echo "Unknown argument: $arg"; exit 1 ;;
    esac
done

REPO_ROOT="$(cd "$(dirname "$0")/.." && pwd)"
DIST_DIR="$REPO_ROOT/dist"
SIGNED_ELF="$DIST_DIR/rusty_rpf_key_stick-signed.elf"

if [[ ! -f "$SIGNED_ELF" ]]; then
    echo "ERROR: Signed ELF not found at $SIGNED_ELF"
    echo "       Run:  bash scripts/seal_firmware.sh"
    exit 1
fi

if [[ "$USE_BOOTSEL" != "true" ]] && ! command -v probe-rs &>/dev/null; then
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

# Verify checksum if reference file exists (the .sha256 file stores the
# bare file name, so check from inside dist/).
if [[ -f "$SIGNED_ELF.sha256" ]]; then
    if ! (cd "$DIST_DIR" && sha256sum --check "$(basename "$SIGNED_ELF").sha256"); then
        echo "ERROR: Checksum mismatch, not flashing.  Run scripts/seal_firmware.sh again."
        exit 1
    fi
    echo "✓ Checksum verified"
fi

if [[ "$USE_BOOTSEL" == "true" ]]; then
    # shellcheck source=scripts/picotool_common.sh
    source "$REPO_ROOT/scripts/picotool_common.sh"
    require_bootsel
    echo ""
    echo "Flashing to RP2350 via USB BOOTSEL…"
    pt load -v -x -t elf "$SIGNED_ELF"
    exit 0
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
