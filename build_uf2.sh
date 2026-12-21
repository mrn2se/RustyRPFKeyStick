#!/usr/bin/env bash
# =============================================================================
# build_uf2.sh — Build the firmware as a UF2 file for drag-and-drop flashing
# =============================================================================
#
# Builds the release firmware and converts it with picotool to
#   dist/rusty_rpf_key_stick.uf2
#
# To flash: hold BOOT (BOOTSEL) while plugging in USB; the board shows up as
# a USB drive named RP2350.  Copy the .uf2 file onto it; the board restarts
# into the firmware.  No picotool or debug probe is needed on the computer
# that does the copying.
#
# The UF2 is NOT signed.  Any board in BOOTSEL mode accepts it, so anyone
# with USB access can flash a board the same way.  That is fine for trying
# the project out; a board with secure boot (docs/SECURE_BOOT.md) only runs
# firmware signed with scripts/seal_firmware.sh.
#
# Extra arguments go to cargo, and the OLED* / BUTTON_* / USB_VID / USB_PID
# environment variables work as for cargo build (see README.md):
#
#   ./build_uf2.sh
#   BUTTON_GPIO=5 BUTTON_ACTIVE=low ./build_uf2.sh --features dev-mode
# =============================================================================
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "$0")" && pwd)"
UF2="$REPO_ROOT/dist/rusty_rpf_key_stick.uf2"

cd "$REPO_ROOT"
# shellcheck source=scripts/picotool_common.sh
source "$REPO_ROOT/scripts/picotool_common.sh"
# shellcheck source=scripts/build_common.sh
source "$REPO_ROOT/scripts/build_common.sh"

echo "Building firmware (release)…"
DEFMT_LOG=off build_firmware --release "$@"

mkdir -p "$REPO_ROOT/dist"
"$PICOTOOL" uf2 convert "$ELF" -t elf "$UF2" --family rp2350-arm-s

echo ""
echo "✓ Wrote ${UF2#"$REPO_ROOT"/}"
echo "  Hold BOOT while plugging in USB, then copy the file onto the RP2350 drive."
