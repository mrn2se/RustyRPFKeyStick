#!/usr/bin/env bash
# =============================================================================
# flash_usb.sh — Build the firmware and flash it over USB (no debug probe)
# =============================================================================
#
# 1. Builds the release firmware (cargo build --release).
# 2. Loads it with picotool into an RP2350 in BOOTSEL mode and starts it.
#
# Put the board into BOOTSEL mode first: hold the BOOT (BOOTSEL) button
# while plugging in USB (or while pressing RESET), then release it.
#
# Extra arguments go to cargo, and the OLED* / BUTTON_* / USB_VID / USB_PID
# environment variables work as for cargo build (see README.md):
#
#   ./flash_usb.sh
#   ./flash_usb.sh --features dev-mode
#   BUTTON_GPIO=5 BUTTON_ACTIVE=low ./flash_usb.sh
#
# Needs picotool on PATH or from the Raspberry Pi Pico VS Code extension.
# =============================================================================
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "$0")" && pwd)"

cd "$REPO_ROOT"
# shellcheck source=scripts/picotool_common.sh
source "$REPO_ROOT/scripts/picotool_common.sh"
# shellcheck source=scripts/build_common.sh
source "$REPO_ROOT/scripts/build_common.sh"

echo "Building firmware (release)…"
DEFMT_LOG=off build_firmware --release "$@"

echo ""
require_bootsel
echo "Flashing $ELF"
pt load -u -v -x -t elf "$ELF"
echo ""
echo "✓ Done. The board restarts and shows up as a USB security key."
