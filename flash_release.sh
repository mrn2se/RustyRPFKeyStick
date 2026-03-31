#!/usr/bin/env bash
# =============================================================================
# flash_release.sh — Build, Sign, and Flash the RP2350 FIDO2 Firmware
# =============================================================================
#
# Full production release pipeline:
#   1. Compile release firmware (cargo build --release)
#   2. Seal (hash + sign) with picotool  →  dist/rusty_rpf_key_stick-signed.elf
#   3. Flash the signed ELF via probe-rs SWD
#
# Prerequisites:
#   □  keys/signing-key.pem exists (run scripts/gen_signing_keys.sh once)
#   □  probe-rs installed  (cargo install probe-rs-tools)
#   □  SWD debug probe connected
#
# For UNSIGNED debug flash, use:   bash flash_debug.sh
# For first-time OTP setup, see:   scripts/provision_otp.sh
# =============================================================================
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "$0")" && pwd)"

# ── locate picotool ──────────────────────────────────────────────────────────
find_picotool() {
    if command -v picotool &>/dev/null; then
        command -v picotool
        return
    fi
    local PICO_SDK_PICOTOOL="$HOME/.pico-sdk/picotool"
    if [[ -d "$PICO_SDK_PICOTOOL" ]]; then
        local PT
        PT=$(find "$PICO_SDK_PICOTOOL" -name "picotool" -type f 2>/dev/null | sort -rV | head -1)
        if [[ -n "$PT" ]]; then
            echo "$PT"
            return
        fi
    fi
    echo ""
}

PICOTOOL=$(find_picotool)

UNSIGNED_ELF="$REPO_ROOT/target/thumbv8m.main-none-eabihf/release/rusty_rpf_key_stick"
SIGNED_ELF="$REPO_ROOT/dist/rusty_rpf_key_stick-signed.elf"
OTP_JSON="$REPO_ROOT/dist/otp.json"
PRIVATE_KEY="$REPO_ROOT/keys/signing-key.pem"

echo "========================================"
echo "FIDO2 Security Stick - Flash Release"
echo "========================================"

# ── Step 1: Build ─────────────────────────────────────────────────────────
echo ""
echo "Step 1/3: Building firmware (release)…"
cd "$REPO_ROOT"
USB_PID=0002 DEFMT_LOG=off cargo build --release --target thumbv8m.main-none-eabihf  

echo "✓ Build complete"

# ── Step 2: Seal (sign + hash) ────────────────────────────────────────────
mkdir -p "$REPO_ROOT/dist"

if [[ -z "$PICOTOOL" ]]; then
    echo ""
    echo "⚠️  WARNING: picotool not found — flashing UNSIGNED firmware."
    echo "   This is suitable for development only."
    echo "   Install picotool or run the VS Code Raspberry Pi Pico extension."
    echo "   For production, firmware MUST be signed (see scripts/seal_firmware.sh)."
    echo ""
    FLASH_ELF="$UNSIGNED_ELF"
elif [[ ! -f "$PRIVATE_KEY" ]]; then
    echo ""
    echo "⚠️  WARNING: Signing key not found at keys/signing-key.pem"
    echo "   Flashing UNSIGNED firmware (development only)."
    echo "   To enable signing: bash scripts/gen_signing_keys.sh"
    echo ""
    FLASH_ELF="$UNSIGNED_ELF"
else
    echo ""
    echo "Step 2/3: Sealing firmware…"
    "$PICOTOOL" seal \
        --hash \
        --sign \
        "$UNSIGNED_ELF" \
        "$SIGNED_ELF" \
        "$PRIVATE_KEY" \
        "$OTP_JSON"

    # Verify and record checksum
    SHA256=$(sha256sum "$SIGNED_ELF" | awk '{print $1}')
    echo "$SHA256  rusty_rpf_key_stick-signed.elf" > "$SIGNED_ELF.sha256"
    echo "✓ Firmware sealed: $(basename "$SIGNED_ELF")"
    echo "  SHA-256: $SHA256"
    FLASH_ELF="$SIGNED_ELF"
fi

# ── Step 3: Flash ─────────────────────────────────────────────────────────
echo ""
echo "Step 3/3: Flashing firmware…"
echo "  Binary: $FLASH_ELF"
echo ""

if ! command -v probe-rs &>/dev/null; then
    echo "ERROR: probe-rs not found.  Install: cargo install probe-rs-tools"
    exit 1
fi

echo "Press Ctrl+C to stop."
echo ""

probe-rs run \
    --chip RP235x \
    --protocol swd \
    --speed 4000 \
    "$FLASH_ELF"
