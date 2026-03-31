#!/usr/bin/env bash
# =============================================================================
# provision_otp.sh — Burn RP2350 OTP with Code-Signing Public Key Hash
# =============================================================================
#
# !!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!
# !! WARNING — THIS OPERATION IS IRREVERSIBLE                               !!
# !!                                                                        !!
# !! OTP (One-Time Programmable) fuses, once burned, CANNOT be erased.     !!
# !! After provisioning:                                                    !!
# !!   • The device will ONLY boot firmware signed with the matching key.  !!
# !!   • If you lose the private key, the device is permanently unupdatable.!!
# !!   • Run seal_firmware.sh FIRST and VERIFY the firmware boots correctly !!
# !!     WITHOUT secure boot before enabling it here.                       !!
# !!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!
#
# What this script does:
#   1. Programs the public key hash rows from dist/otp.json into device OTP.
#   2. Optionally enables the SECURE_BOOT_ENABLE OTP bit that tells the boot
#      ROM to enforce signature verification from next power cycle.
#
# Prerequisites:
#   □  Device in BOOTSEL mode (hold BOOTSEL, plug USB, release BOOTSEL)
#   □  dist/otp.json exists (produced by scripts/seal_firmware.sh)
#   □  You have physically verified the signed firmware boots on this device
#
# Usage:
#   bash scripts/provision_otp.sh
#   bash scripts/provision_otp.sh --enable-secure-boot   # also set boot bit
# =============================================================================
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "$0")/.." && pwd)"
DIST_DIR="$REPO_ROOT/dist"
OTP_JSON="$DIST_DIR/otp.json"

# ── locate picotool ──────────────────────────────────────────────────────────
find_picotool() {
    if command -v picotool &>/dev/null; then
        command -v picotool
        return
    fi
    local PICO_SDK_PICOTOOL="$HOME/.pico-sdk/picotool"
    if [[ -d "$PICO_SDK_PICOTOOL" ]]; then
        local PT
        PT=$(find "$PICO_SDK_PICOTOOL" -name "picotool" -type f | sort -rV | head -1)
        if [[ -n "$PT" ]]; then
            echo "$PT"
            return
        fi
    fi
    echo ""
}

PICOTOOL=$(find_picotool)
if [[ -z "$PICOTOOL" ]]; then
    echo "ERROR: picotool not found.  See scripts/seal_firmware.sh for install instructions."
    exit 1
fi

# ── parse arguments ──────────────────────────────────────────────────────────
ENABLE_SECURE_BOOT=false
DISABLE_DEBUG=false
for arg in "$@"; do
    case "$arg" in
        --enable-secure-boot) ENABLE_SECURE_BOOT=true ;;
        --disable-debug)      DISABLE_DEBUG=true ;;
        -h|--help)
            echo "Usage: $0 [--enable-secure-boot] [--disable-debug]"
            echo ""
            echo "  --enable-secure-boot"
            echo "      After programming the public key hash, also set the"
            echo "      SECURE_BOOT_ENABLE OTP bit (CRIT0 bit 0).  Boot ROM"
            echo "      will enforce signature verification from the next boot."
            echo ""
            echo "  --disable-debug"
            echo "      Set the DEBUG_DISABLE OTP bit (CRIT0 bit 2) to"
            echo "      permanently disable ALL SWD/JTAG debug access."
            echo "      Do this ONLY after verifying --enable-secure-boot works."
            echo "      probe-rs / OpenOCD / picotool will be unable to connect"
            echo "      to this device afterwards."
            echo ""
            echo "  ⚠️  ALL operations are irreversible."
            exit 0
            ;;
        *) echo "Unknown argument: $arg"; exit 1 ;;
    esac
done

# ── pre-flight checks ────────────────────────────────────────────────────────
if [[ ! -f "$OTP_JSON" ]]; then
    echo "ERROR: OTP JSON not found at $OTP_JSON"
    echo "       Run:  bash scripts/seal_firmware.sh"
    exit 1
fi

# ── WARNING banner ────────────────────────────────────────────────────────────
echo ""
echo "╔══════════════════════════════════════════════════════════════════════╗"
echo "║⚠️  IRREVERSIBLE OTP PROGRAMMING — READ CAREFULLY                   ⚠️║"
echo "╠══════════════════════════════════════════════════════════════════════╣"
echo "║  OTP rows, once written, CANNOT be erased or changed.              ║"
echo "║                                                                     ║"
echo "║  After this step:                                                   ║"
echo "║  • The signing public key hash is permanently stored in OTP.       ║"
if [[ "$ENABLE_SECURE_BOOT" == "true" ]]; then
echo "║  • SECURE_BOOT_ENABLE will be set — unsigned firmware will NOT boot.║"
else
echo "║  • Secure boot enforcement is NOT yet enabled (key only).          ║"
echo "║    Add --enable-secure-boot to also set the enforcement bit.       ║"
fi
if [[ "$DISABLE_DEBUG" == "true" ]]; then
echo "║  • DEBUG_DISABLE will be set — SWD/JTAG access PERMANENTLY removed. ║"
echo "║    probe-rs, OpenOCD, and picotool will not connect after this.    ║"
else
echo "║  • SWD/JTAG debug access: still enabled (add --disable-debug later).║"
fi
echo "║                                                                     ║"
echo "║  Checklist:                                                         ║"
echo "║  □  I have verified the signed ELF boots correctly on this device  ║"
echo "║  □  I have backed up keys/signing-key.pem to offline storage        ║"
echo "║  □  I understand this cannot be undone                             ║"
echo "╚══════════════════════════════════════════════════════════════════════╝"
echo ""
echo "OTP rows to program (from dist/otp.json):"
cat "$OTP_JSON"
echo ""
echo "Device must be in BOOTSEL mode (hold BOOTSEL, plug USB, release)."
echo ""
read -r -p "Type PROGRAM to proceed with OTP burn, or anything else to abort: " CONFIRM
if [[ "$CONFIRM" != "PROGRAM" ]]; then
    echo "Aborted.  No changes were made."
    exit 0
fi

# ── program public key hash into OTP ────────────────────────────────────────
echo ""
echo "Programming public key hash into OTP…"
"$PICOTOOL" otp load \
    --json \
    "$OTP_JSON"

if [[ $? -ne 0 ]]; then
    echo "ERROR: OTP load failed.  Is the device in BOOTSEL mode?"
    exit 1
fi

echo "✓ Public key hash rows programmed."

# ── optionally enable secure boot enforcement ────────────────────────────────
if [[ "$ENABLE_SECURE_BOOT" == "true" ]]; then
    echo ""
    echo "⚠️  Enabling SECURE_BOOT_ENABLE OTP bit (CRIT0 bit 0) — point of no return…"
    # SECURE_BOOT_ENABLE is in OTP CRIT0 bit 0.
    "$PICOTOOL" otp set SECURE_BOOT_ENABLE 0x1 || {
        echo ""
        echo "ERROR: Could not set SECURE_BOOT_ENABLE via picotool."
        echo "       You may need to set it manually:"
        echo "       picotool otp set BOOT_FLAGS0 <current_value | 0x1>"
        echo ""
        echo "  ⚠️  The public key hash IS already programmed in OTP."
        echo "       Secure boot enforcement is NOT yet active."
        exit 1
    }
    echo "✓ SECURE_BOOT_ENABLE bit set."
fi

# ── optionally disable debug (SWD/JTAG) access ───────────────────────────────
# CRIT0 bit 2 = DEBUG_DISABLE — permanently removes ALL debug port access.
# This is the final production lockdown.
#
# Separate confirmation required: this step makes the device impossible
# to debug or recover via probe-rs/OpenOCD/picotool after OTP is burned.
if [[ "$DISABLE_DEBUG" == "true" ]]; then
    echo ""
    echo "╔══════════════════════════════════════════════════════════════════════╗"
    echo "║   FINAL LOCKDOWN — DISABLE SWD/JTAG DEBUG ACCESS                   ║"
    echo "╠══════════════════════════════════════════════════════════════════════╣"
    echo "║  Setting DEBUG_DISABLE (CRIT0 bit 2) will permanently prevent:     ║"
    echo "║    • probe-rs / OpenOCD from connecting                            ║"
    echo "║    • picotool from accessing the device over SWD                  ║"
    echo "║    • Any JTAG-based code inspection or extraction                 ║"
    echo "║                                                                     ║"
    echo "║  ⚠️  There is NO recovery from this.  Proceed only on devices      ║"
    echo "║      where you have already confirmed:                             ║"
    echo "║      □  The signed firmware boots correctly                        ║"
    echo "║      □  SECURE_BOOT_ENABLE is already active                       ║"
    echo "║      □  All FIDO2 functions work as expected                       ║"
    echo "╚══════════════════════════════════════════════════════════════════════╝"
    echo ""
    read -r -p "Type LOCKDOWN to permanently disable debug access, or anything else to skip: " CONFIRM_DBG
    if [[ "$CONFIRM_DBG" != "LOCKDOWN" ]]; then
        echo "Debug lockdown skipped.  All other OTP operations above were still applied."
    else
        echo "⚠️  Burning DEBUG_DISABLE (CRIT0 bit 2)…"
        # CRIT0 is an ECC-protected row; picotool writes all three redundant
        # copies (CRIT0 / CRIT0_R1 / CRIT0_R2) automatically when given the
        # canonical field name.
        "$PICOTOOL" otp set DEBUG_DISABLE 0x1 || {
            echo ""
            echo "ERROR: Could not set DEBUG_DISABLE via picotool."
            echo "       Manual equivalent:"
            echo "       picotool otp set CRIT0 \$(( \$(picotool otp get CRIT0) | 0x4 ))"
            exit 1
        }
        echo "✓ DEBUG_DISABLE bit set — SWD/JTAG access is now permanently disabled."
    fi
fi

# ── verify OTP ───────────────────────────────────────────────────────────────
echo ""
echo "Reading back OTP to verify…"
"$PICOTOOL" otp get SECURE_BOOT_ENABLE DEBUG_DISABLE KEY_VALID 2>&1 || true

# ── summary ──────────────────────────────────────────────────────────────────
echo ""
echo "╔══════════════════════════════════════════════════════════════════════╗"
echo "║              OTP Provisioning Complete                              ║"
echo "╠══════════════════════════════════════════════════════════════════════╣"
echo "║  Public key hash: burned ✓                                         ║"
if [[ "$ENABLE_SECURE_BOOT" == "true" ]]; then
echo "║  Secure boot enforcement: ENABLED ✓                                ║"
echo "║  This device will now ONLY boot firmware signed with your key.     ║"
else
echo "║  Secure boot enforcement: NOT YET enabled                          ║"
echo "║  To enable: $0 --enable-secure-boot                        ║"
fi
if [[ "$DISABLE_DEBUG" == "true" ]]; then
echo "║  SWD/JTAG debug: PERMANENTLY DISABLED ✓                            ║"
else
echo "║  SWD/JTAG debug: still enabled                                     ║"
echo "║  To disable (after verifying secure boot):                         ║"
echo "║    $0 --disable-debug                               ║"
fi
echo "╠══════════════════════════════════════════════════════════════════════╣"
echo "║  NEXT STEPS                                                         ║"
echo "║  Flash the signed firmware:                                        ║"
echo "║    bash flash_release.sh                                           ║"
echo "╚══════════════════════════════════════════════════════════════════════╝"
