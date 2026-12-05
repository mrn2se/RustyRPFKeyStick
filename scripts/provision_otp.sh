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
#   2. --enable-secure-boot: checks that at least one boot key is marked
#      valid (BOOT_FLAGS1.KEY_VALID), sets SECURE_BOOT_ENABLE (CRIT1 bit 0)
#      and marks all unused boot-key slots invalid (BOOT_FLAGS1.KEY_INVALID)
#      so nobody can add a second signing key later.
#   3. --disable-debug: sets DEBUG_DISABLE (CRIT1 bit 2).
#
# The master key in OTP page 8 is locked separately with
# scripts/lock_key_page.sh.  The full production order is described in
# docs/SECURE_BOOT.md.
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
            echo "      SECURE_BOOT_ENABLE OTP bit (CRIT1 bit 0).  Boot ROM"
            echo "      will enforce signature verification from the next boot."
            echo "      Unused boot-key slots are marked invalid (KEY_INVALID)."
            echo ""
            echo "  --disable-debug"
            echo "      Set the DEBUG_DISABLE OTP bit (CRIT1 bit 2) to"
            echo "      permanently disable ALL SWD/JTAG debug access."
            echo "      Do this ONLY after verifying --enable-secure-boot works."
            echo "      probe-rs / OpenOCD will be unable to connect over SWD"
            echo "      afterwards (picotool over USB BOOTSEL still works)."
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

# ── device must be in BOOTSEL ───────────────────────────────────────────────
if ! "$PICOTOOL" info >/dev/null 2>&1; then
    echo "ERROR: No RP2350 in BOOTSEL mode found."
    echo "       Hold BOOTSEL, plug in USB, release BOOTSEL, then retry."
    exit 1
fi

otp_field() {
    "$PICOTOOL" otp get "$1" 2>/dev/null \
        | grep -E "field $2 " | grep -oE '= (0x)?[0-9a-fA-F]+' | awk '{print $2}' | head -1
}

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
echo "║    probe-rs and OpenOCD will not connect over SWD after this.      ║"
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
if ! "$PICOTOOL" otp load --json "$OTP_JSON"; then
    echo "ERROR: OTP load failed.  Is the device in BOOTSEL mode?"
    exit 1
fi

echo "✓ Public key hash rows programmed."

# ── optionally enable secure boot enforcement ────────────────────────────────
if [[ "$ENABLE_SECURE_BOOT" == "true" ]]; then
    # Safety check: with SECURE_BOOT_ENABLE set and no valid boot key the boot
    # ROM refuses every image — the device would never run firmware again.
    KEY_VALID=$(otp_field BOOT_FLAGS1 KEY_VALID)
    KEY_VALID=$(( ${KEY_VALID:-0} ))
    if (( KEY_VALID == 0 )); then
        echo ""
        echo "ERROR: BOOT_FLAGS1.KEY_VALID is 0 — no boot key is marked valid."
        echo "       Enabling secure boot now would make the device unbootable."
        echo "       Check dist/otp.json (picotool seal) and retry."
        exit 1
    fi
    echo ""
    echo "Boot key slots marked valid: KEY_VALID=0x$(printf %x $KEY_VALID)"
    echo "⚠️  Enabling SECURE_BOOT_ENABLE OTP bit (CRIT1 bit 0) — point of no return…"
    "$PICOTOOL" otp set CRIT1.SECURE_BOOT_ENABLE 0x1 || {
        echo ""
        echo "ERROR: Could not set CRIT1.SECURE_BOOT_ENABLE via picotool."
        echo ""
        echo "  ⚠️  The public key hash IS already programmed in OTP."
        echo "       Secure boot enforcement is NOT yet active."
        exit 1
    }
    echo "✓ SECURE_BOOT_ENABLE bit set."

    # Mark every unused boot-key slot invalid.  Otherwise anyone with BOOTSEL
    # access could program their own key hash into an empty slot, set its
    # KEY_VALID bit and boot their own signed firmware — which could then read
    # the master key (the firmware needs Secure read access to it).
    UNUSED=$(( ~KEY_VALID & 0xF ))
    if (( UNUSED != 0 )); then
        echo "Marking unused boot-key slots invalid: KEY_INVALID=0x$(printf %x $UNUSED)…"
        "$PICOTOOL" otp set BOOT_FLAGS1.KEY_INVALID "0x$(printf %x $UNUSED)" || {
            echo "ERROR: Could not set BOOT_FLAGS1.KEY_INVALID."
            echo "       Secure boot IS enabled; retry this step manually:"
            echo "       picotool otp set BOOT_FLAGS1.KEY_INVALID 0x$(printf %x $UNUSED)"
            exit 1
        }
        echo "✓ Unused boot-key slots invalidated."
    fi
fi

# ── optionally disable debug (SWD/JTAG) access ───────────────────────────────
# CRIT1 bit 2 = DEBUG_DISABLE — permanently removes ALL debug port access.
# This is the final production lockdown.
#
# Separate confirmation required: this step makes the device impossible
# to debug or recover via probe-rs/OpenOCD/picotool after OTP is burned.
if [[ "$DISABLE_DEBUG" == "true" ]]; then
    echo ""
    echo "╔══════════════════════════════════════════════════════════════════════╗"
    echo "║   FINAL LOCKDOWN — DISABLE SWD/JTAG DEBUG ACCESS                   ║"
    echo "╠══════════════════════════════════════════════════════════════════════╣"
    echo "║  Setting DEBUG_DISABLE (CRIT1 bit 2) will permanently prevent:     ║"
    echo "║    • probe-rs / OpenOCD from connecting over SWD                   ║"
    echo "║    • reading OTP, RAM or flash through the debug port              ║"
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
        echo "⚠️  Burning DEBUG_DISABLE (CRIT1 bit 2)…"
        # CRIT1 is stored with 8-way redundancy (RBIT-8); picotool writes all
        # copies automatically when given the field name.
        "$PICOTOOL" otp set CRIT1.DEBUG_DISABLE 0x1 || {
            echo ""
            echo "ERROR: Could not set CRIT1.DEBUG_DISABLE via picotool."
            exit 1
        }
        echo "✓ DEBUG_DISABLE bit set — SWD/JTAG access is now permanently disabled."
    fi
fi

# ── verify OTP ───────────────────────────────────────────────────────────────
echo ""
echo "Reading back OTP to verify…"
"$PICOTOOL" otp get CRIT1.SECURE_BOOT_ENABLE CRIT1.DEBUG_DISABLE \
    BOOT_FLAGS1.KEY_VALID BOOT_FLAGS1.KEY_INVALID 2>&1 || true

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
echo "║  • Lock the master-key OTP page (if not done yet):                 ║"
echo "║      bash scripts/lock_key_page.sh --sign                          ║"
echo "║  • Flash signed firmware:  bash scripts/flash_signed.sh            ║"
echo "╚══════════════════════════════════════════════════════════════════════╝"
