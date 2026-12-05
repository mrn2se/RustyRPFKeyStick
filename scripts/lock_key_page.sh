#!/usr/bin/env bash
# =============================================================================
# lock_key_page.sh — Permanently lock the OTP page holding the master key
# =============================================================================
#
# !!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!
# !! WARNING — THIS OPERATION IS IRREVERSIBLE                               !!
# !!                                                                        !!
# !! OTP lock bits can only be advanced, never cleared.  After this step   !!
# !! the master key in OTP page 8 can no longer be read through BOOTSEL /  !!
# !! picotool or by Non-secure code — only by Secure firmware.             !!
# !!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!
#
# Background
#   On its first boot the production firmware writes a random 32-byte master
#   key into OTP page 8 (rows 0x200-0x20F, chaff in 0x220-0x22F), see
#   src/otp_key.rs.  The firmware only applies a *volatile* soft lock
#   (SW_LOCK8) after reading the key; that lock is cleared by every reset.
#   Until this script has been run, anyone with USB access can enter BOOTSEL
#   and read the key with `picotool otp get`.
#
# What this script sets (permanent, PAGE8_LOCK1 in OTP):
#   LOCK_S  = 1 (read-only)    Secure firmware can still read the key.
#   LOCK_NS = 3 (inaccessible) Non-secure code cannot access the page.
#   LOCK_BL = 3 (inaccessible) The USB bootloader (picotool) refuses access.
#
# The page lock alone does NOT protect the key against an attacker who can
# run their own Secure code.  A secure device additionally needs:
#   • secure boot (scripts/provision_otp.sh --enable-secure-boot), so only
#     firmware signed with your key runs, and
#   • debug disabled (scripts/provision_otp.sh --disable-debug), so SWD
#     cannot read OTP or RAM.
#   See docs/SECURE_BOOT.md for the full production order.
#
# Implementation note
#   OTP page permissions cannot be written directly from picotool on RP2350
#   A2 (erratum RP2350-E15).  `picotool otp permissions` therefore loads a
#   small helper into XIP RAM that writes them.  With secure boot enabled the
#   helper must be signed: pass --sign (uses keys/signing-key.pem).
#
# Prerequisites
#   □  Device in BOOTSEL mode (hold BOOTSEL, plug USB, release BOOTSEL)
#   □  The production firmware has booted at least once (key provisioned)
#
# Usage
#   bash scripts/lock_key_page.sh --dry-run   # show state + planned change only
#   bash scripts/lock_key_page.sh             # lock (asks for confirmation)
#   bash scripts/lock_key_page.sh --sign      # lock on a secure-boot device
#   bash scripts/lock_key_page.sh --verify    # check an already locked device
#
# This script never prints key material.
# =============================================================================
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "$0")/.." && pwd)"
KEYS_DIR="$REPO_ROOT/keys"
PRIVATE_KEY="$KEYS_DIR/signing-key.pem"

KEY_PAGE=8
KEY_ROW_FIRST=$((0x200))
KEY_ROW_LAST=$((0x20F))
# Lock byte: LOCK_BL[5:4]=3, LOCK_NS[3:2]=3, LOCK_S[1:0]=1
LOCK_S=1
LOCK_NS=3
LOCK_BL=3
EXPECTED_LOCK_BYTE=$(( (LOCK_BL << 4) | (LOCK_NS << 2) | LOCK_S ))   # 0x3d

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
DRY_RUN=false
VERIFY_ONLY=false
SIGN=false
for arg in "$@"; do
    case "$arg" in
        --dry-run) DRY_RUN=true ;;
        --verify)  VERIFY_ONLY=true ;;
        --sign)    SIGN=true ;;
        -h|--help)
            awk '/^# =====/{n++; next} n==1 || n==2' "$0" | sed 's/^# \{0,1\}//'
            exit 0
            ;;
        *) echo "Unknown argument: $arg"; exit 1 ;;
    esac
done

# ── helpers ──────────────────────────────────────────────────────────────────
# Print the raw 24-bit value of an OTP row (hex), or nothing if unreadable.
# Callers must never echo this for key rows.
otp_raw() {
    "$PICOTOOL" otp get -r "$1" 2>/dev/null \
        | grep -oE 'VALUE 0x[0-9a-fA-F]+' | awk '{print $2}' | head -1
}

otp_field() {
    "$PICOTOOL" otp get "$1" 2>/dev/null \
        | grep -E "field $2 " | grep -oE '= (0x)?[0-9a-fA-F]+' | awk '{print $2}' | head -1
}

require_bootsel() {
    if ! "$PICOTOOL" info >/dev/null 2>&1; then
        echo "ERROR: No RP2350 in BOOTSEL mode found."
        echo "       Hold BOOTSEL, plug in USB, release BOOTSEL, then retry."
        exit 1
    fi
}

# Count programmed key rows; returns "unreadable" if the bootloader refuses.
count_key_rows() {
    local n=0 r v
    for ((r = KEY_ROW_FIRST; r <= KEY_ROW_LAST; r++)); do
        v=$(otp_raw "$r")
        if [[ -z "$v" ]]; then
            echo "unreadable"
            return
        fi
        if (( v != 0 )); then n=$((n + 1)); fi
    done
    echo "$n"
}

lock_state() {
    # Majority-vote decode of the three redundant lock bytes.
    local raw b0 b1 b2
    raw=$(otp_raw PAGE${KEY_PAGE}_LOCK1)
    raw=${raw:-0x0}
    b0=$(( raw & 0xFF )); b1=$(( (raw >> 8) & 0xFF )); b2=$(( (raw >> 16) & 0xFF ))
    printf '0x%02x' $(( (b0 & b1) | (b0 & b2) | (b1 & b2) ))
}

describe_lock() {
    local v=$(( $1 ))
    local names=("read_write" "read_only" "do-not-use(inaccessible)" "inaccessible")
    echo "LOCK_S=${names[$(( v & 3 ))]}  LOCK_NS=${names[$(( (v >> 2) & 3 ))]}  LOCK_BL=${names[$(( (v >> 4) & 3 ))]}"
}

# ── current state ────────────────────────────────────────────────────────────
require_bootsel

SECURE_BOOT=$(otp_field CRIT1 SECURE_BOOT_ENABLE); SECURE_BOOT=${SECURE_BOOT:-?}
DEBUG_DIS=$(otp_field CRIT1 DEBUG_DISABLE);         DEBUG_DIS=${DEBUG_DIS:-?}
CUR_LOCK=$(lock_state)
KEY_ROWS=$(count_key_rows)

echo ""
echo "OTP page $KEY_PAGE (master key) — current state"
echo "  Key rows programmed : $KEY_ROWS / 16"
echo "  PAGE${KEY_PAGE}_LOCK1         : $CUR_LOCK  ($(describe_lock "$CUR_LOCK"))"
echo "  SECURE_BOOT_ENABLE  : $SECURE_BOOT"
echo "  DEBUG_DISABLE       : $DEBUG_DIS"
echo ""

if [[ "$VERIFY_ONLY" == "true" ]]; then
    ok=true
    if (( (CUR_LOCK & 0x3F) != EXPECTED_LOCK_BYTE )); then
        echo "✗ PAGE${KEY_PAGE}_LOCK1 is not the expected 0x$(printf %02x $EXPECTED_LOCK_BYTE)"
        ok=false
    else
        echo "✓ PAGE${KEY_PAGE}_LOCK1 is locked as expected"
    fi
    if [[ "$KEY_ROWS" == "unreadable" ]]; then
        echo "✓ Bootloader refuses to read the key rows"
    else
        echo "✗ Key rows are still readable through BOOTSEL (replug the device and verify again)"
        ok=false
    fi
    [[ "$SECURE_BOOT" == "1" ]] || echo "! Secure boot is not enabled — the key is not yet protected against own firmware"
    [[ "$DEBUG_DIS" == "1" ]]   || echo "! Debug is not disabled — the key is not yet protected against SWD"
    $ok && exit 0 || exit 1
fi

# ── pre-flight checks ────────────────────────────────────────────────────────
if (( (CUR_LOCK & 0x3F) == EXPECTED_LOCK_BYTE )); then
    echo "Page $KEY_PAGE is already locked.  Nothing to do (use --verify to check)."
    exit 0
fi
if [[ "$KEY_ROWS" == "unreadable" ]]; then
    echo "ERROR: Key rows are not readable but the lock is not the expected value."
    echo "       Refusing to continue — inspect the device manually."
    exit 1
fi
if (( KEY_ROWS == 0 )); then
    echo "ERROR: The master key is not provisioned yet (all key rows are zero)."
    echo "       Boot the production firmware once, then retry."
    echo "       Locking an empty page would leave the firmware unable to provision."
    exit 1
fi
if (( KEY_ROWS != 16 )); then
    echo "WARNING: Only $KEY_ROWS of 16 key rows are non-zero.  A random key can"
    echo "         contain zero rows, but this is unusual (probability ~2^-16 per row)."
fi
if [[ "$SIGN" == "true" && ! -f "$PRIVATE_KEY" ]]; then
    echo "ERROR: --sign given but $PRIVATE_KEY does not exist."
    exit 1
fi
if [[ "$SECURE_BOOT" == "1" && "$SIGN" != "true" ]]; then
    echo "ERROR: Secure boot is enabled; the permissions helper must be signed."
    echo "       Re-run with --sign."
    exit 1
fi

PERMS_JSON=$(mktemp --suffix=.json)
trap 'rm -f "$PERMS_JSON"' EXIT
cat > "$PERMS_JSON" <<EOF
{
    "0$KEY_PAGE": {
        "no_key_state": 0,
        "key_r": 0,
        "key_w": 0,
        "lock_bl": $LOCK_BL,
        "lock_ns": $LOCK_NS,
        "lock_s": $LOCK_S
    }
}
EOF

CMD=("$PICOTOOL" otp permissions "$PERMS_JSON")
if [[ "$SIGN" == "true" ]]; then
    CMD+=(--hash --sign "$PRIVATE_KEY")
fi

echo "Planned change: PAGE${KEY_PAGE}_LOCK1 → 0x$(printf %02x $EXPECTED_LOCK_BYTE)  ($(describe_lock $EXPECTED_LOCK_BYTE))"
echo "Command       : ${CMD[*]}"
echo "Permissions   :"
cat "$PERMS_JSON"
echo ""

if [[ "$DRY_RUN" == "true" ]]; then
    echo "Dry run — no changes made."
    exit 0
fi

# ── confirmation ─────────────────────────────────────────────────────────────
echo "╔══════════════════════════════════════════════════════════════════════╗"
echo "║⚠️  IRREVERSIBLE — PERMANENT OTP PAGE LOCK                          ⚠️║"
echo "╠══════════════════════════════════════════════════════════════════════╣"
echo "║  After this step:                                                   ║"
echo "║  • picotool / BOOTSEL can never read or write the master key again. ║"
echo "║  • Non-secure code can never access the page.                       ║"
echo "║  • The firmware (Secure) can still read the key — no data is lost.  ║"
echo "║  • The key can never be changed; this chip keeps this key forever.  ║"
echo "╚══════════════════════════════════════════════════════════════════════╝"
echo ""
read -r -p "Type LOCK to permanently lock OTP page $KEY_PAGE, or anything else to abort: " CONFIRM
if [[ "$CONFIRM" != "LOCK" ]]; then
    echo "Aborted.  No changes were made."
    exit 0
fi

# ── apply ────────────────────────────────────────────────────────────────────
"${CMD[@]}"

# The helper reboots the device; wait for it to return to BOOTSEL.
echo ""
echo "Waiting for the device to return to BOOTSEL…"
for _ in $(seq 1 20); do
    if "$PICOTOOL" info >/dev/null 2>&1; then break; fi
    sleep 1
done

NEW_LOCK=$(lock_state)
echo "PAGE${KEY_PAGE}_LOCK1 now: $NEW_LOCK  ($(describe_lock "$NEW_LOCK"))"
if (( (NEW_LOCK & 0x3F) != EXPECTED_LOCK_BYTE )); then
    echo "ERROR: Lock value does not match the expected 0x$(printf %02x $EXPECTED_LOCK_BYTE)."
    exit 1
fi
echo "✓ Page $KEY_PAGE locked."
echo ""
echo "Replug the device in BOOTSEL and run:  bash $0 --verify"
echo "Then boot the firmware once and confirm existing credentials still work."
