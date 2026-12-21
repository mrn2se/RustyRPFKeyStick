# shellcheck shell=bash
# =============================================================================
# picotool_common.sh — shared picotool helpers for the provisioning scripts
# =============================================================================
#
# Sourced by every script that uses picotool.  Sets PICOTOOL, or exits if there
# is no picotool 2.x.
#
# OTP writes are irreversible, so every picotool call that talks to a device
# targets exactly one RP2350 in BOOTSEL mode (USB 2e8a:000f) by bus and
# address.  Without this, picotool picks a device on its own and fails or
# misbehaves when other Raspberry Pi devices (another Pico, a debug probe
# with a reset interface, an RP2040 in BOOTSEL) are on USB.
#
# On Linux the device is found through sysfs.  Elsewhere, or to override the
# choice, set PICOTOOL_BUS and PICOTOOL_ADDRESS (see `lsusb`).
# =============================================================================

RP2350_BOOTSEL_VID=2e8a
RP2350_BOOTSEL_PID=000f

# Succeed if $1 is a picotool that knows the RP2350 (version 2 or later).
picotool_is_v2() {
    local major
    major=$("$1" version 2>/dev/null | sed -n 's/^picotool v\([0-9]*\)\..*/\1/p' | head -1) || true
    [[ -n "$major" ]] && (( major >= 2 ))
}

# Print the path of the first usable picotool: PATH, then the Pico VS Code
# extension (newest first), then a build in ~/pico/picotool.
find_picotool() {
    local candidate
    while IFS= read -r candidate; do
        if [[ -n "$candidate" ]] && picotool_is_v2 "$candidate"; then
            echo "$candidate"
            return
        fi
    done < <(
        command -v picotool || true
        find "$HOME/.pico-sdk/picotool" -name picotool -type f 2>/dev/null | sort -rV
        echo "$HOME/pico/picotool/build/picotool"
    )
}

if [[ -n "${PICOTOOL:-}" ]]; then
    if ! picotool_is_v2 "$PICOTOOL"; then
        echo "ERROR: PICOTOOL=$PICOTOOL is not a working picotool 2.x."
        exit 1
    fi
else
    PICOTOOL=$(find_picotool)
fi
if [[ -z "$PICOTOOL" ]]; then
    echo "ERROR: picotool 2.x not found (older versions do not support the RP2350)."
    echo "       Install it from https://github.com/raspberrypi/picotool (or your"
    echo "       distribution's package), or with the Raspberry Pi Pico VS Code"
    echo "       extension, or set PICOTOOL to its path."
    exit 1
fi

# Device-selection arguments for picotool, set by select_rp2350.
PT_DEV=()

# Find the RP2350 in BOOTSEL mode and fill PT_DEV.
# Returns 1 if none is found, 2 (with a message on stderr) if several are.
select_rp2350() {
    PT_DEV=()
    if [[ -n "${PICOTOOL_BUS:-}" || -n "${PICOTOOL_ADDRESS:-}" ]]; then
        if [[ -z "${PICOTOOL_BUS:-}" || -z "${PICOTOOL_ADDRESS:-}" ]]; then
            echo "ERROR: set both PICOTOOL_BUS and PICOTOOL_ADDRESS." >&2
            return 2
        fi
        PT_DEV=(--bus "$PICOTOOL_BUS" --address "$PICOTOOL_ADDRESS")
        return 0
    fi

    if [[ ! -d /sys/bus/usb/devices ]]; then
        # No sysfs (e.g. macOS): leave the choice to picotool, which refuses
        # to act when several devices match.
        return 0
    fi

    local found=() d
    for d in /sys/bus/usb/devices/*; do
        [[ -f "$d/idVendor" && -f "$d/idProduct" ]] || continue
        [[ "$(<"$d/idVendor")" == "$RP2350_BOOTSEL_VID" ]] || continue
        [[ "$(<"$d/idProduct")" == "$RP2350_BOOTSEL_PID" ]] || continue
        found+=("$(<"$d/busnum") $(<"$d/devnum") ${d##*/}")
    done

    if (( ${#found[@]} == 0 )); then
        return 1
    fi
    if (( ${#found[@]} > 1 )); then
        echo "ERROR: ${#found[@]} RP2350 devices in BOOTSEL mode found:" >&2
        printf '         bus %s address %s (port %s)\n' ${found[*]} >&2
        echo "       Unplug the others, or set PICOTOOL_BUS and PICOTOOL_ADDRESS." >&2
        return 2
    fi

    local bus addr
    read -r bus addr _ <<< "${found[0]}"
    PT_DEV=(--bus "$bus" --address "$addr")
}

# Run picotool against the selected device:  pt <command…> [args…]
# `otp get` takes selectors after the device selection; every other command
# takes the device selection last.
# The ${PT_DEV[@]+…} form is for bash before 4.4 (macOS), where expanding an
# empty array is an error under `set -u`.
pt() {
    if [[ "${1:-}" == "otp" && "${2:-}" == "get" ]]; then
        "$PICOTOOL" otp get ${PT_DEV[@]+"${PT_DEV[@]}"} "${@:3}"
    else
        "$PICOTOOL" "$@" ${PT_DEV[@]+"${PT_DEV[@]}"}
    fi
}

# Exit unless exactly one RP2350 in BOOTSEL mode is reachable.
require_bootsel() {
    local rc=0 out
    select_rp2350 || rc=$?
    if (( rc == 2 )); then
        exit 1
    fi
    if (( rc != 0 )); then
        echo "ERROR: No RP2350 in BOOTSEL mode found."
        echo "       Hold BOOTSEL, plug in USB, release BOOTSEL, then retry."
        exit 1
    fi
    if ! out=$(pt info 2>&1); then
        echo "ERROR: picotool cannot access an RP2350 in BOOTSEL mode:"
        printf '%s\n' "$out" | sed 's/^/         /'
        echo "       Hold BOOTSEL, plug in USB, release BOOTSEL, then retry."
        echo "       On Linux, picotool may also need a udev rule for 2e8a:000f"
        echo "       (see docs/QUICKSTART.md, Troubleshooting)."
        exit 1
    fi
    if (( ${#PT_DEV[@]} )); then
        echo "Target: RP2350 BOOTSEL device ${PT_DEV[*]}"
    fi
}
