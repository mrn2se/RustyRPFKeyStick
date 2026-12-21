#!/usr/bin/env bash
# =============================================================================
# create_udev_rule.sh — Let normal users talk to the key and to picotool (Linux)
# =============================================================================
#
# Writes /etc/udev/rules.d/70-own_pico_key.rules (needs sudo) with
#   - a hidraw rule for the security key, so browsers and tools can use it
#     without root (VID:PID from USB_VID/USB_PID, the last build, or the
#     default 1209:0009), and
#   - a rule for the RP2350 in BOOTSEL mode (2e8a:000f), so picotool can
#     flash it without root.
# =============================================================================
set -e

# --- settings ---
RULE_FILE="/etc/udev/rules.d/70-own_pico_key.rules"
# -----------------------------------

# store current directory
pushd . >/dev/null

# on exit restore original directory
cleanup() {
    popd >/dev/null
}
trap cleanup EXIT   

# check if running in the scripts directlory
if [ "$(basename "$PWD")" == "scripts" ]; then
    # go to parent directory (project root)
    cd ..
fi

# check if the current directory is the project root (where Cargo.toml is)

if [ ! -f "Cargo.toml" ]; then
    echo "Error: Please run this script from the project root (where Cargo.toml is located)."
    exit 1
fi

normalize_hex() {
    local v=$1
    v=${v#0x}
    v=${v#0X}
    v=$(echo "$v" | tr '[:upper:]' '[:lower:]')
    v=$(echo "$v" | sed 's/^0*//')
    [ -z "$v" ] && v=0
    printf "%04s" "$v" | tr ' ' 0
}

vid=""
pid=""

# 1) Explicit build override
if [ -n "$USB_VID" ] && [ -n "$USB_PID" ]; then
    vid=$(normalize_hex "$USB_VID")
    pid=$(normalize_hex "$USB_PID")
else
    # 2) Newest build output from build.rs (if build has run)
    out_usb=$(find target -path "target/*/build/*/out/usb_ids.rs" -type f -printf '%T@ %p\n' 2>/dev/null \
        | sort -rn | head -n1 | cut -d' ' -f2-)
    if [ -n "$out_usb" ]; then
        vid_raw=$(grep -E '^const USB_VID' "$out_usb" | head -n1 | sed -nE 's/^.*= 0x([0-9A-Fa-f]+);.*$/\1/p')
        pid_raw=$(grep -E '^const USB_PID' "$out_usb" | head -n1 | sed -nE 's/^.*= 0x([0-9A-Fa-f]+);.*$/\1/p')
        if [ -n "$vid_raw" ] && [ -n "$pid_raw" ]; then
            vid=$(normalize_hex "$vid_raw")
            pid=$(normalize_hex "$pid_raw")
        fi
    fi   
fi

# 3) Final fallback to pid.codes defaults
if [ -z "$vid" ] || [ -z "$pid" ]; then
    vid="1209"
    pid="0009"
fi

echo "Using VID:PID = $vid:$pid"
echo "Creating udev rule at $RULE_FILE"

sudo sh -c "cat > '$RULE_FILE' <<EOF
ACTION!=\"add|change\", GOTO=\"fido_end\"
# Own Pico Key by pid.codes
KERNEL==\"hidraw*\", SUBSYSTEM==\"hidraw\", ATTRS{idVendor}==\"$vid\", ATTRS{idProduct}==\"$pid\", TAG+=\"uaccess\", GROUP=\"plugdev\", MODE=\"0660\"
# RP2350 in BOOTSEL mode, for picotool
SUBSYSTEM==\"usb\", ATTRS{idVendor}==\"2e8a\", ATTRS{idProduct}==\"000f\", TAG+=\"uaccess\", GROUP=\"plugdev\", MODE=\"0660\"
LABEL=\"fido_end\"
EOF"

# Reload rules and retrigger udev (no reboot needed)
sudo udevadm control --reload-rules && sudo udevadm trigger 

echo "Wrote $RULE_FILE for VID:PID $vid:$pid"