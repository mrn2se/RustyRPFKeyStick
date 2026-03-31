#!/usr/bin/env bash
# =============================================================================
# seal_firmware.sh — Hash + Sign a built RP2350 ELF with picotool seal
# =============================================================================
#
# Adds a Metadata/Signature block to the firmware ELF so the RP2350 boot ROM
# can verify it before execution.  Must be run AFTER `cargo build --release`.
#
# Inputs:
#   keys/signing-key.pem                              private key (from gen_signing_keys.sh)
#   target/thumbv8m.main-none-eabihf/release/rusty_rpf_key_stick   unsigned ELF
#
# Outputs:
#   dist/rusty_rpf_key_stick-signed.elf     signed + hashed ELF  (flash this)
#   dist/otp.json                   OTP rows for first-time provisioning
#                                   (also fed into provision_otp.sh)
#
# Usage:
#   bash scripts/seal_firmware.sh [--profile debug|release]
# =============================================================================
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "$0")/.." && pwd)"
KEYS_DIR="$REPO_ROOT/keys"
DIST_DIR="$REPO_ROOT/dist"

# ── locate picotool ──────────────────────────────────────────────────────────
find_picotool() {
    # 1. PATH
    if command -v picotool &>/dev/null; then
        command -v picotool
        return
    fi
    # 2. VS Code Raspberry Pi Pico extension install location
    local PICO_SDK_PICOTOOL="$HOME/.pico-sdk/picotool"
    if [[ -d "$PICO_SDK_PICOTOOL" ]]; then
        # newest version first
        local PT
        PT=$(find "$PICO_SDK_PICOTOOL" -name "picotool" -type f | sort -rV | head -1)
        if [[ -n "$PT" ]]; then
            echo "$PT"
            return
        fi
    fi
    # 3. Pico SDK cmake build
    local PICO_SDK_CMAKE="$HOME/pico/picotool/build/picotool"
    if [[ -x "$PICO_SDK_CMAKE" ]]; then
        echo "$PICO_SDK_CMAKE"
        return
    fi
    echo ""
}

PICOTOOL=$(find_picotool)
if [[ -z "$PICOTOOL" ]]; then
    echo "ERROR: picotool not found."
    echo "       Install with the Raspberry Pi Pico VS Code extension, or build from source:"
    echo "       https://github.com/raspberrypi/picotool"
    exit 1
fi
echo "Using picotool: $PICOTOOL"
"$PICOTOOL" version 2>&1 | head -1

# ── parse arguments ──────────────────────────────────────────────────────────
PROFILE="release"
for arg in "$@"; do
    case "$arg" in
        --profile) ;;
        debug|release) PROFILE="$arg" ;;
        -h|--help)
            echo "Usage: $0 [--profile debug|release]"
            exit 0
            ;;
        *) echo "Unknown argument: $arg"; exit 1 ;;
    esac
done

ELF_IN="$REPO_ROOT/target/thumbv8m.main-none-eabihf/$PROFILE/rusty_rpf_key_stick"
ELF_SIGNED="$DIST_DIR/rusty_rpf_key_stick-signed.elf"
OTP_JSON="$DIST_DIR/otp.json"
PRIVATE_KEY="$KEYS_DIR/signing-key.pem"

# ── pre-flight checks ────────────────────────────────────────────────────────
if [[ ! -f "$PRIVATE_KEY" ]]; then
    echo "ERROR: Signing key not found at $PRIVATE_KEY"
    echo "       Run:  bash scripts/gen_signing_keys.sh"
    exit 1
fi

if [[ ! -f "$ELF_IN" ]]; then
    echo "ERROR: Built ELF not found at $ELF_IN"
    echo "       Run:  cargo build --release --target thumbv8m.main-none-eabihf"
    exit 1
fi

# ── create output directory ──────────────────────────────────────────────────
mkdir -p "$DIST_DIR"

# ── seal the firmware ────────────────────────────────────────────────────────
# picotool seal --hash --sign:
#   --hash  : appends a SHA-256 hash block (boot ROM verifies integrity)
#   --sign  : appends a secp256k1 ECDSA signature block (boot ROM verifies authenticity)
#
# The <otp> argument tells picotool to write (or update) a JSON file that
# contains the OTP rows needed to store the public key hash on the device.
# That JSON is consumed by provision_otp.sh for first-time device setup.

echo ""
echo "Sealing firmware (profile=$PROFILE)…"
echo "  Input : $ELF_IN"
echo "  Output: $ELF_SIGNED"
echo "  OTP   : $OTP_JSON"
echo ""

"$PICOTOOL" seal \
    --hash \
    --sign \
    "$ELF_IN" \
    "$ELF_SIGNED" \
    "$PRIVATE_KEY" \
    "$OTP_JSON"

# ── verify the sealed image ──────────────────────────────────────────────────
echo ""
echo "Verifying sealed image…"
"$PICOTOOL" info "$ELF_SIGNED" 2>&1 || true

# ── compute checksums ────────────────────────────────────────────────────────
echo ""
echo "Computing checksums…"
SHA256_SIGNED=$(sha256sum "$ELF_SIGNED" | awk '{print $1}')
echo "  $SHA256_SIGNED  $ELF_SIGNED"
echo "$SHA256_SIGNED  rusty_rpf_key_stick-signed.elf" > "$DIST_DIR/rusty_rpf_key_stick-signed.elf.sha256"

# ── summary ──────────────────────────────────────────────────────────────────
echo ""
echo "╔══════════════════════════════════════════════════════════════════════╗"
echo "║              Firmware Sealed Successfully                           ║"
echo "╠══════════════════════════════════════════════════════════════════════╣"
echo "║  Signed ELF : dist/rusty_rpf_key_stick-signed.elf                          ║"
echo "║  OTP JSON   : dist/otp.json                                        ║"
echo "╠══════════════════════════════════════════════════════════════════════╣"
echo "║  NEXT STEPS                                                         ║"
echo "║  First device setup (IRREVERSIBLE):                                 ║"
echo "║    bash scripts/provision_otp.sh                                   ║"
echo "║                                                                     ║"
echo "║  Flash signed firmware (after OTP provisioned):                    ║"
echo "║    bash scripts/flash_signed.sh                                    ║"
echo "║   —or—                                                             ║"
echo "║    bash flash_release.sh                                           ║"
echo "╚══════════════════════════════════════════════════════════════════════╝"
