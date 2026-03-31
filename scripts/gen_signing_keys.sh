#!/usr/bin/env bash
# =============================================================================
# gen_signing_keys.sh — Generate RP2350 Secure Boot Signing Keys
# =============================================================================
#
# Run this ONCE per authenticator model / production batch.
#
# Creates:
#   keys/signing-key.pem         secp256k1 private key  (KEEP SECRET, BACK UP)
#   keys/signing-key-public.pem  corresponding public key (safe to share)
#
# ⚠️  PRIVATE KEY SECURITY WARNING ⚠️
#   • The private key is the ROOT OF TRUST for the device.
#   • Loss of the private key means you can no longer update firmware.
#   • Compromise of the private key allows unsigned firmware to run.
#   • Store it in a hardware security module (HSM) or offline encrypted storage.
#   • NEVER commit keys/ to version control (it is .gitignored).
#
# Requirements:
#   openssl ≥ 3.x   (secp256k1 support)
#
# Usage:
#   bash scripts/gen_signing_keys.sh
#   bash scripts/gen_signing_keys.sh --overwrite   # replace existing keys
# =============================================================================
set -euo pipefail

KEYS_DIR="$(dirname "$0")/../keys"
PRIVATE_KEY="$KEYS_DIR/signing-key.pem"
PUBLIC_KEY="$KEYS_DIR/signing-key-public.pem"
FINGERPRINT_FILE="$KEYS_DIR/signing-key-fingerprint.txt"

# ── parse arguments ─────────────────────────────────────────────────────────
OVERWRITE=false
for arg in "$@"; do
    case "$arg" in
        --overwrite) OVERWRITE=true ;;
        -h|--help)
            echo "Usage: $0 [--overwrite]"
            echo "  --overwrite    Replace existing keys (DESTRUCTIVE — make sure you have a backup)"
            exit 0
            ;;
        *) echo "Unknown argument: $arg"; exit 1 ;;
    esac
done

# ── verify openssl ───────────────────────────────────────────────────────────
if ! command -v openssl &>/dev/null; then
    echo "ERROR: openssl not found. Install with: apt install openssl"
    exit 1
fi
OSSL_VERSION=$(openssl version | awk '{print $2}')
echo "OpenSSL version: $OSSL_VERSION"

# ── check for existing keys ──────────────────────────────────────────────────
if [[ -f "$PRIVATE_KEY" && "$OVERWRITE" == "false" ]]; then
    echo ""
    echo "ERROR: Signing key already exists at $PRIVATE_KEY"
    echo "  To regenerate: $0 --overwrite"
    echo ""
    echo "  ⚠️  Regenerating keys means all previously signed firmware will no"
    echo "     longer match the OTP unless you re-provision the OTP (one-time"
    echo "     programmable — you cannot un-burn OTP rows)."
    exit 1
fi

if [[ "$OVERWRITE" == "true" && -f "$PRIVATE_KEY" ]]; then
    echo "⚠️  OVERWRITE requested — existing keys will be replaced."
    read -r -p "Type YES to continue: " CONFIRM
    if [[ "$CONFIRM" != "YES" ]]; then
        echo "Aborted."
        exit 0
    fi
fi

# ── create keys directory ────────────────────────────────────────────────────
mkdir -p "$KEYS_DIR"

# Restrict permissions on the keys directory immediately
chmod 700 "$KEYS_DIR"

# ── generate secp256k1 keypair ───────────────────────────────────────────────
# RP2350 secure boot uses secp256k1 (the same Koblitz curve used in Bitcoin).
# picotool seal --sign expects an EC private key in PEM format.
echo ""
echo "Generating secp256k1 signing key pair…"

openssl ecparam -name secp256k1 -genkey -noout -out "$PRIVATE_KEY"
chmod 600 "$PRIVATE_KEY"

openssl ec -in "$PRIVATE_KEY" -pubout -out "$PUBLIC_KEY" 2>/dev/null
chmod 644 "$PUBLIC_KEY"

# ── compute and display SHA-256 fingerprint ──────────────────────────────────
# The RP2350 OTP stores the SHA-256 hash of the DER-encoded secp256k1 public
# key (compressed form, 33 bytes).  picotool seal --sign writes an otp.json
# that contains the correct rows to burn.  We display the fingerprint here as
# a cross-check.
PUBLIC_KEY_DER_HEX=$(openssl ec -in "$PRIVATE_KEY" -pubout -outform DER 2>/dev/null | xxd -p | tr -d '\n')
FINGERPRINT=$(openssl ec -in "$PRIVATE_KEY" -pubout -outform DER 2>/dev/null | openssl dgst -sha256 | awk '{print $2}')

{
    echo "# RP2350 Secure Boot Signing Key Fingerprint"
    echo "# Generated: $(date -u +"%Y-%m-%dT%H:%M:%SZ")"
    echo "#"
    echo "# This is the SHA-256 of the DER-encoded public key."
    echo "# Keep for cross-checking against what picotool seal writes to otp.json."
    echo ""
    echo "public_key_sha256=$FINGERPRINT"
    echo "public_key_der_hex=$PUBLIC_KEY_DER_HEX"
} > "$FINGERPRINT_FILE"
chmod 644 "$FINGERPRINT_FILE"

# ── summary ──────────────────────────────────────────────────────────────────
echo ""
echo "╔══════════════════════════════════════════════════════════════════════╗"
echo "║              Signing Keys Generated Successfully                    ║"
echo "╠══════════════════════════════════════════════════════════════════════╣"
echo "║  Private key : keys/signing-key.pem          (SECRET — never share) ║"
echo "║  Public key  : keys/signing-key-public.pem   (safe to share)        ║"
echo "║  Fingerprint : keys/signing-key-fingerprint.txt                     ║"
echo "╠══════════════════════════════════════════════════════════════════════╣"
echo "║  Public key SHA-256 fingerprint:                                    ║"
printf  "║  %-68s║\n" "$FINGERPRINT"
echo "╠══════════════════════════════════════════════════════════════════════╣"
echo "║  NEXT STEPS                                                         ║"
echo "║  1. Seal a release ELF: bash scripts/seal_firmware.sh              ║"
echo "║  2. Provision OTP once: bash scripts/provision_otp.sh              ║"
echo "║     (⚠️  OTP programming is IRREVERSIBLE)                           ║"
echo "╚══════════════════════════════════════════════════════════════════════╝"
echo ""
echo "⚠️  BACK UP keys/signing-key.pem NOW to an encrypted offline location."
echo "   Without this key you cannot update firmware on OTP-provisioned devices."
