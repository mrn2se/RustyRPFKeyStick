# shellcheck shell=bash
# =============================================================================
# build_common.sh — shared firmware build helper for the flash scripts
# =============================================================================

# Build the firmware:  build_firmware [cargo build args…]
#
# Sets ELF to the file cargo reports, so --release, --profile, --target-dir
# and CARGO_TARGET_DIR never lead to an older ELF being flashed.
build_firmware() {
    ELF=$(cargo build --message-format=json-render-diagnostics "$@" \
        | sed -n 's/.*"executable":"\([^"]*\)".*/\1/p' | tail -1)
    if [[ ! -f "$ELF" ]]; then
        echo "ERROR: cargo did not report a firmware ELF."
        exit 1
    fi
}
