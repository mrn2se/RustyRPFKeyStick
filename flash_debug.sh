#!/bin/bash
# Flash and run the FIDO2 firmware in debug mode

BINARY_PATH="./target/thumbv8m.main-none-eabihf/debug/rusty_rpf_key_stick"

echo "========================================"
echo "FIDO2 Security Stick - Flash & Debug"
echo "========================================"
echo ""
echo "Building firmware..."
USB_PID=0002 cargo build --target thumbv8m.main-none-eabihf 

if [ $? -ne 0 ]; then
    echo "Build failed!"
    exit 1
fi

echo ""
echo "Flashing to RP2350..."
echo "Binary: $BINARY_PATH"
echo ""
echo "Press Ctrl-C to stop debugging"
echo ""

probe-rs run --chip RP2350 --protocol swd "$BINARY_PATH"
