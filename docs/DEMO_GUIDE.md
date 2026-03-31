# FIDO2 Security Stick - Demo & Testing Guide

## Quick Demo

Run the Python demonstration script to see the FIDO2 stick in action:

```bash
# Install dependencies
pip install pyserial

# Run demonstration (device must be flashed and connected)
./demo_fido2.py --port /dev/ttyACM0
```

## What the Demo Does

The demonstration script simulates complete FIDO2 workflows:

1. **User Registration (MakeCredential)**
   - Registers credentials for different websites
   - Simulates challenge-response protocol
   - Shows user presence confirmation
   - Displays credential ID and public key

2. **User Authentication (GetAssertion)**
   - Retrieves stored credentials
   - Generates authentication assertions
   - Signs challenges with stored keys
   - Returns signature and counter

3. **Status Display**
   - Shows credential count on OLED display
   - Monitors device state
   - Tracks operations in real-time

## Flash and Run

### 1. Build and Flash Firmware

```bash
# Debug build (with logging)
cargo build
probe-rs run --chip RP2350 --protocol swd \
  target/thumbv8m.main-none-eabihf/debug/rusty_rpf_key_stick

# Or use the helper script
./flash_debug.sh
```

### 2. Run Demonstration

In a separate terminal:

```bash
./demo_fido2.py --port /dev/ttyACM0
```

## Expected Output

### On Device Display (SSD1306 OLED)

```
FIDO2 Stick
Not Setup
Creds: 0
```

After demonstration:
```
FIDO2 Stick
Provisioned
Creds: 3
```

### In Debug Console (probe-rs)

```
FIDO2 Security Stick - Firmware v0.1.0
Device: RP2350 - SECURE BOOT DISABLED (development mode)
Initializing FIDO2 subsystems...
PresenceManager: Initialized
  Require button: false
  Button pin: GPIO28
  Timeout: 30000ms
SecureBootManager: Initialized with secure boot DISABLED
FIDO2: Initializing authenticator
Storage: Initializing storage manager
Display initialized
System running, uptime: 10s
System running, uptime: 20s
...
```

### In Demo Script Terminal

```
============================================================
FIDO2 Security Stick - Demonstration
============================================================

Connecting to device on /dev/ttyACM0...
✓ Connected successfully

============================================================
Starting FIDO2 Demonstration Sequence
============================================================

⏳ Waiting for device initialization...

============================================================
SCENARIO 1: User Registration
============================================================
────────────────────────────────────────────────────────────
🔐 MakeCredential Operation
────────────────────────────────────────────────────────────
  Relying Party: example.com
  User ID: user_alice
  User Name: Alice Smith
  Challenge: a3f2d8e1...
  
  ⏳ Waiting for user presence...
     (In production, user would press the button on device)
  ✓ User presence confirmed
  
  🔑 Generating credential...
  ✓ Credential created
     Credential ID: c4d8a2f1...
     Public Key: 04a8f3d2e1...

────────────────────────────────────────────────────────────
📊 Device Status
────────────────────────────────────────────────────────────
  Stored Credentials: 1
  
  Credentials:
    • example.com
      User: Alice Smith
      ID: c4d8a2f1...
  
  Display Status: Showing credential count
  User Presence: Auto-confirm enabled (development mode)
  Secure Boot: DISABLED (safe for development)

...

============================================================
✅ DEMONSTRATION COMPLETE
============================================================

Summary:
  • Total credentials created: 3
  • Total assertions generated: 1
  • Device is functioning correctly

The OLED display should show:
  Line 1: FIDO2 Stick
  Line 2: Provisioned (or Not Setup)
  Line 3: Creds: 3

Next steps:
  1. Test with real FIDO2 client (e.g., web browser)
  2. Enable user presence button (set require_button = true)
  3. Implement full USB CTAPHID stack
  4. Test with multiple browsers and services
```

## Features Demonstrated

### ✅ Implemented
- FIDO2 authenticator core logic
- Credential storage (32 credentials max)
- MakeCredential operations
- GetAssertion operations
- Challenge-response protocol
- Display status on SSD1306 OLED
- User presence simulation

### 🔧 Configurable
- **User Presence Button**: Set `require_button` to `true` in [main.rs](src/main.rs#L100):
  ```rust
  let presence_config = presence::PresenceConfig {
      require_button: true,  // Change to true to require button
      button_pin: 28,        // GPIO pin (e.g., RUN button)
      timeout_ms: 30000,
  };
  ```

- **Display Updates**: Automatic every 5 seconds in main loop

### ⚠️ Development Mode Features
- User presence auto-confirmed (button disabled by default)
- Secure boot DISABLED for easy reflashing
- Debug logging via defmt to probe-rs console
- RP2040 support removed (RP2350 only)

## User Presence Configuration

### Current (Development)
```rust
let presence_config = presence::PresenceConfig {
    require_button: false,  // Auto-confirm
    button_pin: 28,
    timeout_ms: 30000,
};
```

**Behavior**: All operations automatically succeed without button press.

### Production (Button Required)
```rust
let presence_config = presence::PresenceConfig {
    require_button: true,   // Require button press
    button_pin: 28,         // RUN button on Pico 2
    timeout_ms: 30000,      // 30 second timeout
};
```

**Behavior**: User must press button on device to confirm operations.

### Other GPIO Pins
You can use any GPIO pin for the button:
- GPIO28: RUN button (default)
- GPIO0-27: Any other GPIO configured as input
- Remember to configure as pull-up input in hardware

## Testing with Real FIDO2 Clients

### Browser Testing (Future)
Once USB CTAPHID is implemented:

1. **Chrome/Edge**:
   - Navigate to WebAuthn test site
   - Register new credential
   - Test authentication

2. **Firefox**:
   - Enable security keys in settings
   - Test with demo sites

3. **Test Sites**:
   - https://webauthn.io/
   - https://webauthn.me/
   - https://demo.yubico.com/webauthn

### Linux PAM (Future)
```bash
# Configure PAM for U2F/FIDO2
sudo apt-get install libpam-u2f
pamu2fcfg > ~/.config/Yubico/u2f_keys
```

## Troubleshooting

### Device Not Found
```bash
# List available serial ports
ls /dev/ttyACM* /dev/ttyUSB*

# Check permissions
sudo usermod -a -G dialout $USER
# Then log out and back in
```

### Display Not Working
1. Check I2C connections (GPIO10=SDA, GPIO11=SCL)
2. Verify display power (GPIO12=VCC, GPIO13=GND)
3. Check I2C address (default 0x3C for SSD1306)

### Demo Script Fails
```bash
# Install dependencies
pip install pyserial

# Test serial connection
python3 -c "import serial; print(serial.__version__)"

# Run with verbose output
python3 demo_fido2.py --port /dev/ttyACM0
```

### No Debug Output
1. Ensure probe-rs is running
2. Check defmt-rtt is working
3. Verify firmware is debug build

## Next Steps

1. **Enable Button**: Change `require_button` to `true`
2. **Test Button**: Press RUN button during operations
3. **Add USB Stack**: Implement CTAPHID over USB
4. **Browser Testing**: Test with real WebAuthn sites
5. **Production Ready**: Enable secure boot when ready

## Platform Support

- **RP2350**: ✅ Fully supported (ARM Cortex-M33 and RISC-V)
- **RP2040**: ❌ Removed (focus on RP2350 features)

The firmware is optimized for RP2350 and uses its advanced features:
- Secure boot preparation (OTP configuration ready)
- Enhanced cryptographic capabilities
- Dual-core support (future enhancement)

## Security Notice

**Current State**: SECURE BOOT DISABLED
- This is intentional and safe for development
- Device can be reflashed at any time
- No risk of bricking the device
- Debug access fully available

**Before Production**:
- Test all functionality thoroughly
- Enable user presence button
- Implement full USB CTAPHID
- Add hardware RNG
- Enable credential encryption
- **Then** consider activating secure boot

---

**Remember**: This is a development platform. All security features are prepared but not activated to allow easy testing and iteration!
