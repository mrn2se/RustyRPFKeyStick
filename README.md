# rustyRPFKey - FIDO2 Authenticator for RP2350

> **PROOF OF CONCEPT — EDUCATIONAL USE ONLY**
>
> This project is a learning and research exercise. It is **not** a certified
> FIDO2 authenticator and **must not** be relied upon for production security.
> The code is provided **as-is, with absolutely no warranty** — express or
> implied — including but not limited to fitness for a particular purpose,
> merchantability, or non-infringement. Use it at your own risk.
> See the [License](#-license) section for full terms.

A FIDO2/CTAP2 authenticator implementation in Rust for the Raspberry Pi RP2350 microcontroller.

## 🏁 Quick start

New here?  **[docs/QUICKSTART.md](./docs/QUICKSTART.md)** walks you from a
bare board to logging in on a website, without the production security
setup.  In short:

1. RP2350 board + a push button, and optionally an SSD1306 OLED on GPIO10–13.
2. `./setup_development.sh` (Rust target), install picotool.
3. Hold BOOT while plugging in USB, then
   `BUTTON_GPIO=15 BUTTON_ACTIVE=low BUTTON_GND_GPIO=none BUTTON_VCC_GPIO=none ./flash_usb.sh`
   (or `./build_uf2.sh` and copy the `.uf2` file onto the `RP2350` drive).
4. Register at <https://webauthn.io> and press the button when asked.

## 🧰 Scripts

| Script | What it does | Needs |
|--------|--------------|-------|
| `setup_development.sh` | Adds the Rust target, offers to install probe-rs, checks for picotool | rustup |
| `flash_usb.sh` | Builds the release firmware and flashes it over USB (BOOTSEL) | picotool |
| `build_uf2.sh` | Builds `dist/rusty_rpf_key_stick.uf2` for drag-and-drop flashing (unsigned) | picotool |
| `flash_debug.sh` | Builds a debug firmware, flashes it and shows the defmt log | SWD debug probe, probe-rs |
| `flash_release.sh` | Builds the release firmware, signs it if `keys/` is set up, flashes via SWD | SWD debug probe, probe-rs |
| `start_server.sh` | Serves the local WebAuthn demo page on <http://localhost:8000/fido2_demo.html> | python3 |
| `scripts/create_udev_rule.sh` | Linux: lets normal users access the key (hidraw) and the board in BOOTSEL mode | sudo |
| `scripts/gen_signing_keys.sh`, `seal_firmware.sh`, `flash_signed.sh`, `provision_otp.sh`, `lock_key_page.sh` | Secure boot and OTP lockdown — **irreversible steps**, read [docs/SECURE_BOOT.md](./docs/SECURE_BOOT.md) first | picotool |

All flash and build scripts pass extra arguments to cargo, e.g.
`./flash_usb.sh --features dev-mode`.

## ⚙️ Build options

The scripts above call cargo for you; to build by hand:

```bash
cargo build --release   # → target/thumbv8m.main-none-eabihf/release/rusty_rpf_key_stick
cargo run --release     # build, flash via SWD debug probe (probe-rs), show the log
```

Options can be combined, e.g. `BUTTON_GPIO=5 BUTTON_ACTIVE=low ./flash_usb.sh --features dev-mode`:

| Option | Effect |
|--------|--------|
| *(none)* | Standard build.  On first start it writes a random storage key permanently into the RP2350's OTP memory (rows 0x200–0x20F, and its complement in 0x220–0x22F); see [docs/SECURE_BOOT.md](./docs/SECURE_BOOT.md) for locking it.  Only this build is a candidate for a production image. |
| `--features dev-mode` | Never touches OTP; storage is RAM-only, so credentials are lost at power-off. |
| `--features automatic_user_approval` | Approves every request without a button press after 1 s.  For automated tests only. |
| `OLED=none`, `OLED_*=…` | Build without display, or display wiring; see below. |
| `BUTTON_*=…` | Button wiring, see below. |
| `USB_VID=1209 USB_PID=0009` | USB vendor/product ID (hex, no `0x`); default pid.codes 1209:0009. |

### Display wiring

The SSD1306 OLED (128×64, I²C) is optional.  If none answers at power-up, the
firmware runs without it and the LED on GPIO16 shows the state: orange means
"press the button".  The pins are configured at build time:

| Variable        | Values               | Default   |
|-----------------|----------------------|-----------|
| `OLED`          | `ssd1306` / `none`   | `ssd1306` |
| `OLED_SDA_GPIO` | 0–29, even           | `10`      |
| `OLED_SCL_GPIO` | 0–29, odd            | `11`      |
| `OLED_VCC_GPIO` | 0–29 / `none`        | `12`      |
| `OLED_GND_GPIO` | 0–29 / `none`        | `13`      |

`OLED=none` leaves the display pins alone, so the button can use them; the other
`OLED_*` variables then have no effect.  SDA and SCL must belong to the same I²C
bus: GPIO0/1, 4/5, 8/9, … are on I2C0 and 2/3, 6/7, 10/11, … on I2C1.
`OLED_VCC_GPIO` and `OLED_GND_GPIO` power the display; set them to `none` if it is
wired to 3V3 and GND.  Examples:

```bash
# No display
OLED=none cargo build --release

# Display on GPIO4 (SDA) and GPIO5 (SCL), powered from 3V3 and GND
OLED_SDA_GPIO=4 OLED_SCL_GPIO=5 OLED_VCC_GPIO=none OLED_GND_GPIO=none cargo build --release
```

### Button wiring

The user-presence button is configured at build time with environment
variables.  The defaults match a touch module on GPIO27 (GND), GPIO28 (VCC)
and GPIO29 (output, high when touched).

| Variable          | Values               | Default |
|-------------------|----------------------|---------|
| `BUTTON_GPIO`     | 0–29                 | `29`    |
| `BUTTON_ACTIVE`   | `high` / `low`       | `high`  |
| `BUTTON_PULL`     | `up` / `down` / `none` | `up`  |
| `BUTTON_GND_GPIO` | 0–29 / `none`        | `27`    |
| `BUTTON_VCC_GPIO` | 0–29 / `none`        | `28`    |

`BUTTON_GND_GPIO` and `BUTTON_VCC_GPIO` are driven low and high to power a
touch module; set them to `none` if they are not needed.  Examples:

```bash
# Push button from GPIO5 to GND
BUTTON_GPIO=5 BUTTON_ACTIVE=low BUTTON_GND_GPIO=none BUTTON_VCC_GPIO=none cargo build --release

# Push button from GPIO5 to 3V3
BUTTON_GPIO=5 BUTTON_ACTIVE=high BUTTON_PULL=down BUTTON_GND_GPIO=none BUTTON_VCC_GPIO=none cargo build --release
```

The build fails if a pin is used twice, including the display pins and the
LED (GPIO16).  The `button_active_low` feature still
works and is the same as `BUTTON_ACTIVE=low`.  Cargo rebuilds when an
`OLED*` or `BUTTON_*` variable changes.

## 🧪 Testing

```bash
# Host unit tests (storage, CBOR)
cargo test --lib --target x86_64-unknown-linux-gnu
```

On the device: register and log in with a browser
(see [docs/QUICKSTART.md](./docs/QUICKSTART.md#6-try-it)) or with any CTAP2
client such as [python-fido2](https://github.com/Yubico/python-fido2).

## 📚 Documentation

- **[docs/QUICKSTART.md](./docs/QUICKSTART.md)** - Hardware, wiring, first flash and first login
- **[docs/ARCHITECTURE.md](./docs/ARCHITECTURE.md)** - System architecture, module overview, and inter-core communication
- **[docs/PROCESS_FLOWS.md](./docs/PROCESS_FLOWS.md)** - End-to-end process flow diagrams for all CTAP2 operations
- **[docs/DUAL_CORE_SEQUENCE.md](./docs/DUAL_CORE_SEQUENCE.md)** - Sequence diagrams for Core 0 ↔ Core 1 communication
- **[docs/STORAGE_DESIGN.md](./docs/STORAGE_DESIGN.md)** - Flash storage design, dual-slot layout, and key derivation
- **[docs/SECURE_BOOT.md](./docs/SECURE_BOOT.md)** - Production lockdown: signed firmware, secure boot, OTP page lock
- **[docs/IMPLEMENTATION_SUMMARY.md](./docs/IMPLEMENTATION_SUMMARY.md)** - Overview of implemented features
- **[docs/COMPLIANCE_SUMMARY.md](./docs/COMPLIANCE_SUMMARY.md)** - Quick compliance overview and critical issues
- **[docs/WEBAUTHN_COMPLIANCE.md](./docs/WEBAUTHN_COMPLIANCE.md)** - WebAuthn Level 3 specification compliance analysis
- **[docs/FIDO2_COMPLIANCE_ANALYSIS.md](./docs/FIDO2_COMPLIANCE_ANALYSIS.md)** - CTAP2 v2.2 protocol compliance analysis
- **[FIDO2_TODO.md](./FIDO2_TODO.md)** - Prioritized TODO list

## 🚀 Features

### ✅ Implemented
- **Core CTAP2 Commands:** authenticatorMakeCredential, authenticatorGetAssertion, authenticatorGetInfo, authenticatorReset
- **CTAPHID Transport:** Full USB HID support with packet assembly
- **Cryptography:** ECDSA P-256 and Ed25519 signatures, SHA-256 hashing, AES-256-GCM encryption
- **User Presence:** Physical button confirmation
- **PIN Protocol:** PIN/UV authentication (protocol v1) with changePIN, getPinUvAuthTokenUsingPinWithPermissions, token permissions, 10-min expiry; after 3 wrong PINs in a row the key must be replugged, after 8 it must be reset
- **USB Transport:** Configurable VID/PID (default: pid.codes 0x1209:0x0009); override with `USB_VID`/`USB_PID` env vars
- **Storage:** AES-256-GCM encrypted credential storage (up to 16 credentials), flash-backed with two-slot rotation
- **TRNG:** Health tests enabled (VN/CRNGT/autocorr), ChaCha20 CSPRNG seeded from hardware
- **Multi-credential:** Full allowList/excludeList processing

### ⚠️ In Development
- Full CBOR extension support
- Resident Key (discoverable credentials)
- PIN/UV protocol version 2
- Built-in UV capability advertisement

### 🔴 Not Production-Ready
- No formally registered UUID4 AAGUID (build-time model-constant from `latest_release` git tag SHA is used; must be replaced with a registered UUID4 for FIDO certification)
- Only “none” attestation format (no attestation key or certificate)
- Secure boot is disabled by default, although the signing/provisioning scripts are present for production bring-up

**See [docs/FIDO2_COMPLIANCE_ANALYSIS.md](./docs/FIDO2_COMPLIANCE_ANALYSIS.md) for complete details.**

## 📊 Compliance Status

**Overall WebAuthn/CTAP2 Compliance: ~75-80%**

See **[docs/COMPLIANCE_SUMMARY.md](./docs/COMPLIANCE_SUMMARY.md)** for quick overview.

| Category | Status | Score | Details |
|----------|--------|-------|---------|
| Core CTAP2 Commands | ⚠️ Partial | 85% | [docs/FIDO2_COMPLIANCE_ANALYSIS.md](./docs/FIDO2_COMPLIANCE_ANALYSIS.md) |
| WebAuthn Authenticator Model | ⚠️ Partial | 70% | [docs/WEBAUTHN_COMPLIANCE.md](./docs/WEBAUTHN_COMPLIANCE.md) |
| Cryptography | ✅ Solid | 90% | Strong crypto primitives |
| Security Features | 🔴 Issues | 60% | Registered AAGUID, attestation, secure boot, and protocol v2 gaps remain |
| Privacy Features | ✅ Excellent | 90% | Good privacy posture |
| Production Ready | 🔴 No | 0% | Critical gaps must be fixed |

**Critical Issues (Production Blockers):**
1. AAGUID is build-time model-constant (from `latest_release` git tag SHA) but not a formally registered UUID4 (required for FIDO Alliance certification per WebAuthn §6.1)
2. Only “none” attestation (violates WebAuthn §6.5)
3. User verification works through PIN-backed tokens with permission scoping; built-in UV capability is not advertised and protocol v2 is still missing
4. Secure boot disabled (violates WebAuthn §13.3)
5. Extensions completely ignored (violates WebAuthn §9)

## 🔒 Security Status

**⚠️ WARNING: NOT PRODUCTION-READY**

Critical security issues that must be fixed:
1. No production AAGUID (device cannot be identified)
2. No attestation certificate chain
3. Secure boot disabled

**Use for development and testing only.**

### Boards used with earlier firmware

Earlier versions had two flaws that updating the firmware does not repair for
data that already exists:

- **Credentials:** private keys were derived from the chip ID, which is not
  secret.  They keep working; register the key again at each site to replace them.
- **OTP storage key:** if the random number generator timed out on the first boot,
  a predictable key was written to OTP.  This cannot be changed on that chip.  Use
  a new board for anything that matters.

## 🤝 Contributing

See [FIDO2_TODO.md](./FIDO2_TODO.md) for prioritized tasks.

### Quick Start for Contributors
1. Close remaining production blockers: production AAGUID, attestation, and secure-boot enablement
2. Implement remaining WebAuthn/CTAP2.1 gaps: protocol v2, extensions, resident keys, and missing flags
3. Add automated tests and publication hardening before shipping a public release

## 📄 License

Licensed under either of

- **Apache License, Version 2.0** ([LICENSE-APACHE](./LICENSE-APACHE))
- **MIT License** ([LICENSE-MIT](./LICENSE-MIT))

at your option.

The git-ignored `references/` directory contains third-party material used during
development only and is **not** part of the distributable project:

| Folder | Source | License |
|--------|--------|---------|
| `references/fido/` | Chromium Authors | BSD-style |
| `references/webauthn/` | Microsoft Corporation | MIT |

These files are excluded from published releases (see `.gitignore`).

## 🙏 Acknowledgments

Built with:
- Rust `no_std` embedded
- `rp235x-hal` / `rp-hal` embedded support crates
- `p256` for ECDSA
- `usb-device` + `usbd-hid`
- `ssd1306` OLED display driver

---

**Last Updated:** 2026-12-21  
**Target:** RP2350 (ARM Cortex-M33)  
**FIDO Specification:** CTAP2 v2.2 (PS 20250714)
