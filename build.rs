//! SPDX-License-Identifier: MIT OR Apache-2.0
//!
//! Copyright (c) 2021–2024 The rp-rs Developers
//! Copyright (c) 2021 rp-rs organization
//! Copyright (c) 2025 Raspberry Pi Ltd.
//!
//! Build script: linker memory map, AAGUID, USB IDs, display and button wiring.

use std::fs::File;
use std::io::Write;
use std::path::PathBuf;
use std::process::Command;

fn main() {
    // Put the linker script somewhere the linker can find it
    let out = PathBuf::from(std::env::var_os("OUT_DIR").unwrap());
    println!("cargo:rustc-link-search={}", out.display());

    // ---------------------------------------------------------------------------
    // AAGUID: derive from the commit SHA that the `latest_release` tag points to.
    //
    // Strategy: take the first 16 bytes of the 40-hex SHA-1 commit hash.
    // A git SHA is already a strong cryptographic hash, so no further hashing is
    // needed.  The result is stable as long as the tag is not moved.
    //
    // If the tag does not exist or git is unavailable the bytes fall back to
    // all-zeros so the build never fails.
    // ---------------------------------------------------------------------------
    let aaguid_bytes = derive_aaguid_from_tag("latest_release");
    let byte_list: String = aaguid_bytes
        .iter()
        .map(|b| format!("0x{:02X}", b))
        .collect::<Vec<_>>()
        .join(", ");
    // Write a bare array literal that ctap.rs pulls in with `include!`.
    let mut f = File::create(out.join("aaguid.rs")).unwrap();
    writeln!(f, "[{}]", byte_list).unwrap();

    // ---------------------------------------------------------------------------
    // USB VID/PID: configurable via environment variables.
    //
    // Defaults to pid.codes open-source VID 0x1209 / PID 0x0009.
    // Override at build time with USB_VID and USB_PID env vars (hex, no 0x prefix).
    // ---------------------------------------------------------------------------
    let usb_vid: u16 = std::env::var("USB_VID")
        .ok()
        .and_then(|s| u16::from_str_radix(s.trim_start_matches("0x"), 16).ok())
        .unwrap_or(0x1209);
    let usb_pid: u16 = std::env::var("USB_PID")
        .ok()
        .and_then(|s| u16::from_str_radix(s.trim_start_matches("0x"), 16).ok())
        .unwrap_or(0x0009);
    let mut f = File::create(out.join("usb_ids.rs")).unwrap();
    writeln!(f, "const USB_VID: u16 = 0x{:04X};", usb_vid).unwrap();
    writeln!(f, "const USB_PID: u16 = 0x{:04X};", usb_pid).unwrap();

    println!("cargo:rerun-if-env-changed=USB_VID");
    println!("cargo:rerun-if-env-changed=USB_PID");

    // ---------------------------------------------------------------------------
    // Display and user-presence button wiring: configurable via environment
    // variables.  See `wiring_config` for the variables and their defaults.
    // ---------------------------------------------------------------------------
    let wiring = match wiring_config() {
        Ok(cfg) => cfg,
        Err(msg) => {
            eprintln!("error: invalid wiring configuration: {msg}");
            std::process::exit(1);
        }
    };
    let mut f = File::create(out.join("wiring_config.rs")).unwrap();
    f.write_all(wiring.as_bytes()).unwrap();
    for var in WIRING_ENV_VARS {
        println!("cargo:rerun-if-env-changed={var}");
    }

    // Re-run if the tag moves
    println!("cargo:rerun-if-changed=.git/refs/tags/latest_release");
    println!("cargo:rerun-if-changed=.git/packed-refs");

    // The file `memory.x` is loaded by cortex-m-rt's `link.x` script, which
    // is what we specify in `.cargo/config.toml`.
    let memory_x = include_bytes!("rp2350.x");
    let mut f = File::create(out.join("memory.x")).unwrap();
    f.write_all(memory_x).unwrap();
    println!("cargo:rerun-if-changed=rp2350.x");

    println!("cargo:rerun-if-changed=build.rs");
}

/// Environment variables that configure the display and the button.
/// (Not `DISPLAY_*`: `DISPLAY` belongs to X11.)
const WIRING_ENV_VARS: [&str; 10] = [
    "OLED",
    "OLED_SDA_GPIO",
    "OLED_SCL_GPIO",
    "OLED_VCC_GPIO",
    "OLED_GND_GPIO",
    "BUTTON_GPIO",
    "BUTTON_ACTIVE",
    "BUTTON_PULL",
    "BUTTON_GND_GPIO",
    "BUTTON_VCC_GPIO",
];

/// The firmware always uses this GPIO.
const LED_GPIO: u8 = 16;

/// Highest GPIO number on the RP2350A (QFN-60).
const MAX_GPIO: u8 = 29;

/// Read the wiring from the environment, validate it and return the Rust
/// source for `wiring_config.rs`.
///
/// | Variable          | Values             | Default                    |
/// |-------------------|--------------------|----------------------------|
/// | `OLED`            | `ssd1306` / `none` | `ssd1306`                  |
/// | `OLED_SDA_GPIO`   | 0–29, even         | 10                         |
/// | `OLED_SCL_GPIO`   | 0–29, odd          | 11                         |
/// | `OLED_VCC_GPIO`   | 0–29 / `none`      | 12                         |
/// | `OLED_GND_GPIO`   | 0–29 / `none`      | 13                         |
/// | `BUTTON_GPIO`     | 0–29               | 29                         |
/// | `BUTTON_ACTIVE`   | `high` / `low`     | `high` (`low` with feature `button_active_low`) |
/// | `BUTTON_PULL`     | `up`/`down`/`none` | `up`                       |
/// | `BUTTON_GND_GPIO` | 0–29 / `none`      | 27                         |
/// | `BUTTON_VCC_GPIO` | 0–29 / `none`      | 28                         |
///
/// The `*_GND_GPIO` / `*_VCC_GPIO` pins are driven low / high to power the
/// display or a touch module (or to give a push button a GND next to its
/// input pin).  With `OLED=none` the other `OLED_*` variables are ignored.
fn wiring_config() -> Result<String, String> {
    fn var(name: &str) -> Option<String> {
        std::env::var(name)
            .ok()
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|s| !s.is_empty())
    }

    fn gpio(name: &str, value: &str) -> Result<u8, String> {
        let digits = value
            .strip_prefix("gpio")
            .or(value.strip_prefix("gp"))
            .unwrap_or(value);
        match digits.parse::<u8>() {
            Ok(n) if n <= MAX_GPIO => Ok(n),
            _ => Err(format!(
                "{name}={value}: expected a GPIO number 0-{MAX_GPIO}"
            )),
        }
    }

    fn optional_gpio(name: &str, default: Option<u8>) -> Result<Option<u8>, String> {
        match var(name).as_deref() {
            None => Ok(default),
            Some("none") => Ok(None),
            Some(v) => gpio(name, v).map(Some),
        }
    }

    let oled = match var("OLED").as_deref() {
        None | Some("ssd1306") => true,
        Some("none") => false,
        Some(v) => return Err(format!("OLED={v}: expected `ssd1306` or `none`")),
    };
    let (mut sda_gpio, mut scl_gpio) = (10, 11);
    let (mut oled_vcc_gpio, mut oled_gnd_gpio) = (None, None);
    if oled {
        if let Some(v) = var("OLED_SDA_GPIO") {
            sda_gpio = gpio("OLED_SDA_GPIO", &v)?;
        }
        if let Some(v) = var("OLED_SCL_GPIO") {
            scl_gpio = gpio("OLED_SCL_GPIO", &v)?;
        }
        oled_vcc_gpio = optional_gpio("OLED_VCC_GPIO", Some(12))?;
        oled_gnd_gpio = optional_gpio("OLED_GND_GPIO", Some(13))?;
    }
    // GPIO 0/1, 4/5, 8/9, ... belong to I2C0 and 2/3, 6/7, 10/11, ... to I2C1;
    // SDA is the even pin of a pair and SCL the odd one.
    let i2c_bus = |pin: u8| pin / 2 % 2;
    if sda_gpio % 2 != 0 {
        return Err(format!(
            "OLED_SDA_GPIO={sda_gpio}: I2C data needs an even GPIO"
        ));
    }
    if scl_gpio % 2 != 1 {
        return Err(format!(
            "OLED_SCL_GPIO={scl_gpio}: I2C clock needs an odd GPIO"
        ));
    }
    if i2c_bus(sda_gpio) != i2c_bus(scl_gpio) {
        return Err(format!(
            "OLED_SDA_GPIO={sda_gpio} is on I2C{} but OLED_SCL_GPIO={scl_gpio} on I2C{}; \
             use e.g. GPIO{sda_gpio} and GPIO{}",
            i2c_bus(sda_gpio),
            i2c_bus(scl_gpio),
            sda_gpio + 1,
        ));
    }

    let feature_active_low = std::env::var_os("CARGO_FEATURE_BUTTON_ACTIVE_LOW").is_some();

    let button_gpio = match var("BUTTON_GPIO") {
        None => 29,
        Some(v) => gpio("BUTTON_GPIO", &v)?,
    };
    let active_low = match var("BUTTON_ACTIVE").as_deref() {
        None => feature_active_low,
        Some("low") => true,
        Some("high") if feature_active_low => {
            return Err(
                "BUTTON_ACTIVE=high contradicts the `button_active_low` feature".to_string(),
            );
        }
        Some("high") => false,
        Some(v) => return Err(format!("BUTTON_ACTIVE={v}: expected `high` or `low`")),
    };
    let pull = match var("BUTTON_PULL").as_deref() {
        None | Some("up") => "Up",
        Some("down") => "Down",
        Some("none") => "None",
        Some(v) => return Err(format!("BUTTON_PULL={v}: expected `up`, `down` or `none`")),
    };
    let gnd_gpio = optional_gpio("BUTTON_GND_GPIO", Some(27))?;
    let vcc_gpio = optional_gpio("BUTTON_VCC_GPIO", Some(28))?;

    // Every pin may be used only once: the firmware hands these out as
    // dynamic pins, so a clash would silently reconfigure another function.
    let mut used: Vec<(u8, &str)> = vec![(LED_GPIO, "WS2812 LED")];
    for (pin, role) in [
        (oled.then_some(sda_gpio), "OLED_SDA_GPIO"),
        (oled.then_some(scl_gpio), "OLED_SCL_GPIO"),
        (oled_vcc_gpio, "OLED_VCC_GPIO"),
        (oled_gnd_gpio, "OLED_GND_GPIO"),
        (Some(button_gpio), "BUTTON_GPIO"),
        (gnd_gpio, "BUTTON_GND_GPIO"),
        (vcc_gpio, "BUTTON_VCC_GPIO"),
    ] {
        let Some(pin) = pin else { continue };
        if let Some((_, other)) = used.iter().find(|(p, _)| *p == pin) {
            return Err(format!("{role}: GPIO{pin} is already used by {other}"));
        }
        used.push((pin, role));
    }

    let opt = |p: Option<u8>| match p {
        Some(n) => format!("Some({n})"),
        None => "None".to_string(),
    };
    let bus = i2c_bus(sda_gpio);
    let (oled_vcc, oled_gnd) = (opt(oled_vcc_gpio), opt(oled_gnd_gpio));
    let (button_vcc, button_gnd) = (opt(vcc_gpio), opt(gnd_gpio));
    Ok(format!(
        "// Generated by build.rs from the OLED* and BUTTON_* environment variables.
pub const OLED_ENABLED: bool = {oled};
pub type OledI2c = hal::pac::I2C{bus};
pub type OledSda = hal::gpio::bank0::Gpio{sda_gpio};
pub type OledScl = hal::gpio::bank0::Gpio{scl_gpio};
pub const OLED_VCC_GPIO: Option<u8> = {oled_vcc};
pub const OLED_GND_GPIO: Option<u8> = {oled_gnd};

pub const BUTTON_GPIO: u8 = {button_gpio};
pub const BUTTON_ACTIVE_LOW: bool = {active_low};
pub const BUTTON_PULL: hal::gpio::DynPullType = hal::gpio::DynPullType::{pull};
pub const BUTTON_GND_GPIO: Option<u8> = {button_gnd};
pub const BUTTON_VCC_GPIO: Option<u8> = {button_vcc};

/// SDA, SCL and LED pin; the handles of all other pins are dropped.
pub fn split_pins(pins: hal::gpio::Pins) -> (DefaultPin<OledSda>, DefaultPin<OledScl>, DefaultPin<Led>) {{
    (pins.gpio{sda_gpio}, pins.gpio{scl_gpio}, pins.gpio{LED_GPIO})
}}

pub fn select_i2c(_i2c0: hal::pac::I2C0, _i2c1: hal::pac::I2C1) -> OledI2c {{
    _i2c{bus}
}}
"
    ))
}

/// Look up the commit SHA that `tag_name` points to and return the first
/// 16 bytes as an AAGUID.  Returns `[0u8; 16]` on any error.
fn derive_aaguid_from_tag(tag_name: &str) -> [u8; 16] {
    // `rev-list -n 1 <tag>` dereferences annotated tags and always returns
    // the underlying commit SHA.
    let output = Command::new("git")
        .args(["rev-list", "-n", "1", tag_name])
        .output();

    let sha = match output {
        Ok(out) if out.status.success() => String::from_utf8_lossy(&out.stdout).trim().to_string(),
        _ => {
            eprintln!("build.rs: could not resolve git tag '{tag_name}', AAGUID will be all-zeros");
            return [0u8; 16];
        }
    };

    if sha.len() < 32 {
        eprintln!("build.rs: git SHA '{sha}' is too short, AAGUID will be all-zeros");
        return [0u8; 16];
    }

    // Take the first 32 hex characters = 16 bytes.
    let mut out = [0u8; 16];
    for (i, byte) in out.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&sha[i * 2..i * 2 + 2], 16).unwrap_or(0);
    }
    out
}
