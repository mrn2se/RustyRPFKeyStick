//! SPDX-License-Identifier: MIT OR Apache-2.0
//!
//! Copyright (c) 2021–2024 The rp-rs Developers
//! Copyright (c) 2021 rp-rs organization
//! Copyright (c) 2025 Raspberry Pi Ltd.
//!
//! Set up linker scripts

use std::fs::{File, read_to_string};
use std::io::Write;
use std::path::PathBuf;
use std::process::Command;

use regex::Regex;

fn main() {
    println!("cargo::rustc-check-cfg=cfg(rp2040)");
    println!("cargo::rustc-check-cfg=cfg(rp2350)");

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
    // User-presence button wiring: configurable via environment variables.
    // See `button_config` for the variables and their defaults.
    // ---------------------------------------------------------------------------
    let button = match button_config() {
        Ok(cfg) => cfg,
        Err(msg) => {
            eprintln!("error: invalid button configuration: {msg}");
            std::process::exit(1);
        }
    };
    let mut f = File::create(out.join("button_config.rs")).unwrap();
    f.write_all(button.as_bytes()).unwrap();
    for var in BUTTON_ENV_VARS {
        println!("cargo:rerun-if-env-changed={var}");
    }

    // Re-run if the tag moves
    println!("cargo:rerun-if-changed=.git/refs/tags/latest_release");
    println!("cargo:rerun-if-changed=.git/packed-refs");

    println!("cargo:rerun-if-changed=.pico-rs");
    let contents = read_to_string(".pico-rs")
        .map(|s| s.trim().to_string().to_lowercase())
        .unwrap_or_else(|e| {
            eprintln!("Failed to read file: {}", e);
            String::new()
        });

    // The file `memory.x` is loaded by cortex-m-rt's `link.x` script, which
    // is what we specify in `.cargo/config.toml` for Arm builds
    let target;
    if contents.contains("riscv") {
        target = "riscv32imac-unknown-none-elf";
    } else {
        target = "thumbv8m.main-none-eabihf";
    }
    let memory_x = include_bytes!("rp2350.x");
    let mut f = File::create(out.join("memory.x")).unwrap();
    f.write_all(memory_x).unwrap();
    println!("cargo::rustc-cfg=rp2350");
    println!("cargo:rerun-if-changed=rp2350.x");

    let re = Regex::new(r"target = .*").unwrap();
    let config_toml = include_str!(".cargo/config.toml");
    let result = re.replace(config_toml, format!("target = \"{}\"", target));
    let mut f = File::create(".cargo/config.toml").unwrap();
    f.write_all(result.as_bytes()).unwrap();

    // The file `rp2350_riscv.x` is only needed for RISC-V builds.
    // Some repository snapshots intentionally omit it because the project is
    // currently published and tested for the Arm target only.
    let rp2350_riscv_path = PathBuf::from("rp2350_riscv.x");
    if let Ok(rp2350_riscv_x) = std::fs::read(&rp2350_riscv_path) {
        let mut f = File::create(out.join("rp2350_riscv.x")).unwrap();
        f.write_all(&rp2350_riscv_x).unwrap();
    } else {
        eprintln!(
            "build.rs: optional linker script 'rp2350_riscv.x' not found; RISC-V builds are unavailable"
        );
    }
    println!("cargo:rerun-if-changed=rp2350_riscv.x");

    println!("cargo:rerun-if-changed=build.rs");
}

/// Environment variables that configure the user-presence button.
const BUTTON_ENV_VARS: [&str; 5] = [
    "BUTTON_GPIO",
    "BUTTON_ACTIVE",
    "BUTTON_PULL",
    "BUTTON_GND_GPIO",
    "BUTTON_VCC_GPIO",
];

/// GPIOs the firmware already uses (display I2C + its supply, WS2812 LED).
const RESERVED_GPIOS: [(u8, &str); 5] = [
    (10, "display SDA"),
    (11, "display SCL"),
    (12, "display VCC"),
    (13, "display GND"),
    (16, "WS2812 LED"),
];

/// Highest GPIO number on the RP2350A (QFN-60).
const MAX_GPIO: u8 = 29;

/// Read the button configuration from the environment, validate it and
/// return the Rust source for `button_config.rs`.
///
/// | Variable          | Values             | Default                    |
/// |-------------------|--------------------|----------------------------|
/// | `BUTTON_GPIO`     | 0–29               | 29                         |
/// | `BUTTON_ACTIVE`   | `high` / `low`     | `high` (`low` with feature `button_active_low`) |
/// | `BUTTON_PULL`     | `up`/`down`/`none` | `up`                       |
/// | `BUTTON_GND_GPIO` | 0–29 / `none`      | 27                         |
/// | `BUTTON_VCC_GPIO` | 0–29 / `none`      | 28                         |
///
/// `BUTTON_GND_GPIO` / `BUTTON_VCC_GPIO` are driven low / high to power a
/// touch module (or to give a push button a GND next to its input pin).
fn button_config() -> Result<String, String> {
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
    let mut used: Vec<(u8, &str)> = RESERVED_GPIOS.to_vec();
    for (pin, role) in [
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
    Ok(format!(
        "// Generated by build.rs from the BUTTON_* environment variables.\n\
         pub const BUTTON_GPIO: u8 = {button_gpio};\n\
         pub const BUTTON_ACTIVE_LOW: bool = {active_low};\n\
         pub const BUTTON_PULL: hal::gpio::DynPullType = hal::gpio::DynPullType::{pull};\n\
         pub const BUTTON_GND_GPIO: Option<u8> = {};\n\
         pub const BUTTON_VCC_GPIO: Option<u8> = {};\n",
        opt(gnd_gpio),
        opt(vcc_gpio),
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
