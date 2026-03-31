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
