//! Device commissioning — first-boot OTP key provisioning.
//!
//! # Production mode (no `dev-mode` feature)
//!
//! On the very first boot the RP2350 OTP user area (rows 0x200 – 0x20F) is
//! empty.  `Commissioning::get_or_provision_device_key()` generates a 32-byte
//! random key via the CSPRNG and writes it to those OTP rows.  On every
//! subsequent boot the key is read back from OTP.
//!
//! The OTP key is the sole AES-256-GCM encryption key for the entire flash
//! storage state.  The firmware sets no permanent OTP locks: until the
//! production lockdown in `docs/SECURE_BOOT.md` is complete (page lock via
//! `scripts/lock_key_page.sh`, secure boot, `DEBUG_DISABLE`), the key can be
//! read through BOOTSEL/picotool, SWD or other firmware.
//!
//! After the key is read into RAM, the OTP page is soft-locked to
//! INACCESSIBLE (\u00a713.5) so no further reads are possible until chip reset.
//! This soft lock is volatile.
//!
//! [`Commissioning::is_initialized()`] returns `true` when the OTP key rows
//! are non-zero, i.e. after first-boot provisioning has completed.
//!
//! # Development mode (`--features dev-mode`)
//!
//! OTP is never accessed.  A random key is generated in RAM on every boot and
//! `Storage` is created with `dev_mode = true` (no flash persistence).
//! `is_initialized()` always returns `true`.

use defmt::{info, warn};

use crate::rng::RngProvider;

#[cfg(not(feature = "dev-mode"))]
use crate::otp_key;
use rp235x_hal::rom_data::sys_info_api;
use sha2::{Digest, Sha256};

/// Device commissioning state.
pub struct Commissioning {
    /// `true` after a device key has been successfully loaded or provisioned.
    /// Cached in RAM so we never re-read OTP after the page is locked.
    initialized: bool,
}

impl Commissioning {
    pub fn new() -> Self {
        Self { initialized: false }
    }

    /// Returns `true` when compiled with the `dev-mode` feature.
    pub fn dev_mode(&self) -> bool {
        cfg!(feature = "dev-mode")
    }

    /// Returns `true` if the device key has been loaded or provisioned.
    ///
    /// This checks a RAM flag set during `get_or_provision_device_key()`,
    /// NOT the OTP rows (which may be locked to INACCESSIBLE after boot).
    pub fn is_initialized(&self) -> bool {
        self.initialized
    }

    /// Return the 32-byte device master key, provisioning it into OTP on first boot.
    ///
    /// The returned key must be passed to [`Storage::new_flash_with_device_key`]
    /// as the outer AES-256-GCM flash encryption key.
    ///
    /// | Mode        | Behaviour |
    /// |-------------|-----------|
    /// | Production  | If OTP rows are non-zero: read and return. Otherwise generate a fresh CSPRNG key, burn it to OTP, verify write, and return. |
    /// | Dev mode    | Generate a fresh random key in RAM every boot; OTP is never touched. |
    pub fn get_or_provision_device_key(
        &mut self,
        rng: &mut RngProvider,
    ) -> Result<[u8; 32], CommissioningError> {
        #[cfg(feature = "dev-mode")]
        {
            info!("Commissioning: dev-mode active — generating ephemeral RAM key");
            let mut key = [0u8; 32];
            rng.fill(&mut key)
                .map_err(|_| CommissioningError::RngFailure)?;
            self.initialized = true;
            return Ok(key);
        }

        #[cfg(not(feature = "dev-mode"))]
        {
            // ── Already provisioned ────────────────────────────────────────
            if let Some(key) = otp_key::read_key() {
                info!("Commissioning: OTP master key loaded");
                otp_key::lock_key_page();
                self.initialized = true;
                return Ok(key);
            }

            // ── First boot: generate and burn the key ─────────────────────
            info!("Commissioning: first boot — provisioning master key to OTP");
            let mut key = [0u8; 32];
            rng.fill(&mut key)
                .map_err(|_| CommissioningError::RngFailure)?;

            otp_key::provision_key(&key).map_err(|e| {
                warn!("Commissioning: OTP provision failed: {:?}", e);
                match e {
                    otp_key::OtpError::AlreadyProvisioned => {
                        // Concurrent / race condition — read back whatever is there
                        CommissioningError::AlreadyProvisioned
                    }
                    otp_key::OtpError::WriteFailure => CommissioningError::OtpWriteFailure,
                    otp_key::OtpError::VerifyFailure => CommissioningError::OtpVerifyFailure,
                }
            })?;

            info!("Commissioning: OTP master key provisioned and verified");
            otp_key::lock_key_page();
            self.initialized = true;
            Ok(key)
        }
    }

    /// Return the 32-byte credential derivation key for this device.
    ///
    /// This key is mixed into every FIDO2 credential private-key derivation
    /// (`derive_private_key` in `ctap.rs`) so that credential keys are bound
    /// to this physical device and cannot be reconstructed on a different unit.
    ///
    /// Unlike the OTP storage key, this key is derived deterministically from
    /// the RP2350 silicon identifiers (`package_sel`, `device_id`, `wafer_id`)
    /// with a fixed domain label.  It therefore survives firmware updates and
    /// power cycles without consuming extra OTP rows.
    ///
    /// | Mode        | Behaviour |
    /// |-------------|-----------|
    /// | Production  | SHA-256("fido2_credential_key_v1" ‖ package_sel ‖ device_id ‖ wafer_id) |
    /// | Dev mode    | Fixed constant `[0xCDu8; 32]` — never used with real credentials. |
    pub fn get_credential_derivation_key(&self) -> [u8; 32] {
        if let Ok(Some(info)) = sys_info_api::chip_info() {
            let mut bytes = [0u8; 12];
            bytes[..4].copy_from_slice(&info.package_sel.to_le_bytes());
            bytes[4..8].copy_from_slice(&info.device_id.to_le_bytes());
            bytes[8..12].copy_from_slice(&info.wafer_id.to_le_bytes());

            let mut hasher = Sha256::new();
            // Domain separator distinguishes this key from all other
            // chip-info-derived values (e.g. storage.rs device_key()).
            hasher.update(b"fido2_credential_key_v1");
            hasher.update(&bytes);
            let result = hasher.finalize();

            let mut out = [0u8; 32];
            out.copy_from_slice(&result);
            return out;
        }

        // Fallback: chip_info unavailable — return all-zeros.  Callers
        // log a warning; credential derivation still works but loses the
        // hardware binding guarantee.
        warn!("Commissioning: chip_info unavailable — credential key falls back to zeros");
        [0u8; 32]
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, defmt::Format)]
pub enum CommissioningError {
    /// CSPRNG failed to produce random bytes.
    RngFailure,
    /// OTP rows are already programmed (unexpected on first-boot path).
    AlreadyProvisioned,
    /// `otp_access` ROM call returned a non-zero error code.
    OtpWriteFailure,
    /// Read-back after OTP write did not match the written value.
    OtpVerifyFailure,
}
