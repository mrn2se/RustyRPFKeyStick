//! Flash-backed credential storage.
//!
//! Storage uses a dual-slot approach for power failure safety:
//! - Two flash slots are used alternately
//! - Each write increments persist_counter
//! - On boot, the slot with highest persist_counter is loaded
//! - This ensures we always have at least one valid copy
//!
//! Encryption:
//! - All data is encrypted with AES-256-GCM using the OTP-backed `device_key`
//! - The outer flash state (all credentials + metadata) is encrypted with `device_key`
//! - Each credential is also individually encrypted with `device_key` and its own random nonce
//! - A single key is sufficient because `device_key` is a truly random 256-bit value from OTP
//!
//! Flash operations run from RAM to avoid XIP conflicts during flash writes.

use aes_gcm::aead::{AeadInOut, KeyInit};
use aes_gcm::{Aes256Gcm, Nonce};
use core::option::Option::{self, None, Some};
use core::result::Result::{self, Err, Ok};
use defmt::info;
use heapless::Vec;

use sha2::{Digest, Sha256};

use fugit::{MicrosDurationU64, TimerInstantU64};
/// 1 MHz timer instant — the same underlying type as `rp235x_hal::timer::Instant`.
type Instant = TimerInstantU64<1_000_000>;

use crate::rng::RngProvider;
#[cfg(not(test))]
use rp235x_hal::rom_data;
#[cfg(not(test))]
use rp235x_hal::rom_data::sys_info_api;

const MAX_CREDENTIALS: usize = 16;
const CREDENTIAL_PLAINTEXT_SIZE: usize = 104;
const CREDENTIAL_NONCE_SIZE: usize = 12;
const CREDENTIAL_TAG_SIZE: usize = 16;
const CREDENTIAL_STORAGE_SIZE: usize =
    CREDENTIAL_NONCE_SIZE + CREDENTIAL_PLAINTEXT_SIZE + CREDENTIAL_TAG_SIZE;

const FLASH_BASE: u32 = 0x1000_0000;
const FLASH_STORAGE_SIZE: usize = 32 * 1024;
const FLASH_SLOT_COUNT: usize = 2;
const FLASH_SLOT_SIZE: usize = FLASH_STORAGE_SIZE / FLASH_SLOT_COUNT;
const FLASH_PAGE_SIZE: usize = 256;
const FLASH_SECTOR_SIZE: usize = 4096;
const FLASH_STORAGE_MAGIC: u32 = 0x4649_444F; // "FIDO"
const FLASH_STORAGE_VERSION: u8 = 3; // v3: single-key design (encryption_key removed)

const FLASH_STATE_PLAINTEXT_SIZE: usize =
    4 + 4 + 1 + 16 + 1 + 1 + (MAX_CREDENTIALS * CREDENTIAL_STORAGE_SIZE);

// Make FLASH_STATE_SIZE public for multicore.rs shared buffer
pub const FLASH_STATE_SIZE: usize =
    4 + 1 + 3 + CREDENTIAL_NONCE_SIZE + FLASH_STATE_PLAINTEXT_SIZE + CREDENTIAL_TAG_SIZE;

#[repr(C, packed)]
#[derive(Clone, Copy, PartialEq, Eq)]
struct CredentialSlot {
    nonce: [u8; CREDENTIAL_NONCE_SIZE],
    ciphertext: [u8; CREDENTIAL_PLAINTEXT_SIZE],
    tag: [u8; CREDENTIAL_TAG_SIZE],
}

#[repr(C, packed)]
#[derive(Clone, Copy)]
struct FlashHeader {
    magic: u32,
    version: u8,
    reserved: [u8; 3],
    nonce: [u8; CREDENTIAL_NONCE_SIZE],
}

#[repr(C, packed)]
#[derive(Clone, Copy)]
struct FlashPlaintext {
    sign_count: u32,
    persist_counter: u32,
    pin_present: u8,
    pin_hash: [u8; 16],
    pin_retries: u8,
    credential_count: u8,
    credentials: [CredentialSlot; MAX_CREDENTIALS],
}

const _: [(); FLASH_STATE_PLAINTEXT_SIZE] = [(); core::mem::size_of::<FlashPlaintext>()];
const _: [(); 4 + 1 + 3 + CREDENTIAL_NONCE_SIZE] = [(); core::mem::size_of::<FlashHeader>()];

pub struct Storage {
    credential_count: u8,
    dev_mode: bool,
    /// The single AES-256-GCM key used for all encryption in this storage
    /// instance.  In production it comes from OTP (provisioned on first boot by
    /// `Commissioning`); in dev-mode it is an ephemeral RAM key.  It is never
    /// written to flash — it IS the key that protects the flash.
    device_key: [u8; 32],
    /// Dedicated key for FIDO2 credential private-key derivation (`derive_private_key`).
    /// Separate from `device_key` to enforce key-separation between flash encryption
    /// and credential key material.  Sourced from
    /// `Commissioning::get_credential_derivation_key()` and stored here for
    /// convenience (Storage is already passed to every CTAP operation).
    /// Never persisted to flash.
    credential_key: [u8; 32],
    credentials: Vec<CredentialSlot, MAX_CREDENTIALS>,
    sign_count: u32,
    pin_hash: Option<[u8; 16]>,
    pin_retries: u8,
    pin_token: [u8; 32],
    /// Whether the current pin_token is valid and may be used for authentication.
    /// RAM-only (never persisted). Set to `true` by a successful getPinToken and
    /// cleared by wrong-PIN entries or explicit invalidation.
    pin_token_valid: bool,
    /// Timer instant when the current token was issued.
    /// Used to enforce the 10-minute token expiry. `None` means no expiry applies
    /// (e.g. token set by setPIN before any time-stamped getPinToken is called).
    /// RAM-only — never persisted.
    token_issued_at: Option<Instant>,
    /// Bitfield of permissions granted to the current pinUvAuthToken.
    /// RAM-only — never persisted. See CTAP2.2 §6.5.5.7.
    /// Bits: 0x01=mc, 0x02=ga, 0x04=cm, 0x08=be, 0x10=lbw, 0x20=acfg
    token_permissions: u8,
    /// RP ID associated with the current pinUvAuthToken permissions.
    /// RAM-only — never persisted.
    token_permissions_rp_id: Option<[u8; 32]>,
    ka_privkey: Option<[u8; 32]>,
    dirty: bool,
    persist_counter: u32,
}

impl Storage {
    /// Development mode: store key material in RAM (not persistent).
    #[allow(dead_code)]
    pub fn new_dev() -> Self {
        Self::new_empty(true, [0x42; 32])
    }

    /// Create a storage instance using an explicitly-provided OTP device key.
    ///
    /// This is the primary constructor in production.  `dev_key` is the 32-byte
    /// key read from (or just written to) OTP by `Commissioning`.  It is used
    /// as the outer AES-256-GCM key for the flash state.
    ///
    /// - `is_dev_mode = true`: disables flash persistence (dev-mode only).
    /// - `is_dev_mode = false`: tries to load existing flash state; if not
    ///   found writes a fresh state to flash.
    pub fn new_flash_with_device_key(
        dev_key: [u8; 32],
        credential_key: [u8; 32],
        is_dev_mode: bool,
        _rng: &mut RngProvider,
    ) -> (Self, bool) {
        if !is_dev_mode {
            if let Some(storage) = Self::load_from_flash_with_key(&dev_key, credential_key) {
                return (storage, true);
            }
        }
        // Dev mode OR no valid flash found: start fresh with the OTP key directly.
        // Mark dirty so the inter-core flush mechanism writes flash via Core 0.
        // Do NOT call persist() here — this runs on Core 1 where direct flash
        // writes would disable XIP while Core 0 is executing from flash.
        let mut storage = Self::new_empty_with_device_key(is_dev_mode, dev_key, credential_key);
        storage.dirty = true;
        (storage, false)
    }

    pub fn new_flash_with_status(rng: &mut RngProvider) -> (Self, bool) {
        if let Some(storage) = Self::load_from_flash() {
            return (storage, true);
        }

        let mut key = [0u8; 32];
        let _ = rng.fill(&mut key);
        if device_key().is_none() {
            return (Self::new_empty(true, key), false);
        }
        let storage = Self::new_empty(false, key);
        let mut storage = storage;
        let _ = storage.persist();
        (storage, false)
    }

    #[allow(dead_code)]
    pub fn new_flash(rng: &mut RngProvider) -> Self {
        Self::new_flash_with_status(rng).0
    }

    /// Internal constructor.  `device_key` is the sole key used for all
    /// encryption (flash state + individual credentials).
    fn new_empty_with_device_key(
        dev_mode: bool,
        device_key: [u8; 32],
        credential_key: [u8; 32],
    ) -> Self {
        Self {
            credential_count: 0,
            dev_mode,
            device_key,
            credential_key,
            credentials: Vec::new(),
            sign_count: 0,
            pin_hash: None,
            pin_retries: 8,
            pin_token: [0u8; 32],
            pin_token_valid: false,
            token_issued_at: None,
            token_permissions: 0,
            token_permissions_rp_id: None,
            ka_privkey: None,
            dirty: false,
            persist_counter: 0,
        }
    }

    pub(crate) fn new_empty(dev_mode: bool, key: [u8; 32]) -> Self {
        Self {
            credential_count: 0,
            dev_mode,
            // Use the OTP-derived device key when available; fall back to the
            // supplied key so that unit tests continue to work unchanged.
            device_key: device_key().unwrap_or(key),
            // Credential derivation key: use the same chip-info helper as
            // Commissioning::get_credential_derivation_key() but called here
            // so unit-test builds (where device_key() is a stub) still work.
            credential_key: credential_derivation_key(),
            credentials: Vec::new(),
            sign_count: 0,
            pin_hash: None,
            pin_retries: 8,
            pin_token: [0u8; 32],
            pin_token_valid: false,
            token_issued_at: None,
            token_permissions: 0,
            token_permissions_rp_id: None,
            ka_privkey: None,
            dirty: false,
            persist_counter: 0,
        }
    }

    pub fn credential_count(&self) -> u8 {
        self.credential_count
    }

    pub fn next_sign_count(&mut self) -> u32 {
        self.sign_count = self.sign_count.wrapping_add(1);
        self.dirty = true;
        self.sign_count
    }

    pub fn pin_set(&self) -> bool {
        self.pin_hash.is_some()
    }

    pub fn pin_retries(&self) -> u8 {
        self.pin_retries
    }

    pub fn reset_pin_retries(&mut self) {
        self.pin_retries = 8;
        self.dirty = true;
    }

    pub fn decrement_pin_retries(&mut self) {
        if self.pin_retries > 0 {
            self.pin_retries -= 1;
            self.dirty = true;
        }
    }

    pub fn set_pin_hash(&mut self, hash: [u8; 16]) {
        self.pin_hash = Some(hash);
        self.dirty = true;
    }

    pub fn pin_hash(&self) -> Option<[u8; 16]> {
        self.pin_hash
    }

    /// Set the PIN token, optionally recording the timer instant at which it was
    /// issued.  Pass `Some(timer.get_counter())` from `getPinToken` to enable the
    /// 10-minute expiry; pass `None` from `setPIN` where no timeout is desired.
    pub fn set_pin_token(&mut self, token: [u8; 32], issued_at: Option<Instant>) {
        self.pin_token = token;
        self.pin_token_valid = true;
        self.token_issued_at = issued_at;
    }

    pub fn pin_token(&self) -> [u8; 32] {
        self.pin_token
    }

    /// Returns `true` if the stored pinToken is currently valid.
    ///
    /// A token is valid only if:
    /// 1. It was issued by a successful `getPinToken` and not yet invalidated, AND
    /// 2. It has not exceeded the 10-minute expiry window (if a timestamp was recorded).
    ///
    /// `now` is the current hardware timer instant (1 MHz, 64-bit).
    pub fn is_pin_token_valid(&self, now: Instant) -> bool {
        if !self.pin_token_valid {
            return false;
        }
        if let Some(issued) = self.token_issued_at {
            match now.checked_duration_since(issued) {
                Some(age) => {
                    info!("Storage: pin token age = {}µs", age.to_micros());
                    if age > MicrosDurationU64::secs(600) {
                        return false; // token expired (> 10 min)
                    }
                }
                None => return true, // clock anomaly — treat as not expired
            }
        }
        true
    }

    /// Invalidate the current pinToken.  Next use of any protected operation
    /// will require the client to call `getPinToken` again.
    pub fn invalidate_pin_token(&mut self) {
        self.pin_token_valid = false;
        self.token_issued_at = None;
        self.token_permissions = 0;
        self.token_permissions_rp_id = None;
    }

    /// Set the permissions bitfield on the current pinUvAuthToken.
    pub fn set_token_permissions(&mut self, permissions: u8, rp_id_hash: Option<[u8; 32]>) {
        self.token_permissions = permissions;
        self.token_permissions_rp_id = rp_id_hash;
    }

    /// Returns the permissions bitfield of the current pinUvAuthToken.
    ///
    /// Bits: 0x01=mc, 0x02=ga, 0x04=cm, 0x08=be, 0x10=lbw, 0x20=acfg
    pub fn token_permissions(&self) -> u8 {
        self.token_permissions
    }

    /// Returns the RP ID hash (SHA-256) scoped to the current pinUvAuthToken, if any.
    ///
    /// When `Some`, the token may only be used for operations targeting the RP
    /// whose SHA-256(rpId) matches this value.
    pub fn token_permissions_rp_id(&self) -> Option<&[u8; 32]> {
        self.token_permissions_rp_id.as_ref()
    }

    pub fn set_key_agreement_private(&mut self, key: [u8; 32]) {
        self.ka_privkey = Some(key);
    }

    pub fn take_key_agreement_private(&mut self) -> Option<[u8; 32]> {
        self.ka_privkey.take()
    }

    #[allow(dead_code)]
    pub fn dev_mode(&self) -> bool {
        self.dev_mode
    }

    /// Returns the credential derivation key for this device.
    ///
    /// This key is mixed into `derive_private_key` (in `ctap.rs`) and is kept
    /// separate from `device_key` to enforce key-separation between the flash
    /// encryption path and the FIDO2 credential key-derivation path.
    pub fn credential_key(&self) -> &[u8; 32] {
        &self.credential_key
    }

    pub fn store_credential(
        &mut self,
        cred_data: &[u8],
        rng: &mut RngProvider,
    ) -> Result<(), StorageError> {
        if cred_data.len() > CREDENTIAL_PLAINTEXT_SIZE {
            return Err(StorageError::InvalidSize);
        }

        let mut plaintext = [0u8; CREDENTIAL_PLAINTEXT_SIZE];
        plaintext[..cred_data.len()].copy_from_slice(cred_data);

        // Check if credential with same ID hash (first 32 bytes) already exists
        // Extract the credential ID hash from the plaintext
        if plaintext.len() >= 32 {
            let new_cred_hash = &plaintext[..32];

            // Search for existing credential with same hash
            for (idx, stored_cred) in self.credentials.iter().enumerate() {
                if let Ok(decrypted) = self.decrypt_credential(stored_cred) {
                    if &decrypted[..32] == new_cred_hash {
                        // Found duplicate - replace it instead of adding new entry
                        let mut nonce = [0u8; CREDENTIAL_NONCE_SIZE];
                        rng.fill(&mut nonce)
                            .map_err(|_| StorageError::CryptoFailure)?;
                        let slot = self.encrypt_credential(nonce, &plaintext)?;
                        self.credentials[idx] = slot;
                        self.dirty = true;
                        return Ok(());
                    }
                }
            }
        }

        // No duplicate found - add as new credential
        let mut nonce = [0u8; CREDENTIAL_NONCE_SIZE];
        rng.fill(&mut nonce)
            .map_err(|_| StorageError::CryptoFailure)?;
        let slot = self.encrypt_credential(nonce, &plaintext)?;

        if self.credentials.push(slot).is_err() {
            return Err(StorageError::StorageFull);
        }

        self.credential_count = self.credentials.len() as u8;
        self.dirty = true;
        Ok(())
    }

    pub fn find_credential(
        &self,
        cred_id: &[u8],
    ) -> Result<Option<Vec<u8, CREDENTIAL_PLAINTEXT_SIZE>>, StorageError> {
        // Hash the credential ID to find matching stored credential
        let cred_hash = self.hash_credential_id(cred_id);

        for stored_cred in &self.credentials {
            let decrypted = self.decrypt_credential(stored_cred)?;

            // Check if first 32 bytes match the hash
            if decrypted[..32] == cred_hash[..] {
                let mut result = Vec::new();
                let _ = result.extend_from_slice(&decrypted);
                return Ok(Some(result));
            }
        }

        Ok(None)
    }

    fn hash_credential_id(&self, cred_id: &[u8]) -> [u8; 32] {
        let mut hasher = Sha256::new();
        hasher.update(cred_id);
        let result = hasher.finalize();

        let mut hash = [0u8; 32];
        hash.copy_from_slice(&result);
        hash
    }

    fn encrypt_credential(
        &self,
        nonce: [u8; CREDENTIAL_NONCE_SIZE],
        plaintext: &[u8; CREDENTIAL_PLAINTEXT_SIZE],
    ) -> Result<CredentialSlot, StorageError> {
        let cipher =
            Aes256Gcm::new_from_slice(&self.device_key).map_err(|_| StorageError::CryptoFailure)?;
        let mut buffer = *plaintext;
        let tag = cipher
            .encrypt_inout_detached(&Nonce::from(nonce), b"", (&mut buffer[..]).into())
            .map_err(|_| StorageError::CryptoFailure)?;
        let mut tag_bytes = [0u8; CREDENTIAL_TAG_SIZE];
        tag_bytes.copy_from_slice(tag.as_slice());
        Ok(CredentialSlot {
            nonce,
            ciphertext: buffer,
            tag: tag_bytes,
        })
    }

    fn decrypt_credential(
        &self,
        slot: &CredentialSlot,
    ) -> Result<[u8; CREDENTIAL_PLAINTEXT_SIZE], StorageError> {
        let cipher =
            Aes256Gcm::new_from_slice(&self.device_key).map_err(|_| StorageError::CryptoFailure)?;
        let mut buffer = slot.ciphertext;
        cipher
            .decrypt_inout_detached(
                &Nonce::from(slot.nonce),
                b"",
                (&mut buffer[..]).into(),
                &aes_gcm::Tag::from(slot.tag),
            )
            .map_err(|_| StorageError::CryptoFailure)?;
        Ok(buffer)
    }

    pub fn reset_all(&mut self) -> Result<(), StorageError> {
        self.credential_count = 0;
        self.credentials.clear();
        self.sign_count = 0;
        self.pin_hash = None;
        self.pin_retries = 8;
        self.pin_token = [0u8; 32];
        self.ka_privkey = None;
        self.dirty = true;
        self.persist_counter = 0;
        // Note: device_key is NOT reset — it comes from OTP and is permanent.
        Ok(())
    }

    /// Check if storage has unsaved changes
    pub fn is_dirty(&self) -> bool {
        self.dirty
    }

    /// Prepare serialized flash data for Core 0 to write
    /// Returns (buffer, slot_number)
    pub fn prepare_flash_write(&mut self) -> ([u8; FLASH_STATE_SIZE], usize) {
        self.persist_counter = self.persist_counter.wrapping_add(1);
        let mut buffer = [0u8; FLASH_STATE_SIZE];
        self.serialize_state(&mut buffer);
        let slot = (self.persist_counter as usize) % FLASH_SLOT_COUNT;
        (buffer, slot)
    }

    /// Mark storage as persisted (called after Core 0 completes flash write)
    pub fn mark_persisted(&mut self) {
        self.dirty = false;
    }

    fn persist(&mut self) -> Result<(), StorageError> {
        if self.dev_mode {
            return Ok(());
        }

        // In production the device_key comes from OTP.  Refuse to persist if
        // the key appears unset (all-zero) to avoid silently using a null key.
        if self.device_key == [0u8; 32] {
            return Err(StorageError::FlashFailure);
        }

        if FLASH_STATE_SIZE > FLASH_STORAGE_SIZE {
            return Err(StorageError::InvalidSize);
        }

        self.persist_counter = self.persist_counter.wrapping_add(1);
        let mut buffer = [0u8; FLASH_STATE_SIZE];
        self.serialize_state(&mut buffer);
        let slot = (self.persist_counter as usize) % FLASH_SLOT_COUNT;
        flash_write_slot(slot, &buffer)
    }

    fn serialize_state(&self, out: &mut [u8; FLASH_STATE_SIZE]) {
        let empty = empty_slot();
        let mut credentials = [empty; MAX_CREDENTIALS];
        for (idx, slot) in self.credentials.iter().copied().enumerate() {
            if idx < MAX_CREDENTIALS {
                credentials[idx] = slot;
            }
        }

        let mut plaintext = FlashPlaintext {
            sign_count: self.sign_count,
            persist_counter: self.persist_counter,
            pin_present: if self.pin_hash.is_some() { 1 } else { 0 },
            pin_hash: self.pin_hash.unwrap_or([0u8; 16]),
            pin_retries: self.pin_retries,
            credential_count: self.credential_count,
            credentials,
        };

        let mut nonce = [0u8; CREDENTIAL_NONCE_SIZE];
        derive_nonce(&mut nonce, self.persist_counter, &self.device_key);
        // Use the OTP-provisioned outer device key (never persisted itself).
        let key = self.device_key;
        let cipher = Aes256Gcm::new_from_slice(&key).unwrap();

        // Safety: Converting struct to bytes for encryption.
        // This is safe because:
        // 1. FlashPlaintext is repr(C) with known layout
        // 2. The slice size matches the struct size exactly
        // 3. We're creating a mutable slice from a mutable reference we own
        let plaintext_bytes = unsafe {
            core::slice::from_raw_parts_mut(
                &mut plaintext as *mut FlashPlaintext as *mut u8,
                FLASH_STATE_PLAINTEXT_SIZE,
            )
        };
        let tag = cipher
            .encrypt_inout_detached(&Nonce::from(nonce), b"", plaintext_bytes.into())
            .unwrap();

        let header = FlashHeader {
            magic: FLASH_STORAGE_MAGIC,
            version: FLASH_STORAGE_VERSION,
            reserved: [0u8; 3],
            nonce,
        };

        // Safety: Converting struct to bytes for serialization.
        // This is safe because:
        // 1. FlashHeader is repr(C) with known layout
        // 2. We're creating an immutable slice from an immutable reference
        // 3. The slice size matches the struct size exactly
        let header_bytes = unsafe {
            core::slice::from_raw_parts(
                &header as *const FlashHeader as *const u8,
                core::mem::size_of::<FlashHeader>(),
            )
        };
        out[..header_bytes.len()].copy_from_slice(header_bytes);
        let mut offset = header_bytes.len();
        out[offset..offset + FLASH_STATE_PLAINTEXT_SIZE].copy_from_slice(plaintext_bytes);
        offset += FLASH_STATE_PLAINTEXT_SIZE;
        out[offset..offset + CREDENTIAL_TAG_SIZE].copy_from_slice(tag.as_slice());
    }

    /// Load flash state using an explicitly-provided outer key.
    /// Scans all slots and returns the Storage with the highest persist counter.
    fn load_from_flash_with_key(key: &[u8; 32], credential_key: [u8; 32]) -> Option<Self> {
        let mut best: Option<(u32, Self)> = None;
        for slot in 0..FLASH_SLOT_COUNT {
            let mut buffer = [0u8; FLASH_STATE_SIZE];
            flash_read_slot(slot, &mut buffer);
            if let Some((counter, storage)) = Self::load_from_buffer(&buffer, key, credential_key) {
                match best {
                    Some((best_counter, _)) if best_counter >= counter => {}
                    _ => best = Some((counter, storage)),
                }
            }
        }
        best.map(|(_, storage)| storage)
    }

    fn load_from_flash() -> Option<Self> {
        let key = device_key()?;
        Self::load_from_flash_with_key(&key, credential_derivation_key())
    }

    fn load_from_buffer(
        buffer: &[u8; FLASH_STATE_SIZE],
        key: &[u8; 32],
        credential_key: [u8; 32],
    ) -> Option<(u32, Self)> {
        // Validate buffer size before reading
        if buffer.len() < core::mem::size_of::<FlashHeader>() {
            return None;
        }

        // Safety: Reading FlashHeader from flash buffer.
        // This is safe because:
        // 1. We validated buffer size above
        // 2. FlashHeader is repr(C) and can be safely read from any byte pattern
        // 3. read_unaligned handles potential alignment issues from flash
        let header = unsafe { core::ptr::read_unaligned(buffer.as_ptr() as *const FlashHeader) };
        if header.magic != FLASH_STORAGE_MAGIC {
            return None;
        }
        if header.version != FLASH_STORAGE_VERSION {
            return None;
        }

        let mut ciphertext = [0u8; FLASH_STATE_PLAINTEXT_SIZE];
        let header_size = core::mem::size_of::<FlashHeader>();
        let tag_offset = header_size + FLASH_STATE_PLAINTEXT_SIZE;

        // Validate buffer has enough space for ciphertext and tag
        if buffer.len() < tag_offset + CREDENTIAL_TAG_SIZE {
            return None;
        }

        ciphertext.copy_from_slice(&buffer[header_size..header_size + FLASH_STATE_PLAINTEXT_SIZE]);
        let tag = &buffer[tag_offset..tag_offset + CREDENTIAL_TAG_SIZE];

        let cipher = Aes256Gcm::new_from_slice(key).ok()?;
        if cipher
            .decrypt_inout_detached(
                &Nonce::from(header.nonce),
                b"",
                (&mut ciphertext[..]).into(),
                &aes_gcm::Tag::try_from(tag).ok()?,
            )
            .is_err()
        {
            return None;
        }

        // Safety: Reading FlashPlaintext from decrypted buffer.
        // This is safe because:
        // 1. The buffer was successfully decrypted and authenticated
        // 2. FlashPlaintext is repr(C)
        // 3. read_unaligned handles any alignment issues
        // 4. All bit patterns are valid for our FlashPlaintext type
        let plaintext =
            unsafe { core::ptr::read_unaligned(ciphertext.as_ptr() as *const FlashPlaintext) };

        let mut credentials = Vec::<CredentialSlot, MAX_CREDENTIALS>::new();
        let count = core::cmp::min(plaintext.credential_count as usize, MAX_CREDENTIALS);
        for idx in 0..count {
            let _ = credentials.push(plaintext.credentials[idx]);
        }

        let storage = Self {
            credential_count: plaintext.credential_count,
            dev_mode: false,
            device_key: *key,
            credential_key,
            credentials,
            sign_count: plaintext.sign_count,
            pin_hash: if plaintext.pin_present == 1 {
                Some(plaintext.pin_hash)
            } else {
                None
            },
            pin_retries: plaintext.pin_retries,
            pin_token: [0u8; 32],
            pin_token_valid: false,
            token_issued_at: None,
            token_permissions: 0,
            token_permissions_rp_id: None,
            ka_privkey: None,
            dirty: false,
            persist_counter: plaintext.persist_counter,
        };

        Some((plaintext.persist_counter, storage))
    }
}

#[allow(dead_code)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StorageError {
    NotReady,
    FlashFailure,
    StorageFull,
    InvalidSize,
    CryptoFailure,
}

#[cfg(not(test))]
unsafe extern "C" {
    static __fido2_storage_start: u8;
}

#[cfg(not(test))]
fn flash_storage_offset() -> u32 {
    let start = unsafe { &__fido2_storage_start as *const u8 as u32 };
    start.saturating_sub(FLASH_BASE)
}

#[cfg(not(test))]
fn flash_read_slot(slot: usize, buf: &mut [u8; FLASH_STATE_SIZE]) {
    // Safety: Accessing linker-defined flash storage section.
    // This is safe because:
    // 1. __fido2_storage_start is defined in the linker script
    // 2. We calculate offset within our allocated storage region
    // 3. buf.len() ensures we don't read beyond buffer bounds
    // 4. Flash memory is always readable
    let start = unsafe { &__fido2_storage_start as *const u8 };
    let offset = slot * FLASH_SLOT_SIZE;

    // Validate slot is within bounds
    if slot >= FLASH_SLOT_COUNT {
        // Fill with zeros if out of bounds
        buf.fill(0);
        return;
    }

    let ptr = unsafe { start.add(offset) };
    unsafe {
        core::ptr::copy_nonoverlapping(ptr, buf.as_mut_ptr(), buf.len());
    }
}

#[cfg(not(test))]
#[inline(never)]
#[unsafe(link_section = ".data")]
fn flash_write_slot(slot: usize, data: &[u8; FLASH_STATE_SIZE]) -> Result<(), StorageError> {
    // This function MUST run from RAM (.data section) because we disable XIP
    // during flash operations. The #[link_section] attribute ensures this.
    // WARNING: DO NOT add any logging (info!, debug!, etc.) in this function!
    // Logging requires defmt/RTT which can access flash memory, causing crashes.

    let offset = flash_storage_offset();
    let slot_offset = offset + (slot * FLASH_SLOT_SIZE) as u32;

    // Safety: Flash operations are inherently unsafe and must be carefully coordinated.
    // - Only one core should perform flash operations at a time
    // - This function runs from RAM to avoid executing from flash during the operation
    // - The ROM functions handle the low-level flash controller operations safely
    unsafe {
        // Disable interrupts during flash operation to ensure atomicity
        cortex_m::interrupt::disable();

        rom_data::connect_internal_flash();
        rom_data::flash_exit_xip();

        // Erase the entire slot (one 4KB sector for 16KB slot)
        rom_data::flash_range_erase(slot_offset, FLASH_SLOT_SIZE, FLASH_SECTOR_SIZE as u32, 0x20);

        // Write data in 256-byte pages
        for page_offset in (0..FLASH_SLOT_SIZE).step_by(FLASH_PAGE_SIZE) {
            let mut page = [0xFFu8; FLASH_PAGE_SIZE];
            let end = core::cmp::min(page_offset + FLASH_PAGE_SIZE, data.len());
            if page_offset < end {
                let src = &data[page_offset..end];
                page[..src.len()].copy_from_slice(src);
            }
            rom_data::flash_range_program(
                slot_offset + page_offset as u32,
                page.as_ptr(),
                FLASH_PAGE_SIZE,
            );
        }

        rom_data::flash_flush_cache();
        rom_data::flash_enter_cmd_xip();

        // Re-enable interrupts
        cortex_m::interrupt::enable();
    }

    Ok(())
}

#[cfg(test)]
fn flash_read_slot(_slot: usize, buf: &mut [u8; FLASH_STATE_SIZE]) {
    buf.fill(0);
}

#[cfg(test)]
fn flash_write_slot(_slot: usize, _data: &[u8; FLASH_STATE_SIZE]) -> Result<(), StorageError> {
    Ok(())
}

/// Public wrapper for Core 0 to call flash_write_slot
/// This allows Core 0 to perform flash writes requested by Core 1
#[cfg(not(test))]
pub fn flash_write_slot_from_core0(
    slot: usize,
    data: &[u8; FLASH_STATE_SIZE],
) -> Result<(), StorageError> {
    flash_write_slot(slot, data)
}

#[cfg(test)]
pub fn flash_write_slot_from_core0(
    _slot: usize,
    _data: &[u8; FLASH_STATE_SIZE],
) -> Result<(), StorageError> {
    Ok(())
}

#[cfg(not(test))]
#[inline]
fn device_key() -> Option<[u8; 32]> {
    let info = sys_info_api::chip_info().ok()??;
    let mut bytes = [0u8; 12];
    bytes[..4].copy_from_slice(&info.package_sel.to_le_bytes());
    bytes[4..8].copy_from_slice(&info.device_id.to_le_bytes());
    bytes[8..12].copy_from_slice(&info.wafer_id.to_le_bytes());
    let mut hasher = Sha256::new();
    hasher.update(&bytes);
    let result = hasher.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(&result);
    Some(out)
}

#[cfg(test)]
#[inline]
fn device_key() -> Option<[u8; 32]> {
    Some([0x5A; 32])
}

/// Credential derivation key: same chip-info source as
/// `Commissioning::get_credential_derivation_key()` but available as a
/// free function so `new_empty` (used from unit tests) can populate the
/// field without holding a `Commissioning` reference.
#[cfg(not(test))]
#[inline]
fn credential_derivation_key() -> [u8; 32] {
    if let Ok(Some(info)) = sys_info_api::chip_info() {
        let mut bytes = [0u8; 12];
        bytes[..4].copy_from_slice(&info.package_sel.to_le_bytes());
        bytes[4..8].copy_from_slice(&info.device_id.to_le_bytes());
        bytes[8..12].copy_from_slice(&info.wafer_id.to_le_bytes());
        let mut hasher = Sha256::new();
        hasher.update(b"fido2_credential_key_v1");
        hasher.update(&bytes);
        let result = hasher.finalize();
        let mut out = [0u8; 32];
        out.copy_from_slice(&result);
        return out;
    }
    [0u8; 32]
}

#[cfg(test)]
#[inline]
fn credential_derivation_key() -> [u8; 32] {
    [0xCDu8; 32]
}

#[inline]
fn derive_nonce(dest: &mut [u8; CREDENTIAL_NONCE_SIZE], counter: u32, key: &[u8; 32]) {
    let mut hasher = Sha256::new();
    hasher.update(key);
    hasher.update(counter.to_le_bytes());
    let digest = hasher.finalize();
    dest.copy_from_slice(&digest[..CREDENTIAL_NONCE_SIZE]);
}

#[inline]
fn empty_slot() -> CredentialSlot {
    CredentialSlot {
        nonce: [0u8; CREDENTIAL_NONCE_SIZE],
        ciphertext: [0u8; CREDENTIAL_PLAINTEXT_SIZE],
        tag: [0u8; CREDENTIAL_TAG_SIZE],
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::option::Option::{None, Some};
    use core::result::Result;

    #[test]
    fn serialize_roundtrip_preserves_state() {
        let mut storage = Storage::new_empty(false, [0xA5; 32]);
        storage.sign_count = 42;
        storage.persist_counter = 7;
        storage.pin_hash = Some([0x11; 16]);
        storage.pin_retries = 5;
        storage.credential_count = 2;
        assert!(storage.credentials.push(empty_slot()).is_ok());
        assert!(storage.credentials.push(empty_slot()).is_ok());

        let mut buffer = [0u8; FLASH_STATE_SIZE];
        storage.serialize_state(&mut buffer);

        let key = device_key().unwrap();
        let (_counter, loaded) =
            Storage::load_from_buffer(&buffer, &key, credential_derivation_key()).unwrap();

        assert_eq!(loaded.sign_count, storage.sign_count);
        assert_eq!(loaded.persist_counter, storage.persist_counter);
        assert_eq!(loaded.pin_hash, storage.pin_hash);
        assert_eq!(loaded.pin_retries, storage.pin_retries);
        assert_eq!(loaded.credential_count, storage.credential_count);
        assert_eq!(loaded.credentials.len(), storage.credentials.len());
    }

    #[test]
    fn load_ignores_invalid_magic() {
        let mut buffer = [0u8; FLASH_STATE_SIZE];
        buffer[0..4].copy_from_slice(&0xDEADBEEFu32.to_le_bytes());
        let key = device_key().unwrap();
        assert!(Storage::load_from_buffer(&buffer, &key, credential_derivation_key()).is_none());
    }

    #[test]
    fn store_and_find_single_credential() {
        let mut rng = crate::rng::RngProvider::new_test();
        let mut storage = Storage::new_empty(false, [0xAA; 32]);

        // Create credential ID and its hash
        let cred_id = b"testcred";
        let cred_hash = storage.hash_credential_id(cred_id);

        // Create a test credential with hash in first 32 bytes
        let mut cred_data = [0u8; 64];
        cred_data[0..32].copy_from_slice(&cred_hash);
        cred_data[32..40].copy_from_slice(cred_id);

        // Store credential
        assert!(storage.store_credential(&cred_data[..64], &mut rng).is_ok());
        assert_eq!(storage.credential_count, 1);

        // Find credential by ID
        let found = storage.find_credential(cred_id).unwrap();
        assert!(found.is_some());
        let found_data = found.unwrap();
        assert_eq!(&found_data[0..32], &cred_hash);
        assert_eq!(&found_data[32..40], cred_id);
    }

    #[test]
    fn store_multiple_credentials_and_find_each() {
        let mut rng = crate::rng::RngProvider::new_test();
        let mut storage = Storage::new_empty(false, [0xBB; 32]);

        // Store 5 different credentials
        let cred_ids = [
            b"cred_001",
            b"cred_002",
            b"cred_003",
            b"cred_004",
            b"cred_005",
        ];

        for (idx, cred_id) in cred_ids.iter().enumerate() {
            let cred_hash = storage.hash_credential_id(*cred_id);

            let mut cred_data = [0u8; 64];
            cred_data[0..32].copy_from_slice(&cred_hash);
            cred_data[32..40].copy_from_slice(*cred_id);
            cred_data[40] = idx as u8; // Add unique data

            assert!(storage.store_credential(&cred_data[..64], &mut rng).is_ok());
            assert_eq!(storage.credential_count, (idx + 1) as u8);
        }

        // Verify all credentials can be found
        for (idx, cred_id) in cred_ids.iter().enumerate() {
            let found = storage.find_credential(*cred_id).unwrap();
            assert!(found.is_some(), "Failed to find credential {}", idx);

            let found_data = found.unwrap();
            let expected_hash = storage.hash_credential_id(*cred_id);
            assert_eq!(&found_data[0..32], &expected_hash);
            assert_eq!(&found_data[32..40], *cred_id);
            assert_eq!(found_data[40], idx as u8);
        }

        // Verify non-existent credential returns None
        let not_found = storage.find_credential(b"nonexist").unwrap();
        assert!(not_found.is_none());
    }

    #[test]
    fn complete_persist_and_load_cycle() {
        let mut rng = crate::rng::RngProvider::new_test();
        let mut storage = Storage::new_empty(false, [0xCC; 32]);

        // Store credentials
        storage.sign_count = 100;
        storage.pin_hash = Some([0x42; 16]);
        storage.pin_retries = 6;

        for i in 0..8u32 {
            let key_id = format!("KEY_{}", i);
            let cred_hash = storage.hash_credential_id(key_id.as_bytes());

            let mut cred_data = [0u8; 80];
            // First 32 bytes: credential ID hash
            cred_data[0..32].copy_from_slice(&cred_hash);
            // Next bytes: the actual key ID
            let key_bytes = key_id.as_bytes();
            cred_data[32..32 + key_bytes.len()].copy_from_slice(key_bytes);
            // Some test data
            cred_data[50..54].copy_from_slice(&i.to_le_bytes());

            assert!(storage.store_credential(&cred_data[..80], &mut rng).is_ok());
        }

        assert_eq!(storage.credential_count, 8);

        // Serialize to buffer
        let mut buffer = [0u8; FLASH_STATE_SIZE];
        storage.serialize_state(&mut buffer);

        // Load from buffer
        let key = device_key().unwrap();
        let (counter, loaded) =
            Storage::load_from_buffer(&buffer, &key, credential_derivation_key()).unwrap();

        // Verify all state preserved
        assert_eq!(counter, storage.persist_counter);
        assert_eq!(loaded.sign_count, 100);
        assert_eq!(loaded.pin_hash, Some([0x42; 16]));
        assert_eq!(loaded.pin_retries, 6);
        assert_eq!(loaded.credential_count, 8);
        assert_eq!(loaded.credentials.len(), 8);

        // Verify all credentials can be found after load
        for i in 0..8u32 {
            let key_id = format!("KEY_{}", i);
            let found = loaded.find_credential(key_id.as_bytes()).unwrap();
            assert!(found.is_some(), "Failed to find key after load: {}", i);

            let found_data = found.unwrap();
            let expected_hash = loaded.hash_credential_id(key_id.as_bytes());
            assert_eq!(&found_data[0..32], &expected_hash);

            // Verify test data
            let stored_i = u32::from_le_bytes([
                found_data[50],
                found_data[51],
                found_data[52],
                found_data[53],
            ]);
            assert_eq!(stored_i, i);
        }
    }

    #[test]
    fn power_cycle_simulation_dual_slot() {
        let mut rng = crate::rng::RngProvider::new_test();

        // First boot - create storage with data
        let mut storage = Storage::new_empty(false, [0xDD; 32]);
        storage.sign_count = 1;

        let cred_id1 = b"PWR1";
        let cred_hash1 = storage.hash_credential_id(cred_id1);
        let mut cred_data = [0u8; 60];
        cred_data[0..32].copy_from_slice(&cred_hash1);
        cred_data[32..36].copy_from_slice(cred_id1);
        assert!(storage.store_credential(&cred_data[..60], &mut rng).is_ok());

        // Persist counter should be 0 initially
        assert_eq!(storage.persist_counter, 0);

        // Simulate first write (to slot 0)
        storage.persist_counter = storage.persist_counter.wrapping_add(1);
        let mut buffer1 = [0u8; FLASH_STATE_SIZE];
        storage.serialize_state(&mut buffer1);
        let slot1 = (storage.persist_counter as usize) % 2;
        assert_eq!(slot1, 1); // Should write to slot 1

        // Add more data
        storage.sign_count = 2;
        let cred_id2 = b"PWR2";
        let cred_hash2 = storage.hash_credential_id(cred_id2);
        let mut cred_data2 = [0u8; 60];
        cred_data2[0..32].copy_from_slice(&cred_hash2);
        cred_data2[32..36].copy_from_slice(cred_id2);
        assert!(
            storage
                .store_credential(&cred_data2[..60], &mut rng)
                .is_ok()
        );

        // Simulate second write (to slot 1)
        storage.persist_counter = storage.persist_counter.wrapping_add(1);
        let mut buffer2 = [0u8; FLASH_STATE_SIZE];
        storage.serialize_state(&mut buffer2);
        let slot2 = (storage.persist_counter as usize) % 2;
        assert_eq!(slot2, 0); // Should write to slot 0

        // Simulate power cycle - both slots valid, load newest
        let key = device_key().unwrap();
        let (counter1, _) =
            Storage::load_from_buffer(&buffer1, &key, credential_derivation_key()).unwrap();
        let (counter2, loaded) =
            Storage::load_from_buffer(&buffer2, &key, credential_derivation_key()).unwrap();

        // Verify counter2 is newer
        assert!(counter2 > counter1);

        // Should use slot with higher counter (buffer2)
        assert_eq!(loaded.sign_count, 2);
        assert_eq!(loaded.credential_count, 2);

        // Verify both credentials present
        let found1 = loaded.find_credential(cred_id1).unwrap();
        assert!(found1.is_some());
        let found2 = loaded.find_credential(cred_id2).unwrap();
        assert!(found2.is_some());
    }

    #[test]
    fn reset_all_clears_everything() {
        let mut rng = crate::rng::RngProvider::new_test();
        let mut storage = Storage::new_empty(false, [0xEE; 32]);

        // Add data
        storage.sign_count = 999;
        storage.pin_hash = Some([0xFF; 16]);
        storage.pin_retries = 3;

        for i in 0..5 {
            let mut cred_data = [0u8; 50];
            cred_data[0] = i;
            assert!(storage.store_credential(&cred_data[..50], &mut rng).is_ok());
        }

        assert_eq!(storage.credential_count, 5);

        // Reset
        assert!(storage.reset_all().is_ok());

        // Verify everything cleared
        assert_eq!(storage.credential_count, 0);
        assert_eq!(storage.sign_count, 0);
        assert_eq!(storage.pin_hash, None);
        assert_eq!(storage.pin_retries, 8); // Reset to default
        assert_eq!(storage.persist_counter, 0);
        assert_eq!(storage.credentials.len(), 0);
        assert!(storage.dirty);
    }

    #[test]
    fn pin_management() {
        let mut storage = Storage::new_empty(false, [0xAB; 32]);

        // Initially no PIN
        assert!(!storage.pin_set());
        assert_eq!(storage.pin_retries(), 8);

        // Set PIN
        let pin_hash = [
            0x12, 0x34, 0x56, 0x78, 0x9A, 0xBC, 0xDE, 0xF0, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66,
            0x77, 0x88,
        ];
        storage.set_pin_hash(pin_hash);

        assert!(storage.pin_set());
        assert_eq!(storage.pin_hash(), Some(pin_hash));
        assert!(storage.dirty);

        // Decrement retries
        storage.decrement_pin_retries();
        assert_eq!(storage.pin_retries(), 7);

        storage.decrement_pin_retries();
        storage.decrement_pin_retries();
        assert_eq!(storage.pin_retries(), 5);

        // Reset retries
        storage.reset_pin_retries();
        assert_eq!(storage.pin_retries(), 8);

        // Decrement to zero
        for _ in 0..8 {
            storage.decrement_pin_retries();
        }
        assert_eq!(storage.pin_retries(), 0);

        // Further decrements do nothing
        storage.decrement_pin_retries();
        assert_eq!(storage.pin_retries(), 0);
    }

    #[test]
    fn sign_count_increments_and_persists() {
        let mut storage = Storage::new_empty(false, [0x99; 32]);

        assert_eq!(storage.sign_count, 0);

        let count1 = storage.next_sign_count();
        assert_eq!(count1, 1);
        assert_eq!(storage.sign_count, 1);
        assert!(storage.dirty);

        let count2 = storage.next_sign_count();
        assert_eq!(count2, 2);

        // Test wrapping
        storage.sign_count = u32::MAX;
        let wrapped = storage.next_sign_count();
        assert_eq!(wrapped, 0);
    }

    #[test]
    fn storage_full_rejects_17th_credential() {
        let mut rng = crate::rng::RngProvider::new_test();
        let mut storage = Storage::new_empty(false, [0x77; 32]);

        // Fill storage with 16 credentials
        for i in 0..16 {
            let mut cred_data = [0u8; 40];
            cred_data[0] = i as u8;
            assert!(storage.store_credential(&cred_data[..40], &mut rng).is_ok());
        }

        assert_eq!(storage.credential_count, 16);

        // 17th credential should fail
        let mut cred_data = [0u8; 40];
        cred_data[0] = 99;
        let result = storage.store_credential(&cred_data[..40], &mut rng);
        assert!(result.is_err());

        if let Err(e) = result {
            assert!(matches!(e, StorageError::StorageFull));
        }

        assert_eq!(storage.credential_count, 16);
    }

    #[test]
    fn encryption_key_affects_decryption() {
        let mut rng = crate::rng::RngProvider::new_test();

        // Create storage with key1
        let mut storage1 = Storage::new_empty(false, [0x11; 32]);
        let mut cred_data = [0u8; 50];
        cred_data[0..6].copy_from_slice(b"secret");
        assert!(
            storage1
                .store_credential(&cred_data[..50], &mut rng)
                .is_ok()
        );

        // Serialize with key1
        let mut buffer = [0u8; FLASH_STATE_SIZE];
        storage1.serialize_state(&mut buffer);

        // Try to load with different key - should fail authentication
        let wrong_key = [0x22; 32];
        let result = Storage::load_from_buffer(&buffer, &wrong_key, credential_derivation_key());
        assert!(result.is_none()); // GCM authentication should fail
    }

    #[test]
    fn dirty_flag_management() {
        let mut storage = Storage::new_empty(false, [0x88; 32]);

        assert!(!storage.dirty);

        // Operations that set dirty flag
        storage.next_sign_count();
        assert!(storage.dirty);

        storage.dirty = false;
        storage.reset_pin_retries();
        assert!(storage.dirty);

        storage.dirty = false;
        storage.set_pin_hash([0x42; 16]);
        assert!(storage.dirty);
    }

    #[test]
    fn duplicate_credentials_are_replaced_not_added() {
        let mut rng = crate::rng::RngProvider::new_test();
        let mut storage = Storage::new_empty(false, [0xAA; 32]);

        // Create credential with specific ID
        let cred_id = b"duplicate_test";
        let cred_hash = storage.hash_credential_id(cred_id);

        // Store first version
        let mut cred_data_v1 = [0u8; 64];
        cred_data_v1[0..32].copy_from_slice(&cred_hash);
        cred_data_v1[32..46].copy_from_slice(cred_id);
        cred_data_v1[50] = 1; // Version marker

        assert!(
            storage
                .store_credential(&cred_data_v1[..64], &mut rng)
                .is_ok()
        );
        assert_eq!(storage.credential_count, 1);

        // Store same credential ID again with different data
        let mut cred_data_v2 = [0u8; 64];
        cred_data_v2[0..32].copy_from_slice(&cred_hash);
        cred_data_v2[32..46].copy_from_slice(cred_id);
        cred_data_v2[50] = 2; // Different version marker

        assert!(
            storage
                .store_credential(&cred_data_v2[..64], &mut rng)
                .is_ok()
        );

        // Should still have only 1 credential (replaced, not added)
        assert_eq!(storage.credential_count, 1);

        // Verify the stored credential has the new data (version 2)
        let found = storage.find_credential(cred_id).unwrap();
        assert!(found.is_some());
        let found_data = found.unwrap();
        assert_eq!(found_data[50], 2);

        // Store it a third time
        let mut cred_data_v3 = [0u8; 64];
        cred_data_v3[0..32].copy_from_slice(&cred_hash);
        cred_data_v3[32..46].copy_from_slice(cred_id);
        cred_data_v3[50] = 3;

        assert!(
            storage
                .store_credential(&cred_data_v3[..64], &mut rng)
                .is_ok()
        );
        assert_eq!(storage.credential_count, 1); // Still just 1

        let found = storage.find_credential(cred_id).unwrap();
        let found_data = found.unwrap();
        assert_eq!(found_data[50], 3); // Has latest version
    }

    #[test]
    fn storage_fills_correctly_with_unique_credentials() {
        let mut rng = crate::rng::RngProvider::new_test();
        let mut storage = Storage::new_empty(false, [0x77; 32]);

        // Store 16 unique credentials - should succeed
        for i in 0..16u8 {
            let cred_id = format!("unique_cred_{:02}", i);
            let cred_hash = storage.hash_credential_id(cred_id.as_bytes());

            let mut cred_data = [0u8; 50];
            cred_data[0..32].copy_from_slice(&cred_hash);
            cred_data[32] = i;

            assert!(storage.store_credential(&cred_data[..50], &mut rng).is_ok());
            assert_eq!(storage.credential_count, i + 1);
        }

        assert_eq!(storage.credential_count, 16);

        // Try to store a duplicate - should succeed and keep count at 16
        let dup_id = b"unique_cred_05";
        let dup_hash = storage.hash_credential_id(dup_id);
        let mut dup_data = [0u8; 50];
        dup_data[0..32].copy_from_slice(&dup_hash);
        dup_data[32] = 99; // Different data

        assert!(storage.store_credential(&dup_data[..50], &mut rng).is_ok());
        assert_eq!(storage.credential_count, 16); // Still 16, not 17

        // Try to store a new unique credential - should fail (storage full)
        let new_id = b"unique_cred_99";
        let new_hash = storage.hash_credential_id(new_id);
        let mut new_data = [0u8; 50];
        new_data[0..32].copy_from_slice(&new_hash);

        let result = storage.store_credential(&new_data[..50], &mut rng);
        assert!(result.is_err());
        if let Err(e) = result {
            assert!(matches!(e, StorageError::StorageFull));
        }
    }
}
