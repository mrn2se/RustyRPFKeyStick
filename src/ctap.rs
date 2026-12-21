//! CTAP2/FIDO2 protocol core.
//!
//! This module implements the Client-to-Authenticator Protocol v2.2 (CTAP2)
//! and WebAuthn Level 3 authenticator operations.
//!
//! # Specification References
//!
//! - **CTAP2 v2.2:** FIDO Client-to-Authenticator Protocol v2.2 (PS 20250714)
//!   - Online: https://fidoalliance.org/specs/fido-v2.2-ps-20250714/
//!
//! - **WebAuthn Level 3:** Web Authentication: An API for accessing Public Key Credentials Level 3
//!   - Online: https://w3c.github.io/webauthn/
//!
//! # Compliance Status
//!
//! See `FIDO2_COMPLIANCE_ANALYSIS.md` and `WEBAUTHN_COMPLIANCE.md` for detailed compliance analysis.
//!
//! **Current Status:** ~70-75% WebAuthn/CTAP2 compliant
//! - ✅ Core operations: makeCredential, getAssertion, getInfo, clientPIN, reset
//! - ✅ Signature counter, user presence, credential storage
//! - ⚠️ AAGUID is derived from the `latest_release` git tag commit SHA (first 16 bytes); same value for all builds from that tag - WebAuthn §6.1
//! - ⚠️ Attestation limited to "none" format - WebAuthn §6.5
//! - ⚠️ UV via client PIN only; `clientPin` and `pinUvAuthToken` correctly advertised in GetInfo (CTAP2.2 §6.4.1.4); permission scoping (mc/ga bits) enforced; protocol v2 and alwaysUv still missing - WebAuthn §6.2.3
//! - ❌ Extensions ignored (credProtect, hmac-secret) - WebAuthn §9-10
//! - ❌ Resident keys not supported - WebAuthn §6.2.2

use aes::Aes256;
use aes::cipher::{BlockCipherDecrypt, BlockCipherEncrypt, KeyInit};
use defmt::{debug, info, warn};
use ed25519_dalek::{
    Signature as Ed25519Signature, SigningKey as Ed25519SigningKey,
    VerifyingKey as Ed25519VerifyingKey,
};
use heapless::Vec;
use hmac::{Hmac, Mac};
use minicbor::Decoder;
use minicbor::data::Type;

use p256::ecdh::diffie_hellman;
use p256::ecdsa::{Signature, SigningKey, VerifyingKey, signature::Signer};
use p256::elliptic_curve::Generate;
use p256::elliptic_curve::sec1::FromSec1Point;
use p256::{PublicKey, Sec1Point, SecretKey};
use sha2::{Digest, Sha256};

use crate::cbor::CborWriter;
use crate::rng::RngProvider;
use crate::storage::Storage;
use fugit::TimerInstantU64;
/// 1 MHz timer instant — the same underlying type as `rp235x_hal::timer::Instant`.
type Instant = TimerInstantU64<1_000_000>;

pub const CTAP2_OK: u8 = 0x00;

pub const CTAP2_ERR_DENIED: u8 = 0x27;

pub const CTAP2_ERR_PIN_AUTH_ERR: u8 = 0x33;
pub const CTAP2_ERR_PIN_REQUIRED: u8 = 0x36;
pub const CTAP2_ERR_CANCELLED: u8 = 0x2D;
pub const CTAP2_ERR_UP_REQUIRED: u8 = 0x3B;
pub const CTAP2_ERR_UNSUPPORTED_OPTION: u8 = 0x2B;
pub const CTAP2_ERR_INVALID_OPTION: u8 = 0x2C;

pub const CTAP2_ERR_INVALID_COMMAND: u8 = 0x01;
pub const CTAP2_ERR_INVALID_CBOR: u8 = 0x12;
pub const CTAP2_ERR_INVALID_LENGTH: u8 = 0x03;
#[allow(dead_code)]
pub const CTAP2_ERR_CBOR_UNEXPECTED_TYPE: u8 = 0x11;
#[allow(dead_code)]
pub const CTAP2_ERR_MISSING_PARAMETER: u8 = 0x14;
pub const CTAP2_ERR_UNSUPPORTED_ALGORITHM: u8 = 0x26;
pub const CTAP2_ERR_KEY_STORE_FULL: u8 = 0x28;
pub const CTAP2_ERR_CREDENTIAL_EXCLUDED: u8 = 0x19;
#[allow(dead_code)]
pub const CTAP2_ERR_OPERATION_DENIED: u8 = 0x27;
pub const CTAP2_ERR_NO_CREDENTIALS: u8 = 0x2E;
pub const CTAP2_ERR_PIN_INVALID: u8 = 0x31;
pub const CTAP2_ERR_PIN_BLOCKED: u8 = 0x32;
pub const CTAP2_ERR_PIN_AUTH_INVALID: u8 = 0x33;
pub const CTAP2_ERR_PIN_NOT_SET: u8 = 0x35;
pub const CTAP2_ERR_PIN_POLICY_VIOLATION: u8 = 0x37;
pub const CTAP2_ERR_USER_ACTION_TIMEOUT: u8 = 0x2F;
pub const CTAP2_ERR_NOT_ALLOWED: u8 = 0x30;
pub const CTAP2_ERR_KEEPALIVE_CANCEL: u8 = 0x2D;
pub const CTAP2_ERR_OTHER: u8 = 0x7F;
#[allow(dead_code)]
pub const CTAP2_ERR_PUAT_REQUIRED: u8 = CTAP2_ERR_PIN_REQUIRED;

const CTAP_CMD_MAKE_CREDENTIAL: u8 = 0x01;
const CTAP_CMD_GET_ASSERTION: u8 = 0x02;
const CTAP_CMD_GET_INFO: u8 = 0x04;
const CTAP_CMD_CLIENT_PIN: u8 = 0x06;
const CTAP_CMD_RESET: u8 = 0x07;
const CTAP_CMD_GET_NEXT_ASSERTION: u8 = 0x08;

// Authenticator Data Flags (WebAuthn §6.1 Table 5)
// See: WEBAUTHN_COMPLIANCE.md §1.1 for detailed flag analysis
const AUTH_DATA_FLAG_UP: u8 = 0x01; // Bit 0: User Present
const AUTH_DATA_FLAG_UV: u8 = 0x04; // Bit 2: User Verified (PIN/biometric)
const AUTH_DATA_FLAG_AT: u8 = 0x40; // Bit 6: Attested Credential Data included
// MISSING FLAGS (not implemented):
// const AUTH_DATA_FLAG_BE: u8 = 0x08;  // Bit 3: Backup Eligible (multi-device credential)
// const AUTH_DATA_FLAG_BS: u8 = 0x10;  // Bit 4: Backup State (currently backed up)
// const AUTH_DATA_FLAG_ED: u8 = 0x80;  // Bit 7: Extension Data included
// TODO: Implement ED flag when extension processing is added (§9)

// AAGUID: first 16 bytes of the commit SHA that the `latest_release` git tag
// points to.  Generated at build time by build.rs into $OUT_DIR/aaguid.rs.
// Identical for every device flashed from the same release — model-constant
// per the WebAuthn/CTAP2 spec (§6.1).
const DEVICE_AAGUID: [u8; 16] = include!(concat!(env!("OUT_DIR"), "/aaguid.rs"));

#[repr(C, packed)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct CredentialRecord {
    cred_hash: [u8; 32],
    rp_id_hash: [u8; 32],
    algorithm: i32,
    private_key: [u8; 32],
    reserved: [u8; 4],
}

const CREDENTIAL_RECORD_SIZE: usize = 104;

impl CredentialRecord {
    fn to_bytes(self) -> [u8; CREDENTIAL_RECORD_SIZE] {
        let mut out = [0u8; CREDENTIAL_RECORD_SIZE];
        out[0..32].copy_from_slice(&self.cred_hash);
        out[32..64].copy_from_slice(&self.rp_id_hash);
        out[64..68].copy_from_slice(&self.algorithm.to_be_bytes());
        out[68..100].copy_from_slice(&self.private_key);
        out[100..104].copy_from_slice(&self.reserved);
        out
    }

    fn from_slice(data: &[u8]) -> Option<Self> {
        if data.len() >= CREDENTIAL_RECORD_SIZE {
            let mut cred_hash = [0u8; 32];
            cred_hash.copy_from_slice(&data[0..32]);
            let mut rp_id_hash = [0u8; 32];
            rp_id_hash.copy_from_slice(&data[32..64]);
            let mut alg_bytes = [0u8; 4];
            alg_bytes.copy_from_slice(&data[64..68]);
            let algorithm = i32::from_be_bytes(alg_bytes);
            let mut private_key = [0u8; 32];
            private_key.copy_from_slice(&data[68..100]);
            let mut reserved = [0u8; 4];
            reserved.copy_from_slice(&data[100..CREDENTIAL_RECORD_SIZE]);
            return Some(Self {
                cred_hash,
                rp_id_hash,
                algorithm,
                private_key,
                reserved,
            });
        }
        if data.len() >= 96 {
            let mut cred_hash = [0u8; 32];
            cred_hash.copy_from_slice(&data[0..32]);
            let mut private_key = [0u8; 32];
            private_key.copy_from_slice(&data[32..64]);
            let mut rp_id_hash = [0u8; 32];
            rp_id_hash.copy_from_slice(&data[64..96]);
            return Some(Self {
                cred_hash,
                rp_id_hash,
                algorithm: SupportedAlg::Es256.cose_alg_id(),
                private_key,
                reserved: [0u8; 4],
            });
        }
        None
    }
}

pub struct Ctap {
    user_present: bool,
    pending_assertions: Vec<Vec<u8, 64>, 8>,
    pending_client_data_hash: Option<[u8; 32]>,
    pending_up: bool,
    pending_uv_verified: bool,
}

impl Ctap {
    pub fn new() -> Self {
        Self {
            user_present: false,
            pending_assertions: Vec::new(),
            pending_client_data_hash: None,
            pending_up: false,
            pending_uv_verified: false,
        }
    }

    pub fn set_user_present(&mut self, present: bool) {
        self.user_present = present;
    }

    pub fn handle_cbor(
        &mut self,
        payload: &[u8],
        storage: &mut Storage,
        rng: &mut RngProvider,
        current_time: Instant,
    ) -> Vec<u8, 512> {
        let mut out = Vec::new();
        if payload.is_empty() {
            warn!("CTAP: empty CBOR payload");
            let _ = out.push(CTAP2_ERR_INVALID_LENGTH);
            return out;
        }

        let cmd = payload[0];
        debug!("CTAP: cmd={=u8} len={=usize}", cmd, payload.len());
        match cmd {
            CTAP_CMD_MAKE_CREDENTIAL => {
                // authenticatorMakeCredential
                match self.make_credential(&payload[1..], storage, rng, current_time) {
                    Ok(response) => {
                        let _ = out.push(CTAP2_OK);
                        let _ = out.extend_from_slice(&response);
                    }
                    Err(err) => {
                        let _ = out.push(err);
                    }
                }
            }
            CTAP_CMD_GET_ASSERTION => {
                // authenticatorGetAssertion
                match self.get_assertion(&payload[1..], storage, current_time) {
                    Ok(response) => {
                        let _ = out.push(CTAP2_OK);
                        let _ = out.extend_from_slice(&response);
                    }
                    Err(err) => {
                        let _ = out.push(err);
                    }
                }
            }
            CTAP_CMD_GET_NEXT_ASSERTION => match self.get_next_assertion(storage) {
                Ok(response) => {
                    let _ = out.push(CTAP2_OK);
                    let _ = out.extend_from_slice(&response);
                }
                Err(err) => {
                    let _ = out.push(err);
                }
            },
            CTAP_CMD_GET_INFO => {
                // authenticatorGetInfo
                let _ = out.push(CTAP2_OK);
                let mut info = Vec::<u8, 256>::new();
                if GetInfoResponse::from_storage(storage)
                    .encode(&mut info)
                    .is_ok()
                {
                    let _ = out.extend_from_slice(info.as_slice());
                } else {
                    let _ = out.push(CTAP2_ERR_INVALID_CBOR);
                }
            }
            CTAP_CMD_CLIENT_PIN => match self.client_pin(&payload[1..], storage, rng, current_time)
            {
                Ok(response) => {
                    let _ = out.push(CTAP2_OK);
                    let _ = out.extend_from_slice(&response);
                }
                Err(err) => {
                    let _ = out.push(err);
                }
            },
            CTAP_CMD_RESET => match self.reset(storage) {
                Ok(response) => {
                    let _ = out.push(CTAP2_OK);
                    let _ = out.extend_from_slice(&response);
                }
                Err(err) => {
                    let _ = out.push(err);
                }
            },
            _ => {
                let _ = out.push(CTAP2_ERR_INVALID_COMMAND);
            }
        }
        out
    }

    fn make_credential(
        &self,
        cbor_data: &[u8],
        storage: &mut Storage,
        rng: &mut RngProvider,
        current_time: Instant,
    ) -> Result<Vec<u8, 512>, u8> {
        let mut decoder = Decoder::new(cbor_data);
        let request = parse_make_credential(&mut decoder).ok_or(CTAP2_ERR_INVALID_CBOR)?;

        // §6.1 step 6: Handle empty-pinAuth probes BEFORE the UP check.
        // Chrome sends makeCredential with zero-length pinAuth to test whether
        // a PIN is set. This must return 0x35/0x33 immediately, without
        // requiring user presence.
        let uv_verified = verify_pin_auth(
            storage,
            &request.client_data_hash,
            request.pin_auth.as_deref(),
            request.pin_protocol,
            0x01, // mc permission required for makeCredential
            request.rp_id.as_slice(),
            request.options.uv == Some(true),
            current_time,
        )?;

        debug!(
            "CTAP: makeCredential options rk={=?} up={=?} uv={=?}",
            request.options.rk, request.options.up, request.options.uv
        );
        let algorithm = request.algorithm.ok_or(CTAP2_ERR_UNSUPPORTED_ALGORITHM)?;
        // UV was requested but no PIN is set, so it cannot be satisfied (§6.1).
        if request.options.uv == Some(true) && !storage.pin_set() {
            warn!("CTAP: uv=true requested but no PIN set — INVALID_OPTION");
            return Err(CTAP2_ERR_INVALID_OPTION);
        }
        // Discoverable credentials are not supported; creating a normal one
        // instead would break the login later.
        if request.options.rk == Some(true) {
            return Err(CTAP2_ERR_UNSUPPORTED_OPTION);
        }
        if request.options.up == Some(false) {
            return Err(CTAP2_ERR_INVALID_OPTION);
        }

        // UP check comes last so that probes and invalid requests don't
        // consume a button press.
        if !self.user_present {
            warn!("CTAP: makeCredential denied (no user presence)");
            return Err(CTAP2_ERR_UP_REQUIRED);
        }

        let rp_id_hash = sha256(&request.rp_id);
        for exclude_id in request.exclude_list.iter() {
            // Only credentials of this relying party count.
            if find_record(storage, exclude_id, &rp_id_hash)?.is_some() {
                return Err(CTAP2_ERR_CREDENTIAL_EXCLUDED);
            }
        }

        let cred_id = self.generate_credential_id(
            &request.client_data_hash,
            &rp_id_hash,
            request.user_id.as_slice(),
            algorithm,
        );
        let private_key = generate_private_key(algorithm, rng)?;
        let key_material = match algorithm {
            SupportedAlg::Es256 => {
                let signing_key = SigningKey::from_bytes(&private_key.into())
                    .map_err(|_| CTAP2_ERR_INVALID_CBOR)?;
                PublicKeyMaterial::Es256(signing_key.verifying_key().clone())
            }
            SupportedAlg::Ed25519 => {
                let signing_key = Ed25519SigningKey::from_bytes(&private_key);
                PublicKeyMaterial::Ed25519(signing_key.verifying_key())
            }
        };

        // Store credential record: hash(cred_id) || private_key || rp_id_hash
        let cred_hash = sha256(cred_id.as_slice());
        let record = CredentialRecord {
            cred_hash,
            rp_id_hash,
            algorithm: algorithm.cose_alg_id(),
            private_key,
            reserved: [0u8; 4],
        };
        storage
            .store_credential(&record.to_bytes(), rng)
            .map_err(|err| match err {
                crate::storage::StorageError::StorageFull => CTAP2_ERR_KEY_STORE_FULL,
                _ => CTAP2_ERR_INVALID_CBOR,
            })?;

        let sign_count = storage.next_sign_count();
        let mut response = Vec::<u8, 512>::new();
        let _ = self.build_make_credential_response(
            &mut response,
            &cred_id,
            &rp_id_hash,
            &key_material,
            algorithm,
            sign_count,
            uv_verified,
        );
        Ok(response)
    }

    fn get_assertion(
        &mut self,
        cbor_data: &[u8],
        storage: &mut Storage,
        current_time: Instant,
    ) -> Result<Vec<u8, 512>, u8> {
        self.pending_assertions.clear();
        self.pending_client_data_hash = None;
        self.pending_uv_verified = false;

        let mut decoder = Decoder::new(cbor_data);
        let request = parse_get_assertion(&mut decoder).ok_or(CTAP2_ERR_INVALID_CBOR)?;

        // §6.2 step 6: Handle empty-pinAuth probes BEFORE the UP check.
        let uv_verified = verify_pin_auth(
            storage,
            &request.client_data_hash,
            request.pin_auth.as_deref(),
            request.pin_protocol,
            0x02, // ga permission required for getAssertion
            request.rp_id.as_slice(),
            request.options.uv == Some(true),
            current_time,
        )?;

        debug!(
            "CTAP: getAssertion options rk={=?} up={=?} uv={=?}",
            request.options.rk, request.options.up, request.options.uv
        );
        // UV was requested but no PIN is set, so it cannot be satisfied (§6.2).
        if request.options.uv == Some(true) && !storage.pin_set() {
            warn!("CTAP: uv=true requested but no PIN set — INVALID_OPTION");
            return Err(CTAP2_ERR_INVALID_OPTION);
        }
        if request.options.rk.is_some() {
            return Err(CTAP2_ERR_UNSUPPORTED_OPTION);
        }

        // up=false is a silent check whether the credential exists; the
        // response then has the UP flag cleared.
        let up = request.options.up != Some(false);
        if up && !self.user_present {
            warn!("CTAP: getAssertion denied (no user presence)");
            return Err(CTAP2_ERR_UP_REQUIRED);
        }

        if request.allow_list.is_empty() {
            return Err(CTAP2_ERR_NO_CREDENTIALS);
        }

        let rp_id_hash = sha256(request.rp_id.as_slice());

        let mut matches: Vec<Vec<u8, 64>, 8> = Vec::new();
        for cred_id in request.allow_list.iter() {
            if let Some(stored) = storage
                .find_credential(cred_id)
                .map_err(|_| CTAP2_ERR_INVALID_CBOR)?
            {
                if let Some(rec) = CredentialRecord::from_slice(stored.as_slice()) {
                    if rec.rp_id_hash == rp_id_hash {
                        let mut id_copy = Vec::<u8, 64>::new();
                        let _ = id_copy.extend_from_slice(cred_id);
                        let _ = matches.push(id_copy);
                    }
                }
            }
        }

        if matches.is_empty() {
            return Err(CTAP2_ERR_NO_CREDENTIALS);
        }

        let total = matches.len() as u8;
        let cred_id = matches[0].as_slice();

        let stored = storage
            .find_credential(cred_id)
            .map_err(|_| CTAP2_ERR_INVALID_CBOR)?
            .ok_or(CTAP2_ERR_NO_CREDENTIALS)?;

        let record =
            CredentialRecord::from_slice(stored.as_slice()).ok_or(CTAP2_ERR_INVALID_CBOR)?;
        let algorithm =
            SupportedAlg::from_cose_id(record.algorithm).ok_or(CTAP2_ERR_INVALID_CBOR)?;
        let private_key = record.private_key;

        let mut auth_data = Vec::<u8, 256>::new();
        let sign_count = storage.next_sign_count();
        let _ = self.build_authenticator_data(
            &mut auth_data,
            false,
            &rp_id_hash,
            sign_count,
            up,
            uv_verified,
        );

        let mut to_sign = Vec::<u8, 512>::new();
        let _ = to_sign.extend_from_slice(&auth_data);
        let _ = to_sign.extend_from_slice(&request.client_data_hash);
        let mut signature_bytes = Vec::<u8, 128>::new();
        match algorithm {
            SupportedAlg::Es256 => {
                let signing_key = SigningKey::from_bytes(&private_key.into())
                    .map_err(|_| CTAP2_ERR_INVALID_CBOR)?;
                let signature: Signature = signing_key.sign(&to_sign);
                let sig_der = signature.to_der();
                signature_bytes
                    .extend_from_slice(sig_der.as_bytes())
                    .map_err(|_| CTAP2_ERR_INVALID_CBOR)?;
            }
            SupportedAlg::Ed25519 => {
                let signing_key = Ed25519SigningKey::from_bytes(&private_key);
                let sig: Ed25519Signature = signing_key.sign(&to_sign);
                signature_bytes
                    .extend_from_slice(&sig.to_bytes())
                    .map_err(|_| CTAP2_ERR_INVALID_CBOR)?;
            }
        }

        let mut response = Vec::<u8, 512>::new();
        let _ = self.build_get_assertion_response(
            &mut response,
            cred_id,
            &auth_data,
            signature_bytes.as_slice(),
            total,
        );

        self.pending_assertions.clear();
        for extra in matches.iter().skip(1) {
            let mut copy = Vec::<u8, 64>::new();
            let _ = copy.extend_from_slice(extra.as_slice());
            let _ = self.pending_assertions.push(copy);
        }
        if self.pending_assertions.is_empty() {
            self.pending_client_data_hash = None;
            self.pending_uv_verified = false;
        } else {
            self.pending_client_data_hash = Some(request.client_data_hash);
            self.pending_up = up;
            self.pending_uv_verified = uv_verified;
        }

        Ok(response)
    }

    fn get_next_assertion(&mut self, storage: &mut Storage) -> Result<Vec<u8, 512>, u8> {
        if self.pending_up && !self.user_present {
            warn!("CTAP: getNextAssertion denied (no user presence)");
            return Err(CTAP2_ERR_UP_REQUIRED);
        }

        let client_data_hash = self.pending_client_data_hash.ok_or(CTAP2_ERR_NOT_ALLOWED)?;

        let next_id = self.pending_assertions.pop().ok_or(CTAP2_ERR_NOT_ALLOWED)?;

        let stored = storage
            .find_credential(next_id.as_slice())
            .map_err(|_| CTAP2_ERR_INVALID_CBOR)?
            .ok_or(CTAP2_ERR_NO_CREDENTIALS)?;

        let record =
            CredentialRecord::from_slice(stored.as_slice()).ok_or(CTAP2_ERR_INVALID_CBOR)?;
        let algorithm =
            SupportedAlg::from_cose_id(record.algorithm).ok_or(CTAP2_ERR_INVALID_CBOR)?;
        let private_key = record.private_key;
        let rp_id_hash = record.rp_id_hash;

        let mut auth_data = Vec::<u8, 256>::new();
        let sign_count = storage.next_sign_count();
        let uv_verified = self.pending_uv_verified;
        let _ = self.build_authenticator_data(
            &mut auth_data,
            false,
            &rp_id_hash,
            sign_count,
            self.pending_up,
            uv_verified,
        );

        let mut to_sign = Vec::<u8, 512>::new();
        let _ = to_sign.extend_from_slice(&auth_data);
        let _ = to_sign.extend_from_slice(&client_data_hash);
        let mut signature_bytes = Vec::<u8, 128>::new();
        match algorithm {
            SupportedAlg::Es256 => {
                let signing_key = SigningKey::from_bytes(&private_key.into())
                    .map_err(|_| CTAP2_ERR_INVALID_CBOR)?;
                let signature: Signature = signing_key.sign(&to_sign);
                let sig_der = signature.to_der();
                signature_bytes
                    .extend_from_slice(sig_der.as_bytes())
                    .map_err(|_| CTAP2_ERR_INVALID_CBOR)?;
            }
            SupportedAlg::Ed25519 => {
                let signing_key = Ed25519SigningKey::from_bytes(&private_key);
                let sig: Ed25519Signature = signing_key.sign(&to_sign);
                signature_bytes
                    .extend_from_slice(&sig.to_bytes())
                    .map_err(|_| CTAP2_ERR_INVALID_CBOR)?;
            }
        }

        let mut response = Vec::<u8, 512>::new();
        let remaining = self.pending_assertions.len() as u8 + 1;
        let _ = self.build_get_assertion_response(
            &mut response,
            next_id.as_slice(),
            &auth_data,
            signature_bytes.as_slice(),
            remaining,
        );

        if self.pending_assertions.is_empty() {
            self.pending_client_data_hash = None;
            self.pending_uv_verified = false;
        }

        Ok(response)
    }

    fn reset(&self, storage: &mut Storage) -> Result<Vec<u8, 512>, u8> {
        if !self.user_present {
            warn!("CTAP: reset denied (no user presence)");
            return Err(CTAP2_ERR_UP_REQUIRED);
        }
        // The CTAP spec requires a 10-second window after power-up for reset
        info!("CTAP: Performing authenticator reset");
        storage.reset_all().map_err(|_| CTAP2_ERR_INVALID_CBOR)?;
        // The security core writes the change to flash before it sends the response.
        info!(
            "CTAP: Reset completed (marked dirty for flush), credential_count={}",
            storage.credential_count()
        );
        Ok(Vec::new())
    }

    fn client_pin(
        &self,
        cbor_data: &[u8],
        storage: &mut Storage,
        rng: &mut RngProvider,
        current_time: Instant,
    ) -> Result<Vec<u8, 512>, u8> {
        let mut decoder = Decoder::new(cbor_data);
        let request = parse_client_pin(&mut decoder).ok_or(CTAP2_ERR_INVALID_CBOR)?;

        if request.pin_protocol != 1 {
            return Err(CTAP2_ERR_INVALID_COMMAND);
        }

        info!("CTAP: clientPIN sub_command={=u8}", request.sub_command);

        match request.sub_command {
            0x01 => {
                // getRetries
                let mut out = Vec::<u8, 512>::new();
                out.push_map_start(1).map_err(|_| CTAP2_ERR_INVALID_CBOR)?;
                out.push_kv(0x03, |out| out.push_tiny(storage.pin_retries()))
                    .map_err(|_| CTAP2_ERR_INVALID_CBOR)?;
                Ok(out)
            }
            0x02 => {
                // getKeyAgreement
                // Ephemeral key straight from the device CSPRNG (TRNG-seeded).
                let secret =
                    SecretKey::try_generate_from_rng(rng).map_err(|_| CTAP2_ERR_INVALID_CBOR)?;
                let public = secret.public_key();
                let mut out = Vec::<u8, 512>::new();
                out.push_map_start(1).map_err(|_| CTAP2_ERR_INVALID_CBOR)?;
                out.push_kv(0x01, |out| {
                    let mut cose_vec = Vec::<u8, 128>::new();
                    if build_cose_key(
                        &mut cose_vec,
                        &PublicKeyMaterial::Es256(VerifyingKey::from(&public)),
                        SupportedAlg::Es256,
                    )
                    .is_err()
                    {
                        return Err(());
                    }
                    out.extend_from_slice(&cose_vec).map_err(|_| ())?;
                    Ok(())
                })
                .map_err(|_| CTAP2_ERR_INVALID_CBOR)?;
                storage.set_key_agreement_private(secret.to_bytes().into());
                Ok(out)
            }
            0x03 => {
                // setPIN
                if storage.pin_set() {
                    return Err(CTAP2_ERR_PIN_AUTH_INVALID);
                }
                let new_pin_enc = request.new_pin_enc.ok_or(CTAP2_ERR_INVALID_CBOR)?;
                let pin_auth = request.pin_auth.ok_or(CTAP2_ERR_INVALID_CBOR)?;
                let key_agreement = request.key_agreement.ok_or(CTAP2_ERR_INVALID_CBOR)?;
                let shared = derive_shared_secret(storage, &key_agreement)?;

                let expected = hmac_sha256_first_16(&shared, new_pin_enc.as_slice());
                if expected != pin_auth.as_slice() {
                    return Err(CTAP2_ERR_PIN_AUTH_INVALID);
                }

                let mut pin_buf = new_pin_enc.clone();
                aes256_cbc_decrypt(&shared, pin_buf.as_mut_slice())
                    .map_err(|_| CTAP2_ERR_INVALID_CBOR)?;
                let pin = strip_zero_padding(pin_buf.as_slice());
                if pin.len() < 4 || pin.len() > 63 {
                    return Err(CTAP2_ERR_PIN_POLICY_VIOLATION);
                }

                let pin_hash = sha256(pin);
                let mut pin_hash_16 = [0u8; 16];
                pin_hash_16.copy_from_slice(&pin_hash[..16]);
                storage.set_pin_hash(pin_hash_16);
                storage.reset_pin_retries();

                let mut token = [0u8; 32];
                rng.fill(&mut token).map_err(|_| CTAP2_ERR_INVALID_CBOR)?;
                // setPIN does not start a timed session; pass None so the token
                // has no expiry until the client calls getPinToken.
                storage.set_pin_token(token, None);

                Ok(Vec::new())
            }
            0x04 => {
                // changePIN (CTAP2.2 §6.5.5.6)
                if !storage.pin_set() {
                    return Err(CTAP2_ERR_PIN_NOT_SET);
                }
                let new_pin_enc = request.new_pin_enc.ok_or(CTAP2_ERR_INVALID_CBOR)?;
                let pin_hash_enc = request.pin_hash_enc.ok_or(CTAP2_ERR_INVALID_CBOR)?;
                let pin_auth = request.pin_auth.ok_or(CTAP2_ERR_INVALID_CBOR)?;
                let key_agreement = request.key_agreement.ok_or(CTAP2_ERR_INVALID_CBOR)?;
                let shared = derive_shared_secret(storage, &key_agreement)?;

                if storage.pin_retries() == 0 {
                    return Err(CTAP2_ERR_PIN_BLOCKED);
                }

                // Verify pinUvAuthParam = authenticate(shared, newPinEnc || pinHashEnc)
                let mut auth_data = Vec::<u8, 128>::new();
                auth_data
                    .extend_from_slice(new_pin_enc.as_slice())
                    .map_err(|_| CTAP2_ERR_INVALID_CBOR)?;
                auth_data
                    .extend_from_slice(pin_hash_enc.as_slice())
                    .map_err(|_| CTAP2_ERR_INVALID_CBOR)?;
                let expected = hmac_sha256_first_16(&shared, auth_data.as_slice());
                if expected != pin_auth.as_slice() {
                    return Err(CTAP2_ERR_PIN_AUTH_INVALID);
                }

                // Decrement retries before verifying old PIN
                storage.decrement_pin_retries();

                // Verify old PIN hash
                let mut hash_buf = pin_hash_enc.clone();
                aes256_cbc_decrypt(&shared, hash_buf.as_mut_slice())
                    .map_err(|_| CTAP2_ERR_INVALID_CBOR)?;
                let stored_hash = storage.pin_hash().ok_or(CTAP2_ERR_PIN_NOT_SET)?;
                if &hash_buf.as_slice()[..16] != stored_hash.as_slice() {
                    storage.invalidate_pin_token();
                    if storage.pin_retries() == 0 {
                        return Err(CTAP2_ERR_PIN_BLOCKED);
                    }
                    return Err(CTAP2_ERR_PIN_INVALID);
                }

                // Old PIN verified — reset retries
                storage.reset_pin_retries();

                // Decrypt and validate new PIN
                let mut pin_buf = new_pin_enc.clone();
                aes256_cbc_decrypt(&shared, pin_buf.as_mut_slice())
                    .map_err(|_| CTAP2_ERR_INVALID_CBOR)?;
                let new_pin = strip_zero_padding(pin_buf.as_slice());
                if new_pin.len() < 4 || new_pin.len() > 63 {
                    return Err(CTAP2_ERR_PIN_POLICY_VIOLATION);
                }

                // Store new PIN hash
                let new_pin_hash = sha256(new_pin);
                let mut new_pin_hash_16 = [0u8; 16];
                new_pin_hash_16.copy_from_slice(&new_pin_hash[..16]);
                storage.set_pin_hash(new_pin_hash_16);

                // Invalidate all existing tokens (CTAP2.2 §6.5.5.6 step 13)
                storage.invalidate_pin_token();

                info!("CTAP: PIN changed successfully");
                Ok(Vec::new())
            }
            0x05 => {
                // getPinToken
                let pin_hash_enc = request.pin_hash_enc.ok_or(CTAP2_ERR_INVALID_CBOR)?;
                let key_agreement = request.key_agreement.ok_or(CTAP2_ERR_INVALID_CBOR)?;
                let shared = derive_shared_secret(storage, &key_agreement)?;

                if !storage.pin_set() {
                    return Err(CTAP2_ERR_PIN_NOT_SET);
                }

                if storage.pin_retries() == 0 {
                    return Err(CTAP2_ERR_PIN_BLOCKED);
                }

                // Decrement retries before verifying the PIN
                storage.decrement_pin_retries();

                let mut hash_buf = pin_hash_enc.clone();
                aes256_cbc_decrypt(&shared, hash_buf.as_mut_slice())
                    .map_err(|_| CTAP2_ERR_INVALID_CBOR)?;
                let pin_hash = storage.pin_hash().ok_or(CTAP2_ERR_PIN_NOT_SET)?;
                if &hash_buf.as_slice()[..16] != pin_hash.as_slice() {
                    // Invalidate the current token on any wrong-PIN attempt so
                    // it cannot be used for protected operations until the client
                    // successfully calls getPinToken again.
                    storage.invalidate_pin_token();
                    if storage.pin_retries() == 0 {
                        return Err(CTAP2_ERR_PIN_BLOCKED);
                    }
                    return Err(CTAP2_ERR_PIN_INVALID);
                }
                storage.reset_pin_retries();

                // Rotate the token on each successful getPinToken call so that
                // each authenticated session gets a fresh, unique token.
                let mut new_token = [0u8; 32];
                rng.fill(&mut new_token)
                    .map_err(|_| CTAP2_ERR_INVALID_CBOR)?;
                // Record the issue timestamp so verify_pin_auth can enforce the
                // 10-minute expiry window (CTAP 2.1 §6.5.5.7).
                storage.set_pin_token(new_token, Some(current_time));
                // getPinToken (legacy) grants all permissions implicitly
                storage.set_token_permissions(0xFF, None);

                let token = storage.pin_token();
                let mut token_enc = Vec::<u8, 64>::new();
                token_enc
                    .extend_from_slice(&token)
                    .map_err(|_| CTAP2_ERR_INVALID_CBOR)?;
                aes256_cbc_encrypt(&shared, token_enc.as_mut_slice())
                    .map_err(|_| CTAP2_ERR_INVALID_CBOR)?;

                let mut out = Vec::<u8, 512>::new();
                out.push_map_start(1).map_err(|_| CTAP2_ERR_INVALID_CBOR)?;
                out.push_kv(0x02, |out| out.push_bytes(token_enc.as_slice()))
                    .map_err(|_| CTAP2_ERR_INVALID_CBOR)?;
                Ok(out)
            }
            0x09 => {
                // getPinUvAuthTokenUsingPinWithPermissions (CTAP2.1 §6.5.5.7.2)
                let pin_hash_enc = request.pin_hash_enc.ok_or(CTAP2_ERR_INVALID_CBOR)?;
                let key_agreement = request.key_agreement.ok_or(CTAP2_ERR_INVALID_CBOR)?;
                let permissions = request.permissions.ok_or(CTAP2_ERR_INVALID_CBOR)?;
                if permissions == 0 {
                    return Err(CTAP2_ERR_INVALID_CBOR);
                }
                let shared = derive_shared_secret(storage, &key_agreement)?;

                if !storage.pin_set() {
                    return Err(CTAP2_ERR_PIN_NOT_SET);
                }
                if storage.pin_retries() == 0 {
                    return Err(CTAP2_ERR_PIN_BLOCKED);
                }

                storage.decrement_pin_retries();

                let mut hash_buf = pin_hash_enc.clone();
                aes256_cbc_decrypt(&shared, hash_buf.as_mut_slice())
                    .map_err(|_| CTAP2_ERR_INVALID_CBOR)?;
                let pin_hash = storage.pin_hash().ok_or(CTAP2_ERR_PIN_NOT_SET)?;
                if &hash_buf.as_slice()[..16] != pin_hash.as_slice() {
                    storage.invalidate_pin_token();
                    if storage.pin_retries() == 0 {
                        return Err(CTAP2_ERR_PIN_BLOCKED);
                    }
                    return Err(CTAP2_ERR_PIN_INVALID);
                }
                storage.reset_pin_retries();

                // Generate fresh token with requested permissions
                let mut new_token = [0u8; 32];
                rng.fill(&mut new_token)
                    .map_err(|_| CTAP2_ERR_INVALID_CBOR)?;
                storage.set_pin_token(new_token, Some(current_time));

                // Associate permissions and optional RP ID
                let rp_id_hash = request.rp_id.as_ref().map(|id| sha256(id.as_slice()));
                storage.set_token_permissions(permissions, rp_id_hash);

                let token = storage.pin_token();
                let mut token_enc = Vec::<u8, 64>::new();
                token_enc
                    .extend_from_slice(&token)
                    .map_err(|_| CTAP2_ERR_INVALID_CBOR)?;
                aes256_cbc_encrypt(&shared, token_enc.as_mut_slice())
                    .map_err(|_| CTAP2_ERR_INVALID_CBOR)?;

                let mut out = Vec::<u8, 512>::new();
                out.push_map_start(1).map_err(|_| CTAP2_ERR_INVALID_CBOR)?;
                out.push_kv(0x02, |out| out.push_bytes(token_enc.as_slice()))
                    .map_err(|_| CTAP2_ERR_INVALID_CBOR)?;
                Ok(out)
            }
            _ => Err(CTAP2_ERR_INVALID_COMMAND),
        }
    }

    fn generate_credential_id(
        &self,
        client_data_hash: &[u8; 32],
        rp_id_hash: &[u8; 32],
        user_id: &[u8],
        algorithm: SupportedAlg,
    ) -> Vec<u8, 64> {
        let mut hasher = Sha256::new();
        hasher.update(client_data_hash);
        hasher.update(rp_id_hash);
        hasher.update(user_id);
        hasher.update(algorithm.cose_alg_id().to_be_bytes());
        let result = hasher.finalize();

        let mut cred_id = Vec::new();
        let _ = cred_id.extend_from_slice(&result);
        cred_id
    }

    fn build_authenticator_data(
        &self,
        out: &mut Vec<u8, 256>,
        include_attested_cred: bool,
        rp_id_hash: &[u8; 32],
        sign_count: u32,
        user_present: bool,
        uv_verified: bool,
    ) -> Result<(), ()> {
        out.extend_from_slice(rp_id_hash).map_err(|_| ())?;

        // Flags byte: UP=button pressed, UV=pin verified, AT=include_attested_cred
        let flags = if user_present {
            AUTH_DATA_FLAG_UP
        } else {
            0x00
        } | if uv_verified { AUTH_DATA_FLAG_UV } else { 0x00 }
            | if include_attested_cred {
                AUTH_DATA_FLAG_AT
            } else {
                0x00
            };
        out.push(flags).map_err(|_| ())?;

        // Signature counter (4 bytes)
        out.extend_from_slice(&sign_count.to_be_bytes())
            .map_err(|_| ())?;

        Ok(())
    }

    fn build_make_credential_response(
        &self,
        out: &mut Vec<u8, 512>,
        cred_id: &[u8],
        rp_id_hash: &[u8; 32],
        public_key: &PublicKeyMaterial,
        algorithm: SupportedAlg,
        sign_count: u32,
        uv_verified: bool,
    ) -> Result<(), ()> {
        // Simplified CBOR response (manual encoding)
        // Map with 3 elements
        out.push_map_start(3)?;

        // Key 1: fmt (attestation format)
        out.push_kv(0x01, |out| out.push_text("none"))?;

        // Key 2: authData
        out.push_kv(0x02, |out| {
            let mut auth_data = Vec::<u8, 256>::new();
            self.build_authenticator_data(
                &mut auth_data,
                true,
                rp_id_hash,
                sign_count,
                true, // makeCredential always needs the button
                uv_verified,
            )?;

            // Attested credential data: AAGUID + credIdLen + credId + COSE key
            // WebAuthn §6.5.1: AAGUID identifies the authenticator model.
            // Value = first 16 bytes of the `latest_release` git tag commit SHA,
            // embedded at compile time.  Consistent across all devices built from
            // the same release.
            auth_data
                .extend_from_slice(&DEVICE_AAGUID)
                .map_err(|_| ())?;
            let cred_len = cred_id.len() as u16;
            auth_data
                .extend_from_slice(&cred_len.to_be_bytes())
                .map_err(|_| ())?;
            auth_data.extend_from_slice(cred_id).map_err(|_| ())?;

            let mut cose_key_vec = Vec::<u8, 128>::new();
            if build_cose_key(&mut cose_key_vec, public_key, algorithm).is_err() {
                return Err(());
            }
            auth_data.extend_from_slice(&cose_key_vec).map_err(|_| ())?;
            // Encode as bytes
            out.push_bytes(&auth_data)
        })?;

        // Key 3: attStmt (empty map for "none" attestation)
        out.push_kv(0x03, |out| out.push_map_start(0))?;

        Ok(())
    }

    fn build_get_assertion_response(
        &self,
        out: &mut Vec<u8, 512>,
        cred_id: &[u8],
        auth_data: &[u8],
        signature: &[u8],
        num_creds: u8,
    ) -> Result<(), ()> {
        // Simplified CBOR response (manual encoding)
        // Map with 4 elements
        out.push_map_start(4)?;

        // Key 1: credential
        out.push_kv(0x01, |out| {
            out.push_map_start(2)?;
            out.push_kv_text("id", |out| out.push_bytes(cred_id))?;
            out.push_kv_text("type", |out| out.push_text("public-key"))?;
            Ok(())
        })?;

        // Key 2: authData
        out.push_kv(0x02, |out| out.push_bytes(auth_data))?;

        // Key 3: signature (algorithm-dependent encoding)
        out.push_kv(0x03, |out| out.push_bytes(signature))?;

        // Key 5: numberOfCredentials
        out.push_kv(0x05, |out| out.push_tiny(num_creds))?;

        Ok(())
    }
}

/// Relying party ID.  A domain name has at most 253 characters.
type RpId = Vec<u8, 256>;

struct MakeCredentialRequest {
    client_data_hash: [u8; 32],
    rp_id: RpId,
    user_id: Vec<u8, 64>,
    /// `None` if the authenticator supports none of the requested ones.
    algorithm: Option<SupportedAlg>,
    exclude_list: Vec<Vec<u8, 64>, 8>,
    options: RequestOptions,
    pin_auth: Option<Vec<u8, 16>>,
    pin_protocol: Option<u8>,
}

struct GetAssertionRequest {
    rp_id: RpId,
    client_data_hash: [u8; 32],
    allow_list: Vec<Vec<u8, 64>, 8>,
    options: RequestOptions,
    pin_auth: Option<Vec<u8, 16>>,
    pin_protocol: Option<u8>,
}

#[derive(Default)]
struct RequestOptions {
    rk: Option<bool>,
    up: Option<bool>,
    uv: Option<bool>,
}

struct ClientPinRequest {
    pin_protocol: u8,
    sub_command: u8,
    key_agreement: Option<PublicKey>,
    pin_auth: Option<Vec<u8, 16>>,
    new_pin_enc: Option<Vec<u8, 64>>,
    pin_hash_enc: Option<Vec<u8, 16>>,
    permissions: Option<u8>,
    rp_id: Option<RpId>,
}

fn parse_make_credential(decoder: &mut Decoder<'_>) -> Option<MakeCredentialRequest> {
    let mut client_data_hash = None;
    let mut rp_id: Option<RpId> = None;
    let mut user_id: Option<Vec<u8, 64>> = None;
    let mut pub_key_params: Vec<i32, 8> = Vec::new();
    let mut exclude_list: Vec<Vec<u8, 64>, 8> = Vec::new();
    let mut options = RequestOptions::default();
    let mut pin_auth: Option<Vec<u8, 16>> = None;
    let mut pin_protocol: Option<u8> = None;

    map_entries(decoder, |dec| {
        let key = dec.u64().ok()?;
        match key {
            0x01 => {
                let bytes = dec.bytes().ok()?;
                if bytes.len() != 32 {
                    warn!("CTAP: invalid clientDataHash length");
                    return None;
                }
                let mut hash = [0u8; 32];
                hash.copy_from_slice(bytes);
                client_data_hash = Some(hash);
            }
            0x02 => {
                rp_id = parse_rp_id(dec);
                if rp_id.is_none() {
                    warn!("CTAP: parse_rp_id failed");
                    return None;
                }
            }
            0x03 => {
                user_id = parse_user_id(dec);
                if user_id.is_none() {
                    warn!("CTAP: parse_user_id failed");
                    return None;
                }
            }
            0x04 => {
                pub_key_params = parse_pub_key_cred_params(dec);
            }
            0x05 => {
                exclude_list = parse_exclude_list(dec);
            }
            0x07 => {
                options = parse_options(dec)?;
            }
            0x08 => {
                let bytes = dec.bytes().ok()?;
                if bytes.len() != 0 && bytes.len() != 16 {
                    warn!("CTAP: invalid pinAuth length, got {}", bytes.len());
                    return None;
                }
                info!("CTAP: pinAuth length = {}", bytes.len());
                let mut v = Vec::<u8, 16>::new();
                let _ = v.extend_from_slice(bytes);
                pin_auth = Some(v);
            }
            0x09 => {
                pin_protocol = Some(dec.u8().ok()?);
            }
            _ => {
                let _ = dec.skip();
            }
        }
        Some(())
    })?;

    Some(MakeCredentialRequest {
        client_data_hash: client_data_hash?,
        rp_id: rp_id?,
        user_id: user_id?,
        algorithm: select_algorithm(&pub_key_params),
        exclude_list,
        options,
        pin_auth,
        pin_protocol,
    })
}

fn parse_pub_key_cred_params(decoder: &mut Decoder<'_>) -> Vec<i32, 8> {
    let mut algs: Vec<i32, 8> = Vec::new();
    let _ = array_entries(decoder, |dec| {
        let mut alg: Option<i32> = None;
        let mut is_public_key = false;
        map_entries(dec, |inner| {
            let key = inner.str().ok()?;
            match key {
                "alg" => {
                    alg = inner.i32().ok();
                }
                "type" => {
                    is_public_key = inner.str().ok()? == "public-key";
                }
                _ => {
                    let _ = inner.skip();
                }
            }
            Some(())
        })?;
        if is_public_key {
            if let Some(id) = alg {
                let _ = algs.push(id);
            }
        }
        Some(())
    });
    algs
}

fn select_algorithm(requested: &[i32]) -> Option<SupportedAlg> {
    if requested.is_empty() {
        return Some(SupportedAlg::Es256);
    }
    for alg in requested {
        if let Some(sel) = SupportedAlg::from_cose_id(*alg) {
            return Some(sel);
        }
    }
    None
}

fn parse_get_assertion(decoder: &mut Decoder<'_>) -> Option<GetAssertionRequest> {
    let mut rp_id: Option<RpId> = None;
    let mut client_data_hash = None;
    let mut allow_list: Vec<Vec<u8, 64>, 8> = Vec::new();
    let mut options = RequestOptions::default();
    let mut pin_auth: Option<Vec<u8, 16>> = None;
    let mut pin_protocol: Option<u8> = None;

    map_entries(decoder, |dec| {
        let key = dec.u64().ok()?;
        match key {
            0x01 => {
                let text = dec.str().ok()?;
                rp_id = Some(RpId::from_slice(text.as_bytes()).ok()?);
            }
            0x02 => {
                let bytes = dec.bytes().ok()?;
                if bytes.len() != 32 {
                    return None;
                }
                let mut hash = [0u8; 32];
                hash.copy_from_slice(bytes);
                client_data_hash = Some(hash);
            }
            0x03 => {
                allow_list = parse_allow_list(dec);
            }
            0x05 => {
                options = parse_options(dec)?;
            }
            0x06 => {
                let bytes = dec.bytes().ok()?;
                if bytes.len() != 0 && bytes.len() != 16 {
                    warn!("CTAP: invalid pinAuth length, got {}", bytes.len());
                    return None;
                }
                let mut v = Vec::<u8, 16>::new();
                let _ = v.extend_from_slice(bytes);
                pin_auth = Some(v);
            }
            0x07 => {
                pin_protocol = Some(dec.u8().ok()?);
            }
            _ => {
                let _ = dec.skip();
            }
        }
        Some(())
    })?;

    Some(GetAssertionRequest {
        rp_id: rp_id?,
        client_data_hash: client_data_hash?,
        allow_list,
        options,
        pin_auth,
        pin_protocol,
    })
}

/// Read a byte string that must be exactly `N` bytes long.
fn exact_bytes<const N: usize>(decoder: &mut Decoder<'_>) -> Option<Vec<u8, N>> {
    let bytes = decoder.bytes().ok()?;
    if bytes.len() != N {
        warn!("CTAP: expected {} bytes, got {}", N, bytes.len());
        return None;
    }
    Vec::from_slice(bytes).ok()
}

fn parse_client_pin(decoder: &mut Decoder<'_>) -> Option<ClientPinRequest> {
    let mut pin_protocol: Option<u8> = None;
    let mut sub_command: Option<u8> = None;
    let mut key_agreement: Option<PublicKey> = None;
    let mut pin_auth: Option<Vec<u8, 16>> = None;
    let mut new_pin_enc: Option<Vec<u8, 64>> = None;
    let mut pin_hash_enc: Option<Vec<u8, 16>> = None;
    let mut permissions: Option<u8> = None;
    let mut rp_id: Option<RpId> = None;

    map_entries(decoder, |dec| {
        let key = dec.u64().ok()?;
        match key {
            0x01 => {
                pin_protocol = Some(dec.u8().ok()?);
            }
            0x02 => {
                sub_command = Some(dec.u8().ok()?);
            }
            0x03 => {
                key_agreement = parse_cose_key(dec);
            }
            0x04 => {
                pin_auth = Some(exact_bytes::<16>(dec)?);
            }
            0x05 => {
                new_pin_enc = Some(exact_bytes::<64>(dec)?);
            }
            0x06 => {
                pin_hash_enc = Some(exact_bytes::<16>(dec)?);
            }
            0x09 => {
                permissions = Some(dec.u8().ok()?);
            }
            0x0A => {
                let text = dec.str().ok()?;
                rp_id = Some(RpId::from_slice(text.as_bytes()).ok()?);
            }
            _ => {
                let _ = dec.skip();
            }
        }
        Some(())
    })?;

    Some(ClientPinRequest {
        pin_protocol: pin_protocol?,
        sub_command: sub_command?,
        key_agreement,
        pin_auth,
        new_pin_enc,
        pin_hash_enc,
        permissions,
        rp_id,
    })
}

fn parse_cose_key(decoder: &mut Decoder<'_>) -> Option<PublicKey> {
    let mut x: Option<[u8; 32]> = None;
    let mut y: Option<[u8; 32]> = None;

    map_entries(decoder, |dec| {
        let key = dec.i64().ok()?;
        match key {
            -2 => {
                let bytes = dec.bytes().ok()?;
                if bytes.len() != 32 {
                    return None;
                }
                let mut buf = [0u8; 32];
                buf.copy_from_slice(bytes);
                x = Some(buf);
            }
            -3 => {
                let bytes = dec.bytes().ok()?;
                if bytes.len() != 32 {
                    return None;
                }
                let mut buf = [0u8; 32];
                buf.copy_from_slice(bytes);
                y = Some(buf);
            }
            _ => {
                let _ = dec.skip();
            }
        }
        Some(())
    })?;

    let x = x?;
    let y = y?;
    let mut buf = [0u8; 65];
    buf[0] = 0x04;
    buf[1..33].copy_from_slice(&x);
    buf[33..65].copy_from_slice(&y);
    let point = Sec1Point::from_bytes(&buf).ok()?;
    PublicKey::from_sec1_point(&point).into()
}

fn parse_rp_id(decoder: &mut Decoder<'_>) -> Option<RpId> {
    let mut rp: Option<RpId> = None;
    map_entries(decoder, |dec| {
        let key = dec.str().ok()?;
        if key == "id" {
            let text = dec.str().ok()?;
            rp = Some(RpId::from_slice(text.as_bytes()).ok()?);
        } else {
            let _ = dec.skip();
        }
        Some(())
    })?;
    rp
}

fn parse_user_id(decoder: &mut Decoder<'_>) -> Option<Vec<u8, 64>> {
    let mut user: Option<Vec<u8, 64>> = None;
    map_entries(decoder, |dec| {
        let key = dec.str().ok()?;
        if key == "id" {
            let bytes = dec.bytes().ok()?;
            user = Some(Vec::from_slice(bytes).ok()?);
        } else {
            let _ = dec.skip();
        }
        Some(())
    })?;
    user
}

fn parse_exclude_list(decoder: &mut Decoder<'_>) -> Vec<Vec<u8, 64>, 8> {
    let mut ids: Vec<Vec<u8, 64>, 8> = Vec::new();
    let _ = array_entries(decoder, |dec| {
        let mut id: Option<Vec<u8, 64>> = None;
        map_entries(dec, |inner| {
            let key = inner.str().ok()?;
            if key == "id" {
                let bytes = inner.bytes().ok()?;
                // An ID that does not fit was not made by this device.
                id = Vec::from_slice(bytes).ok();
            } else {
                let _ = inner.skip();
            }
            Some(())
        })?;
        if let Some(val) = id {
            let _ = ids.push(val);
        }
        Some(())
    });
    ids
}

fn parse_allow_list(decoder: &mut Decoder<'_>) -> Vec<Vec<u8, 64>, 8> {
    let mut ids: Vec<Vec<u8, 64>, 8> = Vec::new();
    let _ = array_entries(decoder, |dec| {
        let mut id: Option<Vec<u8, 64>> = None;
        map_entries(dec, |inner| {
            let key = inner.str().ok()?;
            if key == "id" {
                let bytes = inner.bytes().ok()?;
                // An ID that does not fit was not made by this device.
                id = Vec::from_slice(bytes).ok();
            } else {
                let _ = inner.skip();
            }
            Some(())
        })?;
        if let Some(val) = id {
            let _ = ids.push(val);
        }
        Some(())
    });
    ids
}

fn parse_options(decoder: &mut Decoder<'_>) -> Option<RequestOptions> {
    let mut rk = None;
    let mut up = None;
    let mut uv = None;
    map_entries(decoder, |dec| {
        let key = dec.str().ok()?;
        match key {
            "rk" => {
                rk = Some(dec.bool().ok()?);
            }
            "up" => {
                up = Some(dec.bool().ok()?);
            }
            "uv" => {
                uv = Some(dec.bool().ok()?);
            }
            _ => {
                let _ = dec.skip();
            }
        }
        Some(())
    })?;
    Some(RequestOptions { rk, up, uv })
}

fn map_entries(
    decoder: &mut Decoder<'_>,
    mut f: impl FnMut(&mut Decoder<'_>) -> Option<()>,
) -> Option<()> {
    match decoder.map().ok()? {
        Some(len) => {
            for _ in 0..len {
                f(decoder)?;
            }
        }
        None => loop {
            if let Ok(Type::Break) = decoder.datatype() {
                let _ = decoder.skip();
                break;
            }
            f(decoder)?;
        },
    }
    Some(())
}

fn array_entries(
    decoder: &mut Decoder<'_>,
    mut f: impl FnMut(&mut Decoder<'_>) -> Option<()>,
) -> Option<()> {
    match decoder.array().ok()? {
        Some(len) => {
            for _ in 0..len {
                f(decoder)?;
            }
        }
        None => loop {
            if let Ok(Type::Break) = decoder.datatype() {
                let _ = decoder.skip();
                break;
            }
            f(decoder)?;
        },
    }
    Some(())
}

fn sha256(data: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(data);
    let result = hasher.finalize();
    let mut hash = [0u8; 32];
    hash.copy_from_slice(&result);
    hash
}

/// Generate a random private key for a new credential.
///
/// The key exists only inside the encrypted credential record.  It must not
/// be derived from the credential ID and chip identifiers: relying parties
/// know the former and anyone holding the device can read the latter.
fn generate_private_key(algorithm: SupportedAlg, rng: &mut RngProvider) -> Result<[u8; 32], u8> {
    match algorithm {
        // Rejection-samples a valid P-256 scalar.
        SupportedAlg::Es256 => SecretKey::try_generate_from_rng(rng)
            .map(|key| key.to_bytes().into())
            .map_err(|_| CTAP2_ERR_OTHER),
        SupportedAlg::Ed25519 => {
            let mut key = [0u8; 32];
            rng.fill(&mut key).map_err(|_| CTAP2_ERR_OTHER)?;
            Ok(key)
        }
    }
}

/// Look up a credential by ID, if it belongs to the given relying party.
fn find_record(
    storage: &Storage,
    cred_id: &[u8],
    rp_id_hash: &[u8; 32],
) -> Result<Option<CredentialRecord>, u8> {
    let stored = storage
        .find_credential(cred_id)
        .map_err(|_| CTAP2_ERR_INVALID_CBOR)?;
    Ok(stored
        .and_then(|data| CredentialRecord::from_slice(&data))
        .filter(|record| record.rp_id_hash == *rp_id_hash))
}

fn verify_pin_auth(
    storage: &Storage,
    client_data_hash: &[u8; 32],
    pin_auth: Option<&[u8]>,
    pin_protocol: Option<u8>,
    required_permission: u8,
    rp_id: &[u8],
    uv_requested: bool,
    current_time: Instant,
) -> Result<bool, u8> {
    // CTAP2.2 §6.1 step 6: zero-length pinUvAuthParam is a probe from the
    // platform to determine whether PIN/UV auth is needed.
    if let Some(auth) = pin_auth {
        if auth.is_empty() {
            return if storage.pin_set() {
                warn!("CTAP: client sent empty pinAuth probe while PIN is set");
                Err(CTAP2_ERR_PIN_AUTH_INVALID)
            } else {
                warn!("CTAP: client sent empty pinAuth probe and no PIN is set");
                Err(CTAP2_ERR_PIN_NOT_SET)
            };
        }
    }

    if !storage.pin_set() {
        return Ok(false);
    }
    let pin_auth = match pin_auth {
        Some(auth) => auth,
        None if uv_requested => {
            warn!("CTAP: uv requested without pinAuth while PIN is set");
            return Err(CTAP2_ERR_PIN_REQUIRED);
        }
        // Allowed for non-discoverable credentials (`makeCredUvNotRqd`) and
        // assertions; the response has the UV flag cleared, so a relying
        // party that requires verification rejects it.
        None => return Ok(false),
    };
    if pin_protocol != Some(1) {
        warn!(
            "CTAP: client sent unsupported pinProtocol={:?}",
            pin_protocol
        );
        return Err(CTAP2_ERR_PIN_AUTH_INVALID);
    }
    // Reject stale or expired tokens.  The 10-minute expiry window is checked
    // inside is_pin_token_valid using the hardware µs timer.
    if !storage.is_pin_token_valid(current_time) {
        warn!("CTAP: PIN token expired or not issued");
        return Err(CTAP2_ERR_PIN_AUTH_INVALID);
    }
    let token = storage.pin_token();
    let expected = hmac_sha256_first_16(&token, client_data_hash.as_slice());
    if expected.as_slice() != pin_auth {
        warn!("CTAP: client sent invalid pinAuth");
        return Err(CTAP2_ERR_PIN_AUTH_INVALID);
    }
    // CTAP2.2 §6.5.5.7.1: enforce permission bit.
    if storage.token_permissions() & required_permission == 0 {
        warn!(
            "CTAP: client does not have required permission (required={:02x}, token={:02x})",
            required_permission,
            storage.token_permissions()
        );
        return Err(CTAP2_ERR_PIN_AUTH_INVALID);
    }
    // CTAP2.2 §6.5.5.7.1: if the token is RP-ID-scoped, the request must
    // target the same RP.
    if let Some(scoped_hash) = storage.token_permissions_rp_id() {
        if sha256(rp_id) != *scoped_hash {
            warn!("CTAP: client sent request for RP-ID that does not match token scope");
            return Err(CTAP2_ERR_PIN_AUTH_INVALID);
        }
    }
    Ok(true)
}

fn build_cose_key(
    out: &mut impl CborWriter,
    public_key: &PublicKeyMaterial,
    algorithm: SupportedAlg,
) -> Result<(), ()> {
    match (public_key, algorithm) {
        (PublicKeyMaterial::Es256(pk), SupportedAlg::Es256) => build_cose_key_es256(out, pk),
        (PublicKeyMaterial::Ed25519(pk), SupportedAlg::Ed25519) => build_cose_key_ed25519(out, pk),
        _ => Err(()),
    }
}

fn build_cose_key_es256(out: &mut impl CborWriter, public_key: &VerifyingKey) -> Result<(), ()> {
    let point = public_key.to_sec1_point(false);
    let zero = [0u8; 32];
    let x = point.x().map(|v| v.as_slice()).unwrap_or(&zero);
    let y = point.y().map(|v| v.as_slice()).unwrap_or(&zero);

    // map(5)
    out.push_map_start(5)?;
    // 1: 2 (kty: EC2)
    out.push_kv(1, |out| out.push_tiny(2))?;
    // 3: -7 (alg: ES256)
    out.push_kv(3, |out| out.push_i32(-7))?;
    // -1: 1 (crv: P-256)
    out.push_raw(&[0x20, 0x01])?;
    // -2: x
    out.push_raw(&[0x21])?;
    out.push_bytes(x)?;
    // -3: y
    out.push_raw(&[0x22])?;
    out.push_bytes(y)?;

    Ok(())
}

fn build_cose_key_ed25519(
    out: &mut impl CborWriter,
    public_key: &Ed25519VerifyingKey,
) -> Result<(), ()> {
    let key_bytes = public_key.to_bytes();
    // map(4)
    out.push_map_start(4)?;
    // 1: 1 (kty: OKP)
    out.push_kv(1, |out| out.push_tiny(1))?;
    // 3: -8 (alg: EdDSA)
    out.push_kv(3, |out| out.push_i32(-8))?;
    // -1: 6 (crv: Ed25519)
    out.push_raw(&[0x20, 0x06])?;
    // -2: x (public key)
    out.push_raw(&[0x21])?;
    out.push_bytes(&key_bytes)?;

    Ok(())
}

type HmacSha256 = Hmac<Sha256>;

fn derive_shared_secret(storage: &mut Storage, peer: &PublicKey) -> Result<[u8; 32], u8> {
    let priv_bytes = storage
        .take_key_agreement_private()
        .ok_or(CTAP2_ERR_PIN_AUTH_INVALID)?;
    let secret =
        SecretKey::from_bytes(&priv_bytes.into()).map_err(|_| CTAP2_ERR_PIN_AUTH_INVALID)?;
    let shared = diffie_hellman(secret.to_nonzero_scalar(), peer.as_affine());
    // PIN Protocol 1 §6.5.4.1: sharedSecret = SHA-256(x-coordinate)
    let out = sha256(shared.raw_secret_bytes().as_slice());
    Ok(out)
}

fn hmac_sha256_first_16(key: &[u8; 32], data: &[u8]) -> [u8; 16] {
    let mut mac = <HmacSha256 as hmac::KeyInit>::new_from_slice(key).expect("HMAC key length");
    mac.update(data);
    let result = mac.finalize().into_bytes();
    let mut out = [0u8; 16];
    out.copy_from_slice(&result[..16]);
    out
}

fn aes256_cbc_encrypt(key: &[u8; 32], data: &mut [u8]) -> Result<(), ()> {
    if data.len() % 16 != 0 {
        return Err(());
    }
    let cipher = Aes256::new(&(*key).into());
    let mut prev = [0u8; 16];
    for chunk in data.chunks_exact_mut(16) {
        for i in 0..16 {
            chunk[i] ^= prev[i];
        }
        let mut block = aes::Block::default();
        block.copy_from_slice(chunk);
        cipher.encrypt_block(&mut block);
        chunk.copy_from_slice(&block);
        prev.copy_from_slice(chunk);
    }
    Ok(())
}

fn aes256_cbc_decrypt(key: &[u8; 32], data: &mut [u8]) -> Result<(), ()> {
    if data.len() % 16 != 0 {
        return Err(());
    }
    let cipher = Aes256::new(&(*key).into());
    let mut prev = [0u8; 16];
    for chunk in data.chunks_exact_mut(16) {
        let mut cur = [0u8; 16];
        cur.copy_from_slice(chunk);
        let mut block = aes::Block::default();
        block.copy_from_slice(chunk);
        cipher.decrypt_block(&mut block);
        for i in 0..16 {
            block[i] ^= prev[i];
        }
        chunk.copy_from_slice(&block);
        prev.copy_from_slice(&cur);
    }
    Ok(())
}

fn strip_zero_padding(data: &[u8]) -> &[u8] {
    let mut end = data.len();
    while end > 0 && data[end - 1] == 0 {
        end -= 1;
    }
    &data[..end]
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct GetInfoOptions {
    rk: bool,
    up: bool,
    // uv is intentionally absent: per CTAP2.2 §6.4 a device that only supports
    // clientPin (no built-in biometric/UV method) MUST NOT include the "uv"
    // option ID.  present-false means "capable but not configured"; absent
    // means "no built-in UV capability".
    client_pin: bool,
    // CTAP2.1 §6.4: when true, non-discoverable credentials may be created
    // without UV.  Chrome relies on this to avoid forcing a PIN-setting flow
    // before the first makeCredential.
    make_cred_uv_not_rqd: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct CoseAlgorithm {
    alg: i32,
    key_type: &'static str,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SupportedAlg {
    Es256,
    Ed25519,
}

#[derive(Debug, Clone, Copy)]
enum PublicKeyMaterial {
    Es256(VerifyingKey),
    Ed25519(Ed25519VerifyingKey),
}

impl SupportedAlg {
    const fn cose_alg_id(self) -> i32 {
        match self {
            SupportedAlg::Es256 => -7,
            SupportedAlg::Ed25519 => -8,
        }
    }

    const fn key_type(self) -> &'static str {
        "public-key"
    }

    fn from_cose_id(id: i32) -> Option<Self> {
        match id {
            -7 => Some(SupportedAlg::Es256),
            -8 => Some(SupportedAlg::Ed25519),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct GetInfoResponse {
    version: &'static str,
    aaguid: [u8; 16],
    options: GetInfoOptions,
    max_msg_size: u32,
    max_cred_count_in_list: u32,
    max_cred_id_len: u8,
    transports: &'static [&'static str],
    algorithms: &'static [CoseAlgorithm],
    pin_protocols: &'static [u8],
    extensions: &'static [&'static str],
    // CTAP2.2 §6.4: MUST be present when clientPin is supported.
    min_pin_length: u32,
    firmware_version: u32,
}

const SUPPORTED_ALGORITHM_LIST: &[CoseAlgorithm] = &[
    CoseAlgorithm {
        alg: SupportedAlg::Es256.cose_alg_id(),
        key_type: SupportedAlg::Es256.key_type(),
    },
    CoseAlgorithm {
        alg: SupportedAlg::Ed25519.cose_alg_id(),
        key_type: SupportedAlg::Ed25519.key_type(),
    },
];

impl Default for GetInfoResponse {
    fn default() -> Self {
        Self {
            version: "FIDO_2_0",
            aaguid: [0u8; 16], // overwritten by from_storage() via DEVICE_AAGUID const
            options: GetInfoOptions {
                rk: false,
                up: true,
                client_pin: false,
                make_cred_uv_not_rqd: true,
            },
            max_msg_size: 1024,
            max_cred_count_in_list: 8,
            max_cred_id_len: 64,
            transports: &["usb"],
            algorithms: SUPPORTED_ALGORITHM_LIST,
            pin_protocols: &[1],
            extensions: &[],
            min_pin_length: 4,
            firmware_version: 1,
        }
    }
}

impl GetInfoResponse {
    fn from_storage(storage: &Storage) -> Self {
        let mut info = Self::default();
        info.aaguid = DEVICE_AAGUID;
        // `clientPin`: MUST always be present when clientPin is supported.
        //   false = PIN supported but not yet set  (CTAP2.2 §6.4.1.4)
        //   true  = PIN supported and currently set
        // Omitting it entirely would tell platforms clientPin is unsupported.
        info.options.client_pin = storage.pin_set();
        // rk remains false until resident keys are implemented;
        // uv remains false — no built-in UV method (biometric etc.) present.
        info
    }

    fn encode(&self, out: &mut Vec<u8, 256>) -> Result<(), ()> {
        // Map fields: versions, extensions, aaguid, options, maxMsgSize,
        // pinUvAuthProtocols, maxCredentialCountInList, maxCredentialIdLength,
        // transports, algorithms, minPINLength, firmwareVersion.
        const MAP_LEN: u8 = 12;
        out.push_map_start(MAP_LEN)?;

        // key: versions (0x01)
        out.push_kv(0x01, |out| {
            out.push_array(&[self.version], |out, ver| {
                out.push_text(ver)?;
                Ok(())
            })
        })?;

        // key: extensions (0x02) - none for now
        out.push_kv(0x02, |out| {
            out.push_array(&self.extensions, |out, ext| out.push_text(ext))
        })?;

        // key: aaguid (0x03)
        out.push_kv(0x03, |out| out.push_bytes(&self.aaguid))?;

        // key: options (0x04)
        out.push_kv(0x04, |out| {
            // FIDO_2_0 options: rk, up, clientPin.
            // clientPin is ALWAYS included per CTAP2.2 §6.4.1.4:
            //   false = clientPin supported but PIN not yet set
            //   true  = clientPin supported and PIN is set
            // "uv" is OMITTED: per CTAP2.2 §6.4, a device that only supports
            //   clientPin (no built-in UV method) MUST NOT include "uv".
            // "pinUvAuthToken" is OMITTED: CTAP 2.1 feature; advertising it
            //   with FIDO_2_0 causes Chrome to enter an unresolvable state.
            const OPTIONS_LEN: u8 = 4;
            out.push_map_start(OPTIONS_LEN)?;

            out.push_kv_text("rk", |out| out.push_bool(self.options.rk))?;
            out.push_kv_text("up", |out| out.push_bool(self.options.up))?;
            out.push_kv_text("clientPin", |out| out.push_bool(self.options.client_pin))?;
            out.push_kv_text("makeCredUvNotRqd", |out| {
                out.push_bool(self.options.make_cred_uv_not_rqd)
            })?;

            Ok(())
        })?;

        // key: maxMsgSize (0x05)
        out.push_kv(0x05, |out| out.push_u32(self.max_msg_size))?;

        // key: pinUvAuthProtocols (0x06)
        out.push_kv(0x06, |out| {
            out.push_array(&self.pin_protocols, |out, proto| out.push_tiny(*proto))
        })?;

        // key: maxCredentialCountInList (0x07)
        out.push_kv(0x07, |out| out.push_u32(self.max_cred_count_in_list))?;

        // key: maxCredentialIdLength (0x08)
        out.push_kv(0x08, |out| out.push_u32(self.max_cred_id_len as u32))?;

        // key: transports (0x09)
        out.push_kv(0x09, |out| {
            out.push_array(&self.transports, |out, transport| out.push_text(transport))
        })?;

        // key: algorithms (0x0A)
        out.push_kv(0x0A, |out| {
            out.push_array(&self.algorithms, |out, alg| {
                out.push_map_start(2)?;
                out.push_kv_text("alg", |out| out.push_i32(alg.alg))?;
                out.push_kv_text("type", |out| out.push_text(alg.key_type))?;
                Ok(())
            })
        })?;

        // key: minPINLength (0x0D) — MUST be present when clientPin is supported
        // per CTAP2.2 §6.4 (minPINLength item description).
        out.push_kv(0x0D, |out| out.push_u32(self.min_pin_length))?;

        // key: firmwareVersion (0x0E)
        out.push_kv(0x0E, |out| out.push_u32(self.firmware_version))?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const HASH: [u8; 32] = [0x11; 32];
    const PIN: &[u8] = b"1234";

    struct Device {
        ctap: Ctap,
        storage: Storage,
        rng: RngProvider,
    }

    impl Device {
        fn new() -> Self {
            Self {
                ctap: Ctap::new(),
                storage: Storage::new_empty(false, [0xA5; 32]),
                rng: RngProvider::new_test(),
            }
        }

        /// Send one command; returns (status, response CBOR).
        fn send(&mut self, cmd: u8, body: &[u8], button: bool) -> (u8, std::vec::Vec<u8>) {
            let mut msg = std::vec![cmd];
            msg.extend_from_slice(body);
            self.ctap.set_user_present(button);
            let now = Instant::from_ticks(1_000_000);
            let r = self
                .ctap
                .handle_cbor(&msg, &mut self.storage, &mut self.rng, now);
            (r[0], r[1..].to_vec())
        }

        fn set_pin(&mut self) {
            let mut hash = [0u8; 16];
            hash.copy_from_slice(&sha256(PIN)[..16]);
            self.storage.set_pin_hash(hash);
        }

        /// Run the key agreement as a platform would and return the shared
        /// secret together with the platform's COSE key.
        fn key_agreement(&mut self) -> ([u8; 32], Vec<u8, 128>) {
            let (status, _) = self.send(0x06, &[0xA2, 0x01, 0x01, 0x02, 0x02], false);
            assert_eq!(status, CTAP2_OK);
            let device = self.storage.take_key_agreement_private().unwrap();
            self.storage.set_key_agreement_private(device);
            let device = SecretKey::from_bytes(&device.into()).unwrap();
            let platform = SecretKey::from_bytes(&[0x42; 32].into())
                .unwrap()
                .public_key();
            let shared = diffie_hellman(device.to_nonzero_scalar(), platform.as_affine());
            let mut cose = Vec::new();
            build_cose_key_es256(&mut cose, &VerifyingKey::from(&platform)).unwrap();
            (sha256(shared.raw_secret_bytes().as_slice()), cose)
        }

        /// getPinToken (0x05) with an arbitrary, already encrypted PIN hash.
        fn get_pin_token_raw(
            &mut self,
            cose: &[u8],
            pin_hash_enc: &[u8],
        ) -> (u8, std::vec::Vec<u8>) {
            let mut b = Vec::<u8, 256>::new();
            b.push_map_start(4).unwrap();
            b.push_kv(0x01, |b| b.push_tiny(1)).unwrap();
            b.push_kv(0x02, |b| b.push_tiny(5)).unwrap();
            b.push_kv(0x03, |b| b.push_raw(cose)).unwrap();
            b.push_kv(0x06, |b| b.push_bytes(pin_hash_enc)).unwrap();
            self.send(0x06, &b, false)
        }

        fn get_pin_token(&mut self, pin: &[u8]) -> u8 {
            let (shared, cose) = self.key_agreement();
            let mut enc = [0u8; 16];
            enc.copy_from_slice(&sha256(pin)[..16]);
            aes256_cbc_encrypt(&shared, &mut enc).unwrap();
            self.get_pin_token_raw(&cose, &enc).0
        }
    }

    /// authData from a makeCredential / getAssertion response.
    fn auth_data(response: &[u8]) -> std::vec::Vec<u8> {
        map_bytes(response, 0x02)
    }

    fn map_bytes(response: &[u8], wanted: u64) -> std::vec::Vec<u8> {
        let mut dec = Decoder::new(response);
        for _ in 0..dec.map().unwrap().unwrap() {
            if dec.u64().unwrap() == wanted {
                return dec.bytes().unwrap().to_vec();
            }
            dec.skip().unwrap();
        }
        panic!("key {wanted} missing");
    }

    /// Request bodies.  `extra` is appended to the map (`extra_len` entries).
    fn make_credential_body(rp: &str, alg: i32, extra_len: u8, extra: &[u8]) -> Vec<u8, 1024> {
        let mut b = Vec::new();
        b.push_map_start(4 + extra_len).unwrap();
        b.push_kv(0x01, |b| b.push_bytes(&HASH)).unwrap();
        b.push_kv(0x02, |b| {
            b.push_map_start(1)?;
            b.push_kv_text("id", |b| b.push_text(rp))
        })
        .unwrap();
        b.push_kv(0x03, |b| {
            b.push_map_start(1)?;
            b.push_kv_text("id", |b| b.push_bytes(b"user"))
        })
        .unwrap();
        b.push_kv(0x04, |b| {
            b.push_array(&[alg], |b, alg| {
                b.push_map_start(2)?;
                b.push_kv_text("alg", |b| b.push_i32(*alg))?;
                b.push_kv_text("type", |b| b.push_text("public-key"))
            })
        })
        .unwrap();
        b.push_raw(extra).unwrap();
        b
    }

    fn get_assertion_body(rp: &str, ids: &[&[u8]], extra_len: u8, extra: &[u8]) -> Vec<u8, 1024> {
        let mut b = Vec::new();
        b.push_map_start(3 + extra_len).unwrap();
        b.push_kv(0x01, |b| b.push_text(rp)).unwrap();
        b.push_kv(0x02, |b| b.push_bytes(&HASH)).unwrap();
        b.push_kv(0x03, |b| {
            b.push_array(ids, |b, id| {
                b.push_map_start(2)?;
                b.push_kv_text("id", |b| b.push_bytes(id))?;
                b.push_kv_text("type", |b| b.push_text("public-key"))
            })
        })
        .unwrap();
        b.push_raw(extra).unwrap();
        b
    }

    /// (credential ID, COSE public key) from attested authData.
    fn attested_credential(auth_data: &[u8]) -> (std::vec::Vec<u8>, std::vec::Vec<u8>) {
        let id_len = u16::from_be_bytes([auth_data[53], auth_data[54]]) as usize;
        let (id, key) = auth_data[55..].split_at(id_len);
        (id.to_vec(), key.to_vec())
    }

    #[test]
    fn credential_keys_are_random_and_assertions_verify() {
        use p256::ecdsa::signature::Verifier;

        let register = |dev: &mut Device| {
            let body = make_credential_body("example.com", -7, 0, &[]);
            let (status, r) = dev.send(0x01, &body, true);
            assert_eq!(status, CTAP2_OK);
            attested_credential(&auth_data(&r))
        };
        let mut dev = Device::new();
        let (id_a, key_a) = register(&mut dev);
        let (id_b, key_b) = register(&mut dev);
        // Same request, same device: only the RNG differs.
        assert_eq!(id_a, id_b);
        assert_ne!(key_a, key_b);

        let body = get_assertion_body("example.com", &[&id_b], 0, &[]);
        let (status, r) = dev.send(0x02, &body, true);
        assert_eq!(status, CTAP2_OK);
        let mut signed = auth_data(&r);
        signed.extend_from_slice(&HASH);
        let public = parse_cose_key(&mut Decoder::new(&key_b)).unwrap();
        VerifyingKey::from(&public)
            .verify(&signed, &Signature::from_der(&map_bytes(&r, 0x03)).unwrap())
            .unwrap();
    }

    /// Register a credential and return its ID.
    fn register(dev: &mut Device, rp: &str) -> std::vec::Vec<u8> {
        let (status, r) = dev.send(0x01, &make_credential_body(rp, -7, 0, &[]), true);
        assert_eq!(status, CTAP2_OK);
        attested_credential(&auth_data(&r)).0
    }

    /// `options` map with one entry, for request map key `key`.
    fn option(key: u8, name: &str, value: bool) -> Vec<u8, 32> {
        let mut b = Vec::new();
        b.push_kv(key, |b| {
            b.push_map_start(1)?;
            b.push_kv_text(name, |b| b.push_bool(value))
        })
        .unwrap();
        b
    }

    #[test]
    fn silent_assertion_needs_no_button_and_clears_the_up_flag() {
        let mut dev = Device::new();
        let id = register(&mut dev, "example.com");

        let silent = get_assertion_body("example.com", &[&id], 1, &option(0x05, "up", false));
        let (status, r) = dev.send(0x02, &silent, false);
        assert_eq!(status, CTAP2_OK);
        assert_eq!(auth_data(&r)[32] & AUTH_DATA_FLAG_UP, 0);

        let normal = get_assertion_body("example.com", &[&id], 0, &[]);
        assert_eq!(dev.send(0x02, &normal, false).0, CTAP2_ERR_UP_REQUIRED);
        let (status, r) = dev.send(0x02, &normal, true);
        assert_eq!(status, CTAP2_OK);
        assert_eq!(auth_data(&r)[32] & AUTH_DATA_FLAG_UP, AUTH_DATA_FLAG_UP);
    }

    #[test]
    fn unsupported_options_are_rejected_without_a_button_press() {
        let mut dev = Device::new();
        for (name, value, expected) in [
            ("rk", true, CTAP2_ERR_UNSUPPORTED_OPTION),
            ("up", false, CTAP2_ERR_INVALID_OPTION),
            ("uv", true, CTAP2_ERR_INVALID_OPTION),
            ("rk", false, CTAP2_ERR_UP_REQUIRED),
        ] {
            let body = make_credential_body("example.com", -7, 1, &option(0x07, name, value));
            assert_eq!(dev.send(0x01, &body, false).0, expected, "{name}={value}");
        }
    }

    #[test]
    fn requests_without_pin_work_but_clear_the_uv_flag() {
        let mut dev = Device::new();
        dev.set_pin();
        let id = register(&mut dev, "example.com");
        let body = get_assertion_body("example.com", &[&id], 0, &[]);
        let (status, r) = dev.send(0x02, &body, true);
        assert_eq!(status, CTAP2_OK);
        assert_eq!(auth_data(&r)[32] & AUTH_DATA_FLAG_UV, 0);

        let body = get_assertion_body("example.com", &[&id], 1, &option(0x05, "uv", true));
        assert_eq!(dev.send(0x02, &body, true).0, CTAP2_ERR_PIN_REQUIRED);
    }

    #[test]
    fn unsupported_algorithm_has_its_own_error() {
        let mut dev = Device::new();
        let rs256 = make_credential_body("example.com", -257, 0, &[]);
        assert_eq!(
            dev.send(0x01, &rs256, false).0,
            CTAP2_ERR_UNSUPPORTED_ALGORITHM
        );
    }

    #[test]
    fn exclude_list_only_matches_the_same_relying_party() {
        let mut dev = Device::new();
        let id = register(&mut dev, "example.com");
        let mut exclude = Vec::<u8, 128>::new();
        exclude
            .push_kv(0x05, |b| {
                b.push_array(&[id.as_slice()], |b, id| {
                    b.push_map_start(2)?;
                    b.push_kv_text("id", |b| b.push_bytes(id))?;
                    b.push_kv_text("type", |b| b.push_text("public-key"))
                })
            })
            .unwrap();
        for (rp, expected) in [
            ("other.example", CTAP2_OK),
            ("example.com", CTAP2_ERR_CREDENTIAL_EXCLUDED),
        ] {
            let body = make_credential_body(rp, -7, 1, &exclude);
            assert_eq!(dev.send(0x01, &body, true).0, expected, "{rp}");
        }
    }

    #[test]
    fn long_rp_ids_are_kept_and_oversized_ones_rejected() {
        let mut dev = Device::new();
        let long = "a".repeat(200);
        let (status, r) = dev.send(0x01, &make_credential_body(&long, -7, 0, &[]), true);
        assert_eq!(status, CTAP2_OK);
        assert_eq!(auth_data(&r)[..32], sha256(long.as_bytes()));

        // Another long RP ID must not see the credential.
        let id = attested_credential(&auth_data(&r)).0;
        let other = get_assertion_body(&"b".repeat(200), &[&id], 0, &[]);
        assert_eq!(dev.send(0x02, &other, true).0, CTAP2_ERR_NO_CREDENTIALS);
    }

    #[test]
    fn pin_hash_of_wrong_length_is_rejected() {
        let mut dev = Device::new();
        dev.set_pin();
        for len in [0, 15, 17, 32] {
            let (_, cose) = dev.key_agreement();
            let (status, _) = dev.get_pin_token_raw(&cose, &[0u8; 32][..len]);
            assert_eq!(status, CTAP2_ERR_INVALID_CBOR, "length {len}");
        }
        assert_eq!(dev.storage.pin_retries(), 8);
    }

    #[test]
    fn get_pin_token_is_blocked_after_eight_wrong_pins() {
        let mut dev = Device::new();
        dev.set_pin();
        assert_eq!(dev.get_pin_token(PIN), CTAP2_OK);
        for _ in 0..7 {
            assert_eq!(dev.get_pin_token(b"0000"), CTAP2_ERR_PIN_INVALID);
        }
        assert_eq!(dev.get_pin_token(b"0000"), CTAP2_ERR_PIN_BLOCKED);
        // Even the correct PIN must not work any more.
        assert_eq!(dev.get_pin_token(PIN), CTAP2_ERR_PIN_BLOCKED);
        assert_eq!(dev.storage.pin_retries(), 0);
    }
}
