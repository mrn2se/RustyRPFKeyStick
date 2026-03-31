# FIDO2 Implementation TODO List

Quick reference guide for implementing missing/incorrect FIDO2 features.  
**See FIDO2_COMPLIANCE_ANALYSIS.md for detailed analysis.**

---

## 🔴 CRITICAL PRIORITY (Must Fix Before Production)

**Note:** See also WEBAUTHN_COMPLIANCE.md for WebAuthn Level 3 specification compliance analysis.

### Security Issues

- [x] **T1.1: Signature Counter Persistence**
  - File: `src/storage.rs`, `src/app.rs`
  - Status: Persisted to flash with two-slot rotation; still lacks wear-leveling/rollback protection.
  - Fix: Harden persistence (monotonic counter, wear-leveling, integrity check on reboot).
  - Impact: CRITICAL - Prevents cloning detection

- [x] **T1.2: Fix Credential Encryption**
  - File: `src/storage.rs`
  - Status: AES-256-GCM in place for credential/state encryption.
  - Fix: Keep; add KCV/self-test and tamper checks if moving to production.
  - Impact: CRITICAL - Prevents pattern analysis

- [x] **T1.7: Fix TRNG Health Tests** ✅ COMPLETED
  - File: `src/rng.rs` lines 102-107, 131-138
  - Status: Health tests enabled (VN/CRNGT/autocorr not bypassed); reseeds every 1024 bytes; checks error flags and returns Unavailable on test failure.
  - Follow-up: Add continuous test logging/alerts.
  - Impact: CRITICAL - RNG quality validated

### Mandatory CTAP2 Features

- [x] **T1.3: Implement excludeList Checking** ✅ COMPLETED
  - File: `src/ctap.rs` lines 238-246
  - Status: All excludeList entries are parsed and each is checked; returns CTAP2_ERR_CREDENTIAL_EXCLUDED on any match.
  - Impact: HIGH - Spec compliance restored

- [x] **T1.4: Implement authenticatorReset Command** ✅ COMPLETED
  - File: `src/ctap.rs` lines 433-443
  - Status: Implemented with user presence gating; clears credentials/PIN via storage reset.
  - Follow-up: Persist immediately on reset to minimize power-loss window.
  - Impact: HIGH - Mandatory command for factory reset

- [x] **T1.5: Add Missing Error Codes** (partial) ✅
  - File: `src/ctap.rs`
  - Status: `CTAP2_ERR_INVALID_OPTION` now returned when `uv=true` option is requested but no PIN is set (makeCredential §6.1 and getAssertion §6.2). `CTAP2_ERR_NOT_ALLOWED` correctly returned in getNextAssertion when no pending assertions. `CTAP2_ERR_KEY_STORE_FULL` returned when credential store is full. Remaining: `CTAP2_ERR_MISSING_PARAMETER`/`CTAP2_ERR_CBOR_UNEXPECTED_TYPE` still use generic `INVALID_CBOR`.
  - Impact: HIGH - Proper error reporting

- [x] **T1.6: Implement User Action Timeout** ✅ COMPLETED
  - File: `src/app.rs`
  - Status: 30s timeout and CTAP2_ERR_USER_ACTION_TIMEOUT for makeCredential/getAssertion while waiting for UP.
  - Follow-up: Apply similar deadlines to other long-running commands.
  - Impact: HIGH - Mandatory behavior

- [ ] **T1.8: Credential Store Cleanup Flow**
  - File: `src/ctap.rs`, `src/app.rs`, `webauthn_debug.py`
  - Status: Host tool now purges local cred store on --reset; authenticatorReset flow present. Still missing selective credential deletion (credentialManagement) and non-reset cleanup.
  - Impact: HIGH - Blocks further registrations and testing

### Production Hardening

- [ ] **T4.1: Register Formal Model UUID4 for AAGUID**
  - File: `build.rs` `derive_aaguid_from_tag()`
  - Current: Build-time model-constant AAGUID derived from first 16 bytes of the `latest_release` git tag commit SHA. Consistent across all devices from the same release; no longer per-chip.
  - Fix: Replace `derive_aaguid_from_tag()` in `build.rs` with a hardcoded registered UUID4 for the rustyRPFKey firmware family once FIDO certification is pursued.
  - Impact: LOW for personal/development use (current approach is acceptable); MEDIUM for production certification — a formally registered UUID is required for FIDO Alliance batch attestation

- [x] **T4.2: Implement Flash Persistence**
  - File: `src/storage.rs`, `src/app.rs`
  - Status: Flash-backed storage with AES-GCM wrapping and two-slot rotation; flushes after idle USB.
  - Follow-up: Add stronger wear-leveling, power-fail tolerance, and integrity checks.
  - Impact: CRITICAL for production - Data survives power cycle

- [x] **T4.3: Enable Secure Boot + OTP Device Key** (infrastructure ready ✅)
  - File: `scripts/gen_signing_keys.sh`, `scripts/seal_firmware.sh`, `scripts/provision_otp.sh`, `flash_release.sh`, `scripts/flash_signed.sh`, `src/otp_key.rs`, `src/commissioning.rs`, `src/storage.rs`
  - Status: Full signing pipeline + OTP-backed device master key implemented.
    - `scripts/gen_signing_keys.sh` — generates secp256k1 keypair via OpenSSL; stores in `keys/` (.gitignored); displays SHA-256 fingerprint for cross-checking OTP content.
    - `scripts/seal_firmware.sh` — wraps `picotool seal --hash --sign`; produces `dist/rusty_rpf_key_stick-signed.elf` + `dist/otp.json`; records SHA-256 checksum.
    - `scripts/provision_otp.sh` — burns `dist/otp.json` public key hash rows to device OTP (irreversible); optionally sets `SECURE_BOOT_ENABLE` + `DEBUG_DISABLE` (JTAG lockdown) via `--disable-debug` flag.
    - `flash_release.sh` — integrated build→seal→flash pipeline; gracefully falls back to unsigned flash when signing key or picotool are absent (development convenience).
    - `src/otp_key.rs` — reads/writes 32-byte master key in OTP rows 0x200–0x20F (ECC mode); uses `rp235x_hal::pac::OTP_DATA_RAW::PTR` (PAC, no bare literals) for reads and `rp235x_hal::rom_data::otp_access` ROM call for writes; includes write-verify and `AlreadyProvisioned` guard.
    - `src/commissioning.rs` — `is_initialized()` checks live OTP state; `get_or_provision_device_key()` generates + burns key on first boot; `dev-mode` Cargo feature compiles to RAM-only stubs.
    - `src/storage.rs` — `device_key: [u8; 32]` field (never persisted); `new_flash_with_device_key()` constructor receives OTP key from commissioning.
    - picotool located automatically from `~/.pico-sdk/picotool/` (VS Code extension install) or PATH.
  - Remaining: Physical OTP burn + `--enable-secure-boot` on production units; confirm `SECURE_BOOT_ENABLE` bit semantics with RP2350 datasheet §5.6 before burning.
  - Impact: CRITICAL for production — Prevents firmware tampering and key extraction
  - WebAuthn Ref: §13.3 - Authenticator security requirements

### WebAuthn Level 3 Critical Requirements

- [ ] **T1.9: Implement User Verification (UV)**
  - File: `src/ctap.rs`, `src/storage.rs`
  - Issue: UV flag now set when PIN-auth succeeds for makeCredential/getAssertion; changePIN and getPinUvAuthTokenUsingPinWithPermissions implemented; token permissions tracked and enforced (mc/ga bits); `clientPin` now always advertised in GetInfo (false = not set, true = set), `pinUvAuthToken: true` now always advertised as a static capability. Still missing: protocol v2, alwaysUv support.
  - Fix: Add protocol v2 (tracked in T2.5); implement alwaysUv toggle via authenticatorConfig (T3.3). No built-in biometric UV is planned — `uv: false` in GetInfo is intentional.
  - Impact: CRITICAL - Required for passwordless authentication
  - WebAuthn Ref: §6.2.3, §6.1 (UV flag bit 2)

- [ ] **T1.10: Set Authenticator Data Flags Correctly**
  - File: `src/ctap.rs` line 976
  - Issue: UV flag now set when PIN verified; BE/BS/ED still unset and extensions not encoded
  - Fix: Implement logic to set BE (bit 3), BS (bit 4), ED (bit 7) based on operation context
  - Impact: HIGH - Spec non-compliance; RPs cannot make security decisions
  - WebAuthn Ref: §6.1 Table 5 (authenticator data flags)

---

## 🟡 HIGH PRIORITY (Important for Compliance)

### CTAP2 Commands

- [x] **T2.1: Implement Full allowList Processing** ✅ COMPLETED
  - File: `src/ctap.rs` lines 323-340 (getAssertion function)
  - Status: Entire allowList parsed; all matching RP credentials collected and counted for multi-assertion.
  - Impact: HIGH - Multiple credentials per RP now supported

- [x] **T2.2: Implement authenticatorGetNextAssertion** ✅ COMPLETED
  - File: `src/ctap.rs` lines 387-431
  - Status: CTAP_CMD_GET_NEXT_ASSERTION implemented with pending list and original clientDataHash reuse.
  - Impact: HIGH - Required for multiple credentials per RP

- [x] **T2.3: Expand GetInfo Response** ✅ COMPLETED
  - File: `src/ctap.rs` lines 1282-1450 (GetInfoResponse struct)
  - Status: Returns versions, extensions, aaguid, options, maxMsgSize, pinUvAuthProtocols, maxCredentialCountInList, maxCredentialIdLength, transports, algorithms (ES256), firmwareVersion. `clientPin` now always present (false=not set, true=set) and `pinUvAuthToken: true` always advertised as static capability per CTAP2.2 §6.4.1.4.
  - Impact: HIGH - RP negotiation enabled

### PIN/UV Protocol

- [x] **T2.4: Implement PIN/UV Auth Token Validation** ✅ COMPLETE (protocol v1)
  - File: `src/ctap.rs`, `src/storage.rs`, `src/security_core.rs`
  - Status: `pin_token_valid` boolean + `token_issued_at: Option<u32>` added to `Storage` (RAM-only, never persisted). Token is rotated (fresh random bytes) on each successful `getPinToken` and the hardware µs timestamp is recorded. `is_pin_token_valid(now_us)` enforces a hard 10-minute expiry. Token is invalidated on any wrong-PIN entry. `verify_pin_auth` reads the timer and rejects stale or expired tokens. PIN-retry counter changes (and PIN hash writes) are flushed to flash **synchronously — before the CTAP response is signalled to Core 0** — eliminating the power-cut window that would otherwise allow retry-counter bypass. Permission scoping with bitfield (mc/ga/cm/be/lbw/acfg) and optional rpId binding implemented and enforced in `verify_pin_auth`. `changePIN` (subcommand 0x04) implemented. `getPinUvAuthTokenUsingPinWithPermissions` (subcommand 0x09) implemented. `clientPin` and `pinUvAuthToken` now correctly advertised in GetInfo per CTAP2.2 §6.4.1.4.
  - Remaining: Protocol v2 is still tracked separately under T2.5.
  - Impact: HIGH - token expiry, retry persistence, permission scoping, and RP-ID scoping are implemented under protocol v1

- [ ] **T2.5: Implement PIN/UV Protocol Version 2**
  - File: `src/ctap.rs`
  - Issue: Only protocol version 1 implemented; all v1 subcommands (including changePIN and getPinUvAuthTokenUsingPinWithPermissions) are complete
  - Fix: Add HKDF/HMAC-SHA-256 based protocol 2 key derivation, advertise `[1, 2]` in GetInfo
  - Impact: MEDIUM - CTAP2.1 compliance

### Extensions

- [ ] **T2.6: Implement CBOR Extension Support**
  - File: `src/ctap.rs`
  - Issue: Extensions parameter ignored completely; ED flag never set
  - Fix: Parse extensions map (CBOR key 0x06), process credProtect/hmac-secret/prf, set ED flag when extensions present
  - Impact: HIGH - Extended functionality not available; many WebAuthn flows blocked
  - WebAuthn Ref: §9, §10 (extension processing requirements)
  - Priority Extensions: credProtect (§10.1.3), prf/hmac-secret (§10.1.4)

- [x] **T2.7: Advertise Multiple Algorithms** ✅ COMPLETED
  - File: `src/ctap.rs`, `webauthn_debug.py`
  - Status: Authenticator now supports ES256 and Ed25519 (-7/-8), stores algorithm per credential, and encodes COSE keys/signatures accordingly; debug client requests the same set.
  - Impact: HIGH - Modern algorithms exposed to avoid "legacy" labeling

---

## 🟢 MEDIUM PRIORITY (Enhanced Features)

### Resident Keys (Discoverable Credentials)

- [ ] **T3.1: Implement Resident Key (RK) Support**
  - File: `src/ctap.rs`, `src/storage.rs`
  - Issue: Discoverable credentials not supported; getAssertion requires allowList
  - Fix: Add RK storage (RP ID, user ID, credential ID); parse `rk` option in makeCredential; allow empty allowList in getAssertion
  - Impact: HIGH - True passwordless login not possible
  - WebAuthn Ref: §6.2.2 (credential storage modality), §6.3.2 step 11 (resident key creation)
  - Note: Advertise `rk: true` in GetInfo when implemented

### Credential Management

- [ ] **T3.2: Implement authenticatorCredentialManagement**
  - File: `src/ctap.rs`, `src/storage.rs`
  - Issue: Optional command not implemented
  - Fix: Add CTAP_CMD_CREDENTIAL_MANAGEMENT (0x0A), implement enumerate/delete/update
  - Impact: MEDIUM - Cannot manage credentials

- [ ] **T3.3: Implement authenticatorConfig**
  - File: `src/ctap.rs`, `src/storage.rs`
  - Issue: Optional command not implemented
  - Fix: Add CTAP_CMD_CONFIG (0x0D), implement enableEnterpriseAttestation, toggleAlwaysUv, setMinPINLength
  - Impact: LOW - Device configuration

- [ ] **T3.4: Implement Large Blob Storage**
  - File: `src/ctap.rs`, `src/storage.rs`
  - Issue: Optional feature not implemented
  - Fix: Add authenticatorLargeBlobs command, flash-backed storage
  - Impact: LOW - Extended storage feature

### U2F Compatibility

- [ ] **T3.5: Add CTAPHID_MSG for U2F**
  - File: `src/ctaphid.rs`, `src/app.rs`
  - Issue: No U2F backward compatibility
  - Fix: Add CMD_MSG (0x03) support, implement U2F_REGISTER/U2F_AUTHENTICATE
  - Impact: LOW - Older U2F clients not supported

- [ ] **T3.6: Implement CTAPHID_CANCEL**
  - File: `src/ctaphid.rs`, `src/app.rs`, `src/ctap.rs`
  - Issue: Cannot cancel pending operations
  - Fix: Add CMD_CANCEL (0x11) support, add cancellation flag checks
  - Impact: LOW - UX improvement

### Production Features

- [ ] **T4.4: Implement Attestation Certificate Chain**
  - File: `src/ctap.rs`, `src/storage.rs`
  - Issue: Only "none" attestation format; no attestation key or certificate
  - Fix: Generate attestation key pair during commissioning; create attestation certificate; implement "packed" format (§8.2)
  - Impact: HIGH - Cannot prove device authenticity; enterprise deployments blocked
  - WebAuthn Ref: §6.5 (attestation), §8.2 (packed format)
  - Options: Start with self-attestation, move to basic attestation with certificate

- [ ] **T4.5: Implement Stateful Operation Cleanup**
  - File: `src/app.rs`, `src/ctap.rs`
  - Issue: State never times out
  - Fix: Add 30-second timer for stateful operations
  - Impact: MEDIUM - Resource leak prevention

---

## 🔵 LOW PRIORITY (Code Quality)

### Code Improvements

- [ ] **T5.1: Comprehensive CBOR Parser**
  - File: `src/ctap.rs`
  - Issue: Manual CBOR encoding only handles known structures
  - Fix: Fully integrate `minicbor` or expand manual parser
  - Impact: MEDIUM - Extensibility

- [ ] **T5.2: Add Unit Tests**
  - File: All source files
  - Issue: No unit tests
  - Fix: Add tests for CBOR, storage, CTAPHID, crypto
  - Impact: HIGH - Code quality

- [ ] **T5.3: Add Integration Tests**
  - File: New test directory
  - Issue: No integration tests
  - Fix: Test full makeCredential/getAssertion flows
  - Impact: HIGH - Validation

- [ ] **T5.4: Fuzzing & Security Testing**
  - File: New fuzzing harness
  - Issue: No fuzzing
  - Fix: Fuzz CBOR parser, CTAPHID, crypto
  - Impact: HIGH - Security validation

- [ ] **T5.5: Code Refactoring**
  - File: All source files
  - Issue: Large functions, duplicate code
  - Fix: Split functions, extract patterns, improve docs
  - Impact: LOW - Maintainability

---

## Quick Start Guide

### For New Contributors

**Step 1:** Close remaining critical gaps (T1.3 excludeList, T1.5 error codes, T4.1 AAGUID)  
**Step 2:** Implement mandatory CTAP behaviors (full allowList + GetNext: T2.1, T2.2)  
**Step 3:** Expand GetInfo response (T2.3)  
**Step 4:** Harden PIN/UV (T2.4, T2.5)  
**Step 5:** Add tests (T5.2, T5.3)

### Before Production Deployment

✅ All T1.x tasks (Critical Priority)  
✅ All T4.x tasks (Production Hardening)  
✅ T2.1/T2.2/T2.3 (allowList, GetNext, GetInfo)  
✅ T5.4 (Security testing)

### For FIDO Certification

Complete all mandatory CTAP2 commands and parameters per specification Section 6.

---

## Specification References

- **CTAP2 Analysis:** See FIDO2_COMPLIANCE_ANALYSIS.md (CTAP2 v2.2 protocol compliance)
- **WebAuthn Analysis:** See WEBAUTHN_COMPLIANCE.md (WebAuthn Level 3 specification compliance)
- **CTAP2 Specification:** https://fidoalliance.org/specs/fido-v2.2-ps-20250714/
- **WebAuthn Specification:** https://w3c.github.io/webauthn/

---

**Last Updated:** 2026-03-31  
**Status Tracking:** Update checkboxes as tasks are completed
