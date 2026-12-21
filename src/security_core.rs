//! Security core - runs on Core 1
//!
//! Handles all cryptographic operations, CTAP processing, and storage management.

use defmt::*;
use rp235x_hal as hal;

use crate::commissioning::Commissioning;
use crate::ctap::CTAP2_ERR_UP_REQUIRED;
use crate::ctap::Ctap;
use crate::multicore::{
    FLASH_WRITE_BUFFER, FLASH_WRITE_PENDING, FLASH_WRITE_SLOT, MSG_CMD_FLUSH, MSG_CMD_GET_COUNT,
    MSG_CMD_PING, MSG_CMD_PROCESS_CTAP, MSG_CMD_SET_UP, MSG_CMD_WRITE_FLASH, MSG_DATA_MASK,
    MSG_REQ_FLUSH_NEEDED, MSG_REQ_USER_PRESENCE, MSG_RESP_COUNT, MSG_RESP_CTAP_READY,
    MSG_RESP_ERROR, MSG_RESP_FLASH_WRITTEN, MSG_RESP_FLUSHED, MSG_RESP_PONG, MSG_RESP_UP_SET,
    MSG_RESP_USER_ABSENT, MSG_RESP_USER_PRESENT, MSG_TYPE_MASK, SHARED_STATE, StartupError,
};
use crate::rng::RngProvider;
use crate::storage::Storage;
use core::sync::atomic::Ordering;
use cortex_m::asm::{sev, wfe};

/// Wait for Core 0 to complete flash write operation
///
/// This function must run from RAM because Core 1 cannot execute from flash
/// while Core 0 is programming it. Uses WFE for power efficiency.
///
/// Returns whether the write succeeded, and any non-flash FIFO message that
/// arrived during the wait so the caller can re-process it later (e.g. a CTAP request from Core 0).
#[unsafe(link_section = ".data.ram_func")]
#[inline(never)]
fn wait_for_flash_write_completion(sio: &mut hal::sio::Sio) -> (bool, Option<u32>) {
    // Wait for Core 0 to complete flash write
    // Cannot use defmt logging here as it may require flash access
    let mut deferred: Option<u32> = None;
    loop {
        if let Some(msg) = sio.fifo.read() {
            if msg == MSG_RESP_FLASH_WRITTEN {
                return (true, deferred);
            } else if msg == MSG_RESP_ERROR {
                return (false, deferred);
            } else {
                // Save the most recent non-flash message so the caller can
                // re-process it once flash is accessible again.
                deferred = Some(msg);
            }
        }
        wfe(); // Wait for event from Core 0
    }
}

/// Block until Core 0 confirms or denies user presence.
///
/// During the wait Core 0 shows the button-press prompt, sends keepalive
/// packets, and eventually replies with `MSG_RESP_USER_PRESENT` or
/// `MSG_RESP_USER_ABSENT`.  Core 0 will not send `MSG_CMD_FLUSH` while a
/// UP ceremony is in progress, so flash operations are naturally deferred
/// until after this function returns.  Any other unexpected FIFO messages
/// are deferred for the next tick.
/// Returns `(up_confirmed, was_cancelled, deferred_fifo_msg)`.
#[unsafe(link_section = ".data.ram_func")]
fn wait_for_user_presence(sio: &mut hal::sio::Sio) -> (bool, bool, Option<u32>) {
    let mut deferred: Option<u32> = None;
    loop {
        if let Some(msg) = sio.fifo.read() {
            let msg_type = msg & MSG_TYPE_MASK;
            let data = msg & MSG_DATA_MASK;
            match msg_type {
                MSG_RESP_USER_PRESENT => {
                    info!("Core 1: User presence confirmed by Core 0");
                    return (true, false, deferred);
                }
                MSG_RESP_USER_ABSENT => {
                    let cancelled = data == 1;
                    info!(
                        "Core 1: User presence denied by Core 0 (cancelled={=bool})",
                        cancelled
                    );
                    return (false, cancelled, deferred);
                }
                _ => {
                    // Defer anything else
                    deferred = Some(msg);
                }
            }
        }
        wfe();
    }
}

/// Security core state
pub struct SecurityCore {
    ctap: Ctap,
    storage: Storage,
    rng: RngProvider,
    #[allow(dead_code)]
    commissioning: Commissioning,
    sio: hal::sio::Sio,
    /// Hardware 1 MHz counter — same TIMER0 as Core 0, used to timestamp
    /// PIN tokens for expiry checking without raw register access.
    timer: hal::Timer<hal::timer::CopyableTimer0>,
    /// Message deferred during a flash-write wait (processed on next tick).
    deferred_fifo_msg: Option<u32>,
}

impl SecurityCore {
    /// Initialize the security core on Core 1
    pub fn init(
        trng: hal::pac::TRNG,
        resets: &mut hal::pac::RESETS,
        timer: hal::Timer<hal::timer::CopyableTimer0>,
    ) -> Result<Self, StartupError> {
        info!("Core 1: Initializing security subsystem");

        // Create SIO for FIFO communication
        // Safety: Stealing SIO is safe because Core 1 only uses it for FIFO,
        // and FIFO is a shared resource designed for inter-core communication
        let sio = unsafe { hal::sio::Sio::new(hal::pac::Peripherals::steal().SIO) };

        let mut rng = RngProvider::new(trng, resets).map_err(|_| StartupError::Rng)?;

        // ── Step 1: Commissioning — get or provision the OTP device key ──────
        //
        // In production: reads the 32-byte outer encryption key from OTP rows
        // 0x200-0x20F (write-once, can never be extracted via SWD after
        // DEBUG_DISABLE is set).  On first boot the key is generated by the
        // CSPRNG and burned to OTP before continuing.
        //
        // In dev-mode: generates an ephemeral RAM key, no OTP interaction.
        let mut commissioning = Commissioning::new();
        let device_key = match commissioning.get_or_provision_device_key(&mut rng) {
            Ok(k) => {
                info!(
                    "Core 1: Device key ready (initialized={})",
                    commissioning.is_initialized()
                );
                k
            }
            Err(e) => {
                warn!(
                    "Core 1: Commissioning failed {:?} — using all-zero fallback key",
                    e
                );
                [0u8; 32] // will cause empty storage, not panic
            }
        };

        // ── Step 2: Storage — load from flash or initialise fresh ─────────────
        let is_dev_mode = commissioning.dev_mode();
        let (mut storage, loaded) =
            Storage::new_flash_with_device_key(device_key, is_dev_mode, &mut rng);

        if loaded {
            info!(
                "Core 1: Flash storage loaded with {} credentials",
                storage.credential_count()
            );
        } else {
            info!("Core 1: Flash storage initialised (new device)");
        }

        let ctap = Ctap::new();

        // Update shared credential count
        SHARED_STATE.set_credential_count(storage.credential_count() as usize);

        info!("Core 1: Security subsystem ready");

        // If storage is dirty (new device, never persisted), request a flush
        // so Core 0 writes the initial state to flash via the inter-core
        // flash-write protocol.
        let needs_initial_flush = storage.is_dirty();

        let mut core = Self {
            ctap,
            storage,
            rng,
            commissioning,
            sio,
            timer,
            deferred_fifo_msg: None,
        };

        // Request initial flash persist via Core 0 if storage has never been saved
        if needs_initial_flush {
            core.sio.fifo.write_blocking(MSG_REQ_FLUSH_NEEDED);
        }

        Ok(core)
    }

    /// Write unsaved storage state to flash through Core 0 and wait for it.
    ///
    /// Returns `false` if the state could not be saved.  Runs from RAM, like
    /// the wait itself; do not log between requesting the write and its
    /// completion.
    #[unsafe(link_section = ".data.ram_func")]
    #[inline(never)]
    fn flush_storage(&mut self) -> bool {
        // A reset takes two writes, one per flash slot.
        while self.storage.is_dirty() {
            let Ok((buffer, slot)) = self.storage.prepare_flash_write(&mut self.rng) else {
                return false;
            };
            critical_section::with(|cs| {
                FLASH_WRITE_BUFFER
                    .borrow_ref_mut(cs)
                    .copy_from_slice(&buffer);
                *FLASH_WRITE_SLOT.borrow_ref_mut(cs) = slot;
            });
            FLASH_WRITE_PENDING.store(true, Ordering::Release);
            self.sio.fifo.write_blocking(MSG_CMD_WRITE_FLASH);
            let (written, deferred) = wait_for_flash_write_completion(&mut self.sio);
            if deferred.is_some() {
                self.deferred_fifo_msg = deferred;
            }
            if !written {
                return false;
            }
            self.storage.mark_persisted();
        }
        true
    }

    /// Main loop for Core 1 - process security commands via SIO FIFO
    #[unsafe(link_section = ".data.ram_func")]
    #[inline(never)]
    pub fn tick(&mut self) {
        // Check for deferred message first (saved during flash-write wait),
        // then fall back to reading from the FIFO.
        let msg = self
            .deferred_fifo_msg
            .take()
            .or_else(|| self.sio.fifo.read());

        // Check for commands from Core 0 via FIFO
        // Use WFE to save power while waiting for FIFO messages
        if let Some(msg) = msg {
            let cmd_type = msg & MSG_TYPE_MASK;
            let data = msg & MSG_DATA_MASK;

            debug!("Core 1: Received FIFO message type={=u32:x}", cmd_type);

            match cmd_type {
                MSG_CMD_PROCESS_CTAP => {
                    // Read CTAP request from shared buffer
                    let (cid, request) = SHARED_STATE.ctap_buffer.read_request();

                    info!(
                        "Core 1: Processing CTAP cid={=u32} len={=usize}",
                        cid,
                        request.len()
                    );

                    // Start with no user presence — Core 1 will request it
                    // from Core 0 via FIFO if needed.
                    self.ctap.set_user_present(false);

                    // Check if this is a command that might change credential count
                    let cmd = request.get(0).copied();
                    let is_modifying_cmd = matches!(cmd, Some(0x01) | Some(0x07)); // makeCredential or reset
                    // clientPIN (0x06) always modifies pin_retries (on every
                    // attempt) or the PIN hash (on setPIN).  We must flush to
                    // flash *before* returning the response so an attacker
                    // cannot cut power between the retry decrement and its
                    // persistence (replay / brute-force hardening).
                    // getAssertion (0x02) / getNextAssertion (0x08) advance the
                    // signature counter.  It must never repeat after a power
                    // loss (WebAuthn clone detection), so it is persisted
                    // before the response as well.
                    let needs_sync_flush = matches!(cmd, Some(0x06) | Some(0x02) | Some(0x08));

                    // Process CTAP request (first attempt, UP = false)
                    let current_time = self.timer.get_counter();
                    let mut response = self.ctap.handle_cbor(
                        request.as_slice(),
                        &mut self.storage,
                        &mut self.rng,
                        current_time,
                    );

                    // If the command needs user presence, ask Core 0 to perform
                    // the button-press ceremony and retry on success.
                    if response.first().copied() == Some(CTAP2_ERR_UP_REQUIRED) {
                        info!("Core 1: Requesting user presence from Core 0");
                        self.sio.fifo.write_blocking(MSG_REQ_USER_PRESENCE);
                        sev();

                        let (up_ok, cancelled, deferred) = wait_for_user_presence(&mut self.sio);
                        if let Some(d) = deferred {
                            self.deferred_fifo_msg = Some(d);
                        }

                        if up_ok {
                            self.ctap.set_user_present(true);
                            let current_time = self.timer.get_counter();
                            response = self.ctap.handle_cbor(
                                request.as_slice(),
                                &mut self.storage,
                                &mut self.rng,
                                current_time,
                            );
                        } else {
                            response.clear();
                            if cancelled {
                                let _ = response.push(crate::ctap::CTAP2_ERR_KEEPALIVE_CANCEL);
                            } else {
                                let _ = response.push(crate::ctap::CTAP2_ERR_USER_ACTION_TIMEOUT);
                            }
                        }
                    }

                    info!("Core 1: CTAP response ready len={=usize}", response.len());

                    // Write response to shared buffer
                    if let Err(_) = SHARED_STATE.ctap_buffer.write_response(response.as_slice()) {
                        warn!("Core 1: Failed to write CTAP response to buffer");
                        self.sio.fifo.write_blocking(MSG_RESP_ERROR);
                    } else {
                        // For clientPIN and assertions: flush pin-retry / PIN-hash
                        // and signature-counter changes to flash *before*
                        // signalling Core 0 so that the durable state is
                        // consistent with the response the client receives.
                        // Core 0 handles MSG_CMD_WRITE_FLASH in its own tick loop
                        // even while waiting for MSG_RESP_CTAP_READY, so the
                        // interleaving is safe.
                        if needs_sync_flush && self.storage.is_dirty() {
                            debug!("Core 1: Synchronously flushing state before CTAP response");
                            if !self.flush_storage() {
                                warn!("Core 1: Synchronous flush failed");
                            }
                            debug!("Core 1: Synchronous flush complete");
                        }

                        // Send response ready signal via FIFO
                        self.sio.fifo.write_blocking(MSG_RESP_CTAP_READY);

                        debug!("Core 1: CTAP response sent to Core 0");
                    }

                    // Update credential count if command modified storage
                    if is_modifying_cmd {
                        let count = self.storage.credential_count() as usize;
                        SHARED_STATE.set_credential_count(count);
                        info!(
                            "Core 1: Updated credential count to {=usize} for cmd {=?}",
                            count, cmd
                        );

                        // Request flush if storage is now dirty
                        if self.storage.is_dirty() {
                            debug!("Core 1: Requesting flush from Core 0");
                            self.sio.fifo.write_blocking(MSG_REQ_FLUSH_NEEDED);
                        }
                    }
                }
                MSG_CMD_GET_COUNT => {
                    let count = self.storage.credential_count() as usize;
                    SHARED_STATE.set_credential_count(count);
                    // Encode count in lower 24 bits of response
                    let count_msg = MSG_RESP_COUNT | (count as u32 & MSG_DATA_MASK);
                    self.sio.fifo.write_blocking(count_msg);

                    debug!("Core 1: Sent credential count {=usize}", count);
                }
                MSG_CMD_FLUSH => {
                    // Request Core 0 to perform flash write (Architecture Option 1)
                    if !self.flush_storage() {
                        warn!("Core 1: Flash write failed");
                    }

                    self.sio.fifo.write_blocking(MSG_RESP_FLUSHED);

                    // Update and send credential count after flush
                    let count = self.storage.credential_count() as usize;
                    SHARED_STATE.set_credential_count(count);
                    let count_msg = MSG_RESP_COUNT | (count as u32 & MSG_DATA_MASK);
                    self.sio.fifo.write_blocking(count_msg);
                }
                MSG_CMD_SET_UP => {
                    let present = data != 0;
                    self.ctap.set_user_present(present);
                    self.sio.fifo.write_blocking(MSG_RESP_UP_SET);

                    debug!("Core 1: User presence set to {=bool}", present);
                }
                MSG_CMD_PING => {
                    self.sio.fifo.write_blocking(MSG_RESP_PONG);

                    debug!("Core 1: Pong sent");
                }
                _ => {
                    warn!("Core 1: Unknown command type {=u32:x}", cmd_type);
                    self.sio.fifo.write_blocking(MSG_RESP_ERROR);
                }
            }
        }
    }
}
