//! Application orchestration for the rustyRPFkey stick.
//! Core 0: USB + UI operations

use defmt::*;

use rp235x_hal as hal;

use crate::ctap::*;
use crate::ctaphid::{
    BROADCAST_CID, CMD_CANCEL, CMD_CBOR, CMD_INIT, CMD_MSG, CMD_PING, CMD_WINK, CtapHidAssembler,
    CtapHidReject, ERR_CHANNEL_BUSY, ERR_INVALID_CMD, ERR_OTHER, EndpointBusy,
    KEEPALIVE_STATUS_PROCESSING, KEEPALIVE_STATUS_UP_NEEDED, MAX_RESPONSE_FRAMES, TxQueue,
    build_error_response, build_init_response, build_keepalive_response, build_response_packets,
    parse_packet,
};
use crate::multicore::{
    FLASH_WRITE_BUFFER, FLASH_WRITE_PENDING, FLASH_WRITE_SLOT, MAX_SHARED_BUFFER, MSG_CMD_FLUSH,
    MSG_CMD_GET_COUNT, MSG_CMD_PROCESS_CTAP, MSG_CMD_WRITE_FLASH, MSG_DATA_MASK,
    MSG_REQ_FLUSH_NEEDED, MSG_REQ_USER_PRESENCE, MSG_RESP_COUNT, MSG_RESP_CTAP_READY,
    MSG_RESP_ERROR, MSG_RESP_FLASH_WRITTEN, MSG_RESP_FLUSHED, MSG_RESP_USER_ABSENT,
    MSG_RESP_USER_PRESENT, MSG_TYPE_MASK, SHARED_STATE, startup_error,
};
use crate::ui::Ui;
use crate::usb_ctap::UsbCtap;
use core::sync::atomic::Ordering;
use cortex_m::asm::sev;
use rp235x_hal::fugit::MicrosDurationU64;
use rp235x_hal::timer::Instant;
use usb_device::UsbError;

pub struct App {
    ui: Ui,
    usb: UsbCtap,
    ctaphid: CtapHidAssembler<MAX_SHARED_BUFFER>,
    timer: hal::Timer<hal::timer::CopyableTimer0>,
    sio: hal::sio::Sio,
    next_cid: u32,
    up_wait: Option<UpWaitState>,
    confirm_deadline: Option<Instant>,
    led_activity_deadline: Option<Instant>,
    error_deadline: Option<Instant>,
    error_message: heapless::String<32>,
    last_usb_activity: Instant,
    tx_queue: TxQueue<{ 2 * MAX_RESPONSE_FRAMES }>,
    credential_count: usize,
    flush_requested: bool,
    flush_in_progress: bool,
    /// Last time the display content was refreshed (used to rate-limit updates).
    last_display_update: Instant,
    ctap_in_flight: bool,
    /// The host restarted the channel: do not send the response to its old
    /// request.
    discard_response: bool,
    /// The host cancelled the request before the button was needed.
    cancel_requested: bool,
    /// CID of the in-flight CTAP request (for keepalive packets).
    ctap_in_flight_cid: u32,
    /// When to send the next keepalive (None = no keepalive pending).
    next_keepalive: Option<Instant>,
    /// Status byte carried in keepalive packets (PROCESSING or UP_NEEDED).
    keepalive_status: u8,
    /// Spinner frame index shown while a CTAP command is being processed.
    processing_frame: u8,
}

/// User-presence ceremony phases.
#[derive(Clone, Copy, PartialEq)]
enum UpPhase {
    /// Waiting for the user to *press* the button.
    WaitingPress,
    /// Button is held — waiting for *release*.
    WaitingRelease,
}

/// State kept while Core 0 runs the UP ceremony on behalf of Core 1.
struct UpWaitState {
    /// CID used for keepalive packets.
    cid: u32,
    phase: UpPhase,
    /// Deadline for the current phase (press / release).
    phase_deadline: Instant,
    /// When automatic_user_approval is active, auto-confirm after this instant.
    auto_deadline: Instant,
    /// Next display/animation update deadline (timer-based, ~200 ms interval).
    next_anim: Instant,
    /// Current animation frame index for the UP prompt spinner.
    anim_frame: u8,
}

/// Timeout for the user to press the button (seconds).
const UP_PRESS_TIMEOUT_SECS: u64 = 30;
/// Timeout for the user to release the button after pressing (seconds).
const UP_RELEASE_TIMEOUT_SECS: u64 = 10;

impl App {
    /// Initialize App for Core 0
    ///
    /// Peripherals were taken once in main(). This function steals the peripherals
    /// it needs because main's pac is partially moved after multicore setup.
    ///
    /// Peripheral distribution:
    /// - Core 0 (App): USB, USB_DPRAM, TIMER0, IO_BANK0, PADS_BANK0, I2C1, PIO0,
    ///   WATCHDOG, XOSC, CLOCKS, PLL_SYS, PLL_USB, SIO (for GPIO)
    /// - Core 1 (SecurityCore): TRNG
    /// - Shared during init only: RESETS
    ///
    /// This is safe because each peripheral is accessed by only one core.
    pub fn init(
        timer: hal::Timer<hal::timer::CopyableTimer0>,
        clocks: hal::clocks::ClocksManager,
    ) -> Self {
        info!("Security Stick - Firmware v0.1.0");
        info!("Device: RP2350 - SECURE BOOT DISABLED (development mode)");
        info!("Core 0: App::init starting");

        // Safety: Stealing peripherals after main's pac was partially moved.
        // Clocks and timer were created in main() before Core 1 was spawned;
        // this function receives them as parameters.
        // See function documentation for why the steals below are safe.
        let mut pac = unsafe { hal::pac::Peripherals::steal() };

        let last_usb_activity = timer.get_counter();
        info!("Core 0: Timer ready");

        // Create SIO for GPIO access
        // Safety: We need SIO for GPIO, but pac.SIO was already moved for multicore.
        // This steal is safe because:
        // 1. SIO peripheral has separate register banks for different functions
        // 2. Main used SIO.fifo for multicore communication
        // 3. We use SIO.gpio_bank0 for GPIO operations
        // 4. These don't conflict - different register addresses
        // 5. Only Core 0 performs GPIO operations
        let sio_gpio = unsafe { hal::Sio::new(hal::pac::Peripherals::steal().SIO) };
        info!("Core 0: SIO created for GPIO (safe steal - different register bank)");

        // Set the pins to their default state
        let pins = hal::gpio::Pins::new(
            pac.IO_BANK0,
            pac.PADS_BANK0,
            sio_gpio.gpio_bank0,
            &mut pac.RESETS,
        );
        info!("Core 0: GPIO pins initialized");

        // Initialize UI (display + button)
        info!("Initializing display...");
        let mut ui = Ui::init(pins, pac.I2C1, pac.PIO0, &mut pac.RESETS, &clocks);
        ui.show_status("rustyRPFkey Stick", "Starting..", None);
        ui.set_led_idle();

        // Initialize USB
        info!("Initializing USB...");
        let usb = UsbCtap::init(pac.USB, pac.USB_DPRAM, clocks.usb_clock, &mut pac.RESETS);
        info!("Core 0: USB initialized");

        // Create another SIO instance for FIFO communication
        // Safety: SIO FIFO is a shared resource designed for inter-core communication
        let mut sio = unsafe { hal::Sio::new(hal::pac::Peripherals::steal().SIO) };
        info!("Core 0: SIO created for FIFO communication");

        // Security subsystems (RNG, CTAP, Storage, commissioning) are now on Core 1
        info!("Core 0: Initialized - Security operations delegated to Core 1");

        // Request initial credential count from Core 1 via FIFO
        sio.fifo.write(MSG_CMD_GET_COUNT);
        sev(); // Wake Core 1 in case it already entered wfe()
        info!("Core 0: Requested credential count from Core 1");

        // Show welcome screen on display
        ui.show_status("rustyRPFkey Stick", "USB Ready", None);
        info!("Core 0: Display updated, init complete");

        info!("Core 0: About to construct and return App struct");

        Self {
            ui,
            usb,
            ctaphid: CtapHidAssembler::new(),
            timer,
            sio,
            next_cid: 0xA1B2C3D4,
            up_wait: None,
            confirm_deadline: None,
            led_activity_deadline: None,
            error_deadline: None,
            error_message: heapless::String::new(),
            last_usb_activity,
            tx_queue: TxQueue::new(),
            credential_count: 0,
            flush_requested: false,
            flush_in_progress: false,
            last_display_update: last_usb_activity,
            ctap_in_flight: false,
            discard_response: false,
            cancel_requested: false,
            ctap_in_flight_cid: 0,
            next_keepalive: None,
            keepalive_status: 0,
            processing_frame: 0,
        }
    }

    pub fn tick(&mut self) {
        // Process responses from Core 1 via FIFO
        while let Some(msg) = self.sio.fifo.read() {
            let msg_type = msg & MSG_TYPE_MASK;
            let data = msg & MSG_DATA_MASK;

            match msg_type {
                MSG_RESP_CTAP_READY => {
                    self.ctap_in_flight = false;
                    self.next_keepalive = None;
                    self.led_activity_deadline =
                        Some(self.timer.get_counter() + MicrosDurationU64::millis(500));
                    if core::mem::take(&mut self.discard_response) {
                        continue;
                    }
                    // Read CTAP response from shared buffer
                    let response = SHARED_STATE.ctap_buffer.read_response();
                    let cid =
                        critical_section::with(|cs| *SHARED_STATE.ctap_buffer.cid.borrow_ref(cs));

                    debug!(
                        "Core 0: Received CTAP response from Core 1 cid={=u32} len={=usize}",
                        cid,
                        response.len()
                    );

                    if let Some(status) = response.first().copied() {
                        // Don't show errors for expected probe responses — Chrome
                        // sends empty-pinAuth touch probes that legitimately
                        // return PIN_NOT_SET / PIN_AUTH_INVALID.
                        if status != CTAP2_OK
                            && status != CTAP2_ERR_PIN_NOT_SET
                            && status != CTAP2_ERR_PIN_AUTH_INVALID
                        {
                            self.set_error(status);
                        }
                    }
                    if let Ok(packets) = build_response_packets(cid, CMD_CBOR, response.as_slice())
                    {
                        debug!(
                            "CTAPHID CBOR response len={=usize} packets={=usize}",
                            response.len(),
                            packets.len()
                        );
                        for packet in packets.iter() {
                            self.enqueue_report(*packet);
                        }
                    } else {
                        let (resp, _) = build_error_response(cid, ERR_INVALID_CMD);
                        self.enqueue_report(resp);
                    }
                }
                MSG_RESP_COUNT => {
                    let count = (data & MSG_DATA_MASK) as usize;
                    self.credential_count = count;
                    debug!("Core 0: Updated credential count to {=usize}", count);
                }
                MSG_RESP_FLUSHED => {
                    debug!("Core 0: Storage flush complete");
                    self.flush_requested = false;
                    self.flush_in_progress = false;
                }
                MSG_REQ_FLUSH_NEEDED => {
                    debug!("Core 0: Core 1 requests flash flush");
                    self.flush_requested = true;
                }
                MSG_CMD_WRITE_FLASH => {
                    // Flush any pending USB packets before the flash write,
                    // which disables all interrupts for ~100ms (sector erase).
                    self.flush_tx_queue();

                    // Core 1 has requested flash write
                    if FLASH_WRITE_PENDING.load(Ordering::Acquire) {
                        debug!("Core 0: Performing flash write requested by Core 1");

                        let result = critical_section::with(|cs| {
                            let buffer = FLASH_WRITE_BUFFER.borrow_ref(cs);
                            let slot = *FLASH_WRITE_SLOT.borrow_ref(cs);
                            crate::storage::flash_write_slot_from_core0(slot, &*buffer)
                        });

                        FLASH_WRITE_PENDING.store(false, Ordering::Release);

                        if result.is_ok() {
                            debug!("Core 0: Flash write completed successfully");
                            self.sio.fifo.write(MSG_RESP_FLASH_WRITTEN);
                            sev(); // Wake Core 1
                        } else {
                            warn!("Core 0: Flash write failed");
                            self.sio.fifo.write(MSG_RESP_ERROR);
                            sev(); // Wake Core 1
                        }
                    }
                }
                MSG_REQ_USER_PRESENCE if self.cancel_requested => {
                    self.next_keepalive = None;
                    self.sio
                        .fifo
                        .write_blocking(MSG_RESP_USER_ABSENT | 1 /* cancelled */);
                    sev();
                }
                MSG_REQ_USER_PRESENCE => {
                    // Core 1 needs user presence.  Start the button-press
                    // ceremony.  The CID for keepalives is in the shared
                    // CTAP buffer (set when Core 0 dispatched the request).
                    //
                    // Switch keepalive status to UP_NEEDED — the same 100 ms
                    // timer keeps running so the host doesn't time out.
                    self.keepalive_status = KEEPALIVE_STATUS_UP_NEEDED;
                    let cid =
                        critical_section::with(|cs| *SHARED_STATE.ctap_buffer.cid.borrow_ref(cs));
                    info!("Core 0: User presence requested by Core 1 cid={=u32}", cid);
                    let now = self.timer.get_counter();
                    self.up_wait = Some(UpWaitState {
                        cid,
                        phase: UpPhase::WaitingPress,
                        phase_deadline: now + MicrosDurationU64::secs(UP_PRESS_TIMEOUT_SECS),
                        auto_deadline: now + MicrosDurationU64::secs(1),
                        next_anim: now, // fire immediately on first tick
                        anim_frame: 0,
                    });
                    // Clear stale display deadlines so the prompt is
                    // shown immediately.
                    self.confirm_deadline = None;
                    self.error_deadline = None;
                    self.ui.set_led_user_needed();
                }
                MSG_RESP_ERROR => {
                    self.ctap_in_flight = false;
                    self.next_keepalive = None;
                    warn!("Core 0: Error response from Core 1");
                    // Set error message
                    self.error_message.clear();
                    let _ = self.error_message.push_str("Core1 error");
                    self.error_deadline =
                        Some(self.timer.get_counter() + MicrosDurationU64::secs(3));
                    self.ui.set_led_error();
                }
                _ => {
                    debug!("Core 0: Unknown FIFO message type {=u32:x}", msg_type);
                }
            }
        }

        // Core 1 failed to start: answer a request it will never process.
        if startup_error().is_some() && self.ctap_in_flight {
            self.ctap_in_flight = false;
            self.next_keepalive = None;
            let (resp, _) = build_error_response(self.ctap_in_flight_cid, ERR_OTHER);
            self.enqueue_report(resp);
        }

        // Update credential count from shared state
        let old_count = self.credential_count;
        self.credential_count = SHARED_STATE.get_credential_count();
        if old_count != self.credential_count {
            info!(
                "Core 0: Credential count changed from {} to {}",
                old_count, self.credential_count
            );
        }

        self.flush_tx_queue();

        // Don't call usb.poll() here - the USB interrupt handles all polling
        // Just try to read any reports that have arrived

        let mut report = [0u8; 64];
        if let Ok(len) = self.usb.read_report(&mut report) {
            if len > 0 {
                self.last_usb_activity = self.timer.get_counter();
                self.led_activity_deadline =
                    Some(self.timer.get_counter() + MicrosDurationU64::millis(250));
                self.ui.set_led_activity();
                debug!("CTAPHID report received len={=usize}", len);
                debug!("CTAPHID report bytes={=[u8]:02x}", &report[..len]);
                let now_us = self.last_usb_activity.ticks();
                if let Ok(packet) = parse_packet(&report) {
                    match &packet {
                        crate::ctaphid::CtapHidPacket::Init { cid, cmd, len, .. } => {
                            debug!(
                                "CTAPHID packet init cid={=u32} cmd={=u8} len={=u16}",
                                *cid, *cmd, *len
                            );
                        }
                        crate::ctaphid::CtapHidPacket::Cont { cid, seq, .. } => {
                            debug!("CTAPHID packet cont cid={=u32} seq={=u8}", *cid, *seq);
                        }
                    }
                    match self.ctaphid.ingest(packet, now_us) {
                        Ok(Some(message)) => {
                            let cid = message.cid;
                            debug!(
                                "CTAPHID message cmd={=u8} len={=usize}",
                                message.cmd,
                                message.data.len()
                            );
                            debug!("CTAPHID message data={=[u8]}", message.data.as_slice());
                            match message.cmd {
                                CMD_INIT => {
                                    if message.data.len() >= 8 {
                                        let mut nonce = [0u8; 8];
                                        nonce.copy_from_slice(&message.data[..8]);
                                        // INIT on a channel in use restarts that
                                        // channel; it keeps its ID.
                                        let new_cid = if cid == BROADCAST_CID {
                                            self.allocate_cid()
                                        } else {
                                            self.abort_ctap_request(cid);
                                            cid
                                        };
                                        let (resp, _) = build_init_response(cid, &nonce, new_cid);
                                        self.enqueue_report(resp);
                                    } else {
                                        let (resp, _) = build_error_response(cid, ERR_INVALID_CMD);
                                        self.enqueue_report(resp);
                                    }
                                }
                                CMD_PING => {
                                    if let Ok(packets) = build_response_packets(
                                        cid,
                                        CMD_PING,
                                        message.data.as_slice(),
                                    ) {
                                        debug!(
                                            "CTAPHID PING response packets={=usize}",
                                            packets.len()
                                        );
                                        for packet in packets.iter() {
                                            self.enqueue_report(*packet);
                                        }
                                    } else {
                                        let (resp, _) = build_error_response(cid, ERR_INVALID_CMD);
                                        self.enqueue_report(resp);
                                    }
                                }
                                CMD_WINK => {
                                    debug!("CTAPHID WINK request");
                                    self.ui.show_wink();
                                    if let Ok(packets) = build_response_packets(cid, CMD_WINK, &[])
                                    {
                                        debug!(
                                            "CTAPHID WINK response packets={=usize}",
                                            packets.len()
                                        );
                                        for packet in packets.iter() {
                                            self.enqueue_report(*packet);
                                        }
                                    } else {
                                        let (resp, _) = build_error_response(cid, ERR_INVALID_CMD);
                                        self.enqueue_report(resp);
                                    }
                                }
                                CMD_CBOR => {
                                    if self.ctap_in_flight || self.up_wait.is_some() {
                                        let (resp, _) = build_error_response(cid, ERR_CHANNEL_BUSY);
                                        self.enqueue_report(resp);
                                        return;
                                    }

                                    // Forward ALL CBOR requests to Core 1.
                                    // Core 1 determines if UP is needed and
                                    // requests it via MSG_REQ_USER_PRESENCE.
                                    self.respond_cbor(cid, message.data.as_slice());
                                }
                                CMD_CANCEL => {
                                    debug!("CTAPHID CANCEL received cid={=u32}", cid);
                                    self.cancel_user_presence(cid);
                                    return;
                                }
                                CMD_MSG => {
                                    // U2F legacy command - return U2F error to tell browser to use FIDO2
                                    debug!(
                                        "CTAPHID CMD_MSG (U2F) received, returning SW_INS_NOT_SUPPORTED"
                                    );
                                    // U2F response: return status word 0x6D00 (INS not supported)
                                    // This tells the browser that U2F is not available and to use FIDO2
                                    let u2f_response = [0x6D, 0x00]; // SW_INS_NOT_SUPPORTED
                                    if let Ok(packets) =
                                        build_response_packets(cid, CMD_MSG, &u2f_response)
                                    {
                                        debug!(
                                            "CTAPHID U2F error response packets={=usize}",
                                            packets.len()
                                        );
                                        for packet in packets.iter() {
                                            self.enqueue_report(*packet);
                                        }
                                    } else {
                                        let (resp, _) = build_error_response(cid, ERR_INVALID_CMD);
                                        self.enqueue_report(resp);
                                    }
                                }
                                _ => {
                                    debug!("CTAPHID unknown command={=u8}", message.cmd);
                                    let (resp, _) = build_error_response(cid, ERR_INVALID_CMD);
                                    self.enqueue_report(resp);
                                }
                            }
                        }
                        Ok(None) => {}
                        Err(rejected) => self.send_reject(rejected),
                    }
                } // end if let Ok(packet)
            } else {
                // No packet waiting: is an unfinished message overdue?
                let now_us = self.timer.get_counter().ticks();
                if let Some(rejected) = self.ctaphid.check_timeout(now_us) {
                    self.send_reject(rejected);
                }
            } // end if len > 0
        } // end if let Ok(len)

        // UP already polled at top of tick(); no need to re-poll.

        // ── Keepalive ──────────────────────────────────────────────────
        // A single timer fires at most every 100 ms while any CTAP command is
        // in flight (processing or awaiting user presence).  The status byte
        // switches between KEEPALIVE_STATUS_PROCESSING and
        // KEEPALIVE_STATUS_UP_NEEDED depending on the current phase so the
        // host always knows what we are waiting for.
        if let Some(deadline) = self.next_keepalive {
            let now = self.timer.get_counter();
            if now >= deadline {
                // If the host does not poll, a waiting keepalive is enough;
                // more of them would leave no room for the response.
                if self.tx_queue.is_empty() {
                    let (resp, _) =
                        build_keepalive_response(self.ctap_in_flight_cid, self.keepalive_status);
                    self.enqueue_report(resp);
                }
                self.next_keepalive = Some(now + MicrosDurationU64::millis(100));
            }
        }

        // ── UP wait state machine ──────────────────────────────────────────
        // Core 1 asked for user presence; Core 0 runs the physical ceremony:
        //   WaitingPress  → user presses button  → WaitingRelease
        //   WaitingRelease → user releases button → send MSG_RESP_USER_PRESENT
        // Timeouts in either phase → send MSG_RESP_USER_ABSENT.
        if let Some(ref mut up) = self.up_wait {
            let now = self.timer.get_counter();

            // Auto-approve for automated tests (feature gate).
            // After 1 second, automatically satisfy the current condition.
            let auto_approve = cfg!(feature = "automatic_user_approval") && now >= up.auto_deadline;

            let button_down = self.ui.is_user_present();

            match up.phase {
                UpPhase::WaitingPress => {
                    if now >= up.phase_deadline {
                        // Timeout waiting for press
                        info!("Core 0: UP press timeout");
                        self.set_error(CTAP2_ERR_USER_ACTION_TIMEOUT);
                        self.sio.fifo.write_blocking(MSG_RESP_USER_ABSENT);
                        sev();
                        self.next_keepalive = None;
                        self.up_wait = None;
                    } else if button_down || auto_approve {
                        info!("Core 0: Button pressed, waiting for release");
                        if let Some(ref mut up) = self.up_wait {
                            let now = self.timer.get_counter();
                            up.phase = UpPhase::WaitingRelease;
                            up.phase_deadline =
                                now + MicrosDurationU64::secs(UP_RELEASE_TIMEOUT_SECS);
                            up.auto_deadline = now + MicrosDurationU64::secs(1);
                        }
                        self.ui.show_status(
                            "rustyRPFkey Stick",
                            "Release button...",
                            Some(self.credential_count as u8),
                        );
                        self.last_display_update = now;
                        self.ui.set_led_user_confirmed();
                    } else {
                        // Animate prompt every 200 ms using the hardware timer.
                        if now >= up.next_anim {
                            self.ui.show_up_prompt(up.anim_frame);
                            up.anim_frame = up.anim_frame.wrapping_add(1);
                            up.next_anim = now + MicrosDurationU64::millis(200);
                        }
                        self.ui.set_led_user_needed();
                    }
                }
                UpPhase::WaitingRelease => {
                    if now >= up.phase_deadline {
                        // Timeout waiting for release
                        info!("Core 0: UP release timeout");
                        self.set_error(CTAP2_ERR_USER_ACTION_TIMEOUT);
                        self.sio.fifo.write_blocking(MSG_RESP_USER_ABSENT);
                        sev();
                        self.next_keepalive = None;
                        self.up_wait = None;
                    } else if !button_down || auto_approve {
                        // Button released — UP confirmed!
                        info!("Core 0: User presence confirmed (press+release)");
                        let cid = up.cid;
                        self.up_wait = None;
                        self.confirm_deadline =
                            Some(self.timer.get_counter() + MicrosDurationU64::secs(2));
                        self.ui.set_led_user_confirmed();
                        self.ui.show_status(
                            "rustyRPFkey Stick",
                            "OK, processing ...",
                            Some(self.credential_count as u8),
                        );
                        self.last_display_update = now;
                        // Tell Core 1 that UP succeeded
                        self.sio.fifo.write_blocking(MSG_RESP_USER_PRESENT);
                        sev();
                        // Switch keepalive status back to PROCESSING while
                        // Core 1 re-executes the CTAP command.
                        self.keepalive_status = KEEPALIVE_STATUS_PROCESSING;
                        // Send one final UP_NEEDED keepalive so the host
                        // knows we are still alive during the handover.
                        let (resp, _) = build_keepalive_response(cid, KEEPALIVE_STATUS_UP_NEEDED);
                        self.enqueue_report(resp);
                    } else {
                        // Still held — refresh LED every tick so it stays green.
                        self.ui.set_led_user_confirmed();
                    }
                }
            }
            return; // Don't update display below while UP ceremony is active
        }
        // ── end UP wait ──────────────────────────────────────────────────────

        let credential_count = self.credential_count;
        let now = self.timer.get_counter();

        // --- Display priority ---
        if let Some(error) = startup_error() {
            if now >= self.last_display_update + MicrosDurationU64::millis(500) {
                self.ui
                    .show_status("rustyRPFkey Stick", error.message(), None);
                self.last_display_update = now;
            }
            self.ui.set_led_error();
            return;
        }
        if let Some(deadline) = self.error_deadline {
            if now < deadline {
                if now >= self.last_display_update + MicrosDurationU64::millis(500) {
                    self.ui.show_status(
                        "rustyRPFkey Stick",
                        self.error_message.as_str(),
                        Some(credential_count as u8),
                    );
                    self.last_display_update = now;
                }
                self.ui.set_led_error();
                return;
            }
            self.error_deadline = None;
        } else if let Some(deadline) = self.confirm_deadline {
            if now < deadline {
                if now >= self.last_display_update + MicrosDurationU64::millis(500) {
                    self.ui.show_status(
                        "rustyRPFkey Stick",
                        "Confirmed",
                        Some(credential_count as u8),
                    );
                    self.last_display_update = now;
                }
                self.ui.set_led_user_confirmed();
                return;
            }
            self.confirm_deadline = None;
        } else if self.next_keepalive.is_some() {
            // CTAP command in flight — show processing message with spinner.
            if now >= self.last_display_update + MicrosDurationU64::millis(150) {
                self.processing_frame = self.processing_frame.wrapping_add(1);
                const SPINNERS: [&str; 4] = ["|", "/", "-", "\\"];
                let s = SPINNERS[(self.processing_frame % 4) as usize];
                let mut msg = heapless::String::<24>::new();
                use core::fmt::Write as FmtWrite;
                let _ = FmtWrite::write_fmt(&mut msg, format_args!("Processing {}", s));
                self.ui.show_status(
                    "rustyRPFkey Stick",
                    msg.as_str(),
                    Some(credential_count as u8),
                );
                self.last_display_update = now;
            }
            self.ui.set_led_activity();
        } else {
            if let Some(deadline) = self.led_activity_deadline {
                if now < deadline {
                    self.ui.set_led_activity();
                } else {
                    self.led_activity_deadline = None;
                }
            }

            if now >= self.last_display_update + MicrosDurationU64::millis(500) {
                self.ui.show_status(
                    "rustyRPFkey Stick",
                    "Waiting...",
                    Some(credential_count as u8),
                );
                self.last_display_update = now;
            }
            if self.led_activity_deadline.is_none() {
                self.ui.set_led_idle();
            }
        }

        // Check if Core 1 has requested a flush and enough time has passed.
        // Postpone during UP ceremony — handling MSG_CMD_FLUSH while Core 1
        // is blocked in wait_for_user_presence would deadlock the FIFO.
        if self.flush_requested && !self.flush_in_progress && self.up_wait.is_none() {
            if let Some(idle) = self
                .timer
                .get_counter()
                .checked_duration_since(self.last_usb_activity)
            {
                if idle >= MicrosDurationU64::millis(100) && self.sio.fifo.is_write_ready() {
                    debug!("Core 0: Triggering flush after 100ms idle");
                    self.sio.fifo.write(MSG_CMD_FLUSH);
                    sev(); // Wake Core 1
                    self.flush_in_progress = true;
                    // Don't clear flush_requested here - Core 1 will clear it via MSG_RESP_FLUSHED
                    self.last_usb_activity = self.timer.get_counter(); // Reset idle timer after requesting flush
                }
            }
        }
    }

    fn allocate_cid(&mut self) -> u32 {
        let cid = self.next_cid;
        self.next_cid = self.next_cid.wrapping_add(1);
        // 0 and the broadcast channel are reserved.
        if matches!(self.next_cid, 0 | BROADCAST_CID) {
            self.next_cid = 1;
        }
        cid
    }

    fn send_reject(&mut self, rejected: CtapHidReject) {
        let (resp, _) = build_error_response(rejected.cid, rejected.code);
        self.enqueue_report(resp);
    }

    /// Do not wait for the button any longer if the pending request came from
    /// channel `cid`.  Core 1 then answers it with KEEPALIVE_CANCEL.
    fn cancel_user_presence(&mut self, cid: u32) {
        if !self.ctap_in_flight || cid != self.ctap_in_flight_cid {
            return;
        }
        if self.up_wait.take().is_none() {
            // Core 1 has not asked for the button yet.
            self.cancel_requested = true;
            return;
        }
        self.confirm_deadline = None;
        self.next_keepalive = None;
        self.sio
            .fifo
            .write_blocking(MSG_RESP_USER_ABSENT | 1 /* cancelled */);
        sev();
        self.ui.set_led_idle();
    }

    /// Give up the request of channel `cid`, without sending its response.
    fn abort_ctap_request(&mut self, cid: u32) {
        if self.ctap_in_flight && cid == self.ctap_in_flight_cid {
            self.cancel_user_presence(cid);
            self.next_keepalive = None;
            self.discard_response = true;
        }
    }

    fn respond_cbor(&mut self, cid: u32, data: &[u8]) {
        if startup_error().is_some() {
            let (resp, _) = build_error_response(cid, ERR_OTHER);
            self.enqueue_report(resp);
            return;
        }

        // Send CTAP request to Core 1 for processing
        debug!(
            "Core 0: Sending CTAP request to Core 1 cid={=u32} len={=usize}",
            cid,
            data.len()
        );
        // Write request data to shared buffer
        if let Err(_) = SHARED_STATE.ctap_buffer.write_request(cid, data) {
            warn!("Failed to write CTAP request to shared buffer");
            let (resp, _) = build_error_response(cid, ERR_CHANNEL_BUSY);
            self.enqueue_report(resp);
            return;
        }

        // Latch the in-flight flag so new CBOR requests are rejected
        // while Core 1 is processing.
        self.ctap_in_flight = true;
        self.discard_response = false;
        self.cancel_requested = false;
        self.ctap_in_flight_cid = cid;
        let now = self.timer.get_counter();
        self.next_keepalive = Some(now + MicrosDurationU64::millis(100));
        self.keepalive_status = KEEPALIVE_STATUS_PROCESSING;
        self.led_activity_deadline = Some(now + MicrosDurationU64::millis(500));

        // Send command via FIFO — use write_blocking to ensure it is never
        // silently dropped when the FIFO is momentarily full.
        self.sio.fifo.write_blocking(MSG_CMD_PROCESS_CTAP);
        sev(); // Wake Core 1

        debug!("Core 0: CTAP request sent to Core 1 via FIFO");
        // Response will be processed in tick() when Core 1 sends it back
    }

    fn enqueue_report(&mut self, report: [u8; 64]) {
        let usb = &mut self.usb;
        if !self.tx_queue.send(report, |r| write_to_endpoint(usb, r)) {
            warn!("CTAPHID TX queue full, dropping report");
        }
    }

    fn flush_tx_queue(&mut self) {
        let usb = &mut self.usb;
        self.tx_queue.flush(|r| write_to_endpoint(usb, r));
    }

    fn set_error(&mut self, status: u8) {
        let mut message = heapless::String::<32>::new();
        let _ = match status {
            CTAP2_ERR_KEY_STORE_FULL => message.push_str("DB full"),
            CTAP2_ERR_NO_CREDENTIALS => message.push_str("No creds"),
            CTAP2_ERR_DENIED => message.push_str("Denied"),
            CTAP2_ERR_PIN_NOT_SET => message.push_str("PIN not set"),
            CTAP2_ERR_PIN_INVALID => message.push_str("PIN invalid"),
            CTAP2_ERR_PIN_BLOCKED => message.push_str("PIN blocked"),
            CTAP2_ERR_PIN_AUTH_BLOCKED => message.push_str("Replug, retry PIN"),
            CTAP2_ERR_PIN_AUTH_ERR => message.push_str("PIN auth err"),
            CTAP2_ERR_PIN_REQUIRED => message.push_str("PIN required"),
            CTAP2_ERR_CANCELLED => message.push_str("Cancelled"),
            CTAP2_ERR_USER_ACTION_TIMEOUT => message.push_str("Timeout"),
            CTAP2_ERR_UP_REQUIRED => message.push_str("UP required"),
            CTAP2_ERR_INVALID_OPTION => message.push_str("Invalid opt"),
            CTAP2_ERR_NOT_ALLOWED => message.push_str("Not allowed"),
            _ => {
                use core::fmt::Write as FmtWrite;
                let _ = FmtWrite::write_fmt(&mut message, format_args!("Err 0x{:02x}", status));
                Ok(())
            }
        };
        if message.is_empty() {
            let _ = message.push_str("CTAP error");
        }
        warn!(
            "CTAP error status={=u8:#04x} msg={=str}",
            status,
            message.as_str()
        );
        self.error_message = message;
        self.error_deadline = Some(self.timer.get_counter() + MicrosDurationU64::secs(3));
        self.ui.set_led_error();
    }
}

fn write_to_endpoint(usb: &mut UsbCtap, report: &[u8; 64]) -> Result<(), EndpointBusy> {
    match usb.write_report(report) {
        Err(UsbError::WouldBlock) => Err(EndpointBusy),
        Err(_) => {
            // Retrying would not help; drop the report.
            warn!("CTAPHID TX write failed");
            Ok(())
        }
        Ok(_) => Ok(()),
    }
}
