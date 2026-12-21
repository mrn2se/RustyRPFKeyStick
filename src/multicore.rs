//! Multi-core coordination for security stick.
//!
//! Core 0: USB + UI (user-facing operations)
//! Core 1: Security operations (CTAP processing, crypto, storage)
//!
//! For inter-processor communications, see [`rp235x_hal::sio::SioFifo`] and [`rp235x_hal::sio::Spinlock0`]

use core::cell::RefCell;
use core::sync::atomic::{AtomicBool, AtomicU8, Ordering};
use critical_section::Mutex;
use heapless::Vec;

/// Maximum size of a CTAP request or response.  Advertised as `maxMsgSize`.
pub const MAX_SHARED_BUFFER: usize = 1024;

// FIFO Message Protocol:
// Messages are u32 values encoded as follows:
// Bits 31-24: Message type (command/response)
// Bits 23-0:  Context data (CID, count, flags, etc.)

/// Message type codes (upper 8 bits)
pub const MSG_CMD_PROCESS_CTAP: u32 = 0x01_00_00_00;
pub const MSG_CMD_GET_COUNT: u32 = 0x02_00_00_00;
pub const MSG_CMD_FLUSH: u32 = 0x03_00_00_00;
pub const MSG_CMD_SET_UP: u32 = 0x04_00_00_00;
pub const MSG_CMD_PING: u32 = 0x05_00_00_00;
pub const MSG_CMD_WRITE_FLASH: u32 = 0x06_00_00_00;

/// Core 1 → Core 0: request user-presence confirmation
pub const MSG_REQ_USER_PRESENCE: u32 = 0x07_00_00_00;

pub const MSG_RESP_CTAP_READY: u32 = 0x81_00_00_00;
pub const MSG_RESP_COUNT: u32 = 0x82_00_00_00;
pub const MSG_RESP_FLUSHED: u32 = 0x83_00_00_00;
pub const MSG_RESP_UP_SET: u32 = 0x84_00_00_00;
pub const MSG_RESP_PONG: u32 = 0x85_00_00_00;
pub const MSG_RESP_FLASH_WRITTEN: u32 = 0x86_00_00_00;
pub const MSG_REQ_FLUSH_NEEDED: u32 = 0x87_00_00_00;
/// Core 0 → Core 1: user-presence confirmed
pub const MSG_RESP_USER_PRESENT: u32 = 0x88_00_00_00;
/// Core 0 → Core 1: user-presence denied (data: 0=timeout, 1=cancelled)
pub const MSG_RESP_USER_ABSENT: u32 = 0x89_00_00_00;
pub const MSG_RESP_ERROR: u32 = 0xFF_00_00_00;

/// Mask to extract message type
pub const MSG_TYPE_MASK: u32 = 0xFF_00_00_00;
/// Mask to extract context data
pub const MSG_DATA_MASK: u32 = 0x00_FF_FF_FF;

/// Error kinds for security operations
#[derive(Debug, Clone, Copy, defmt::Format)]
#[allow(dead_code)]
pub enum ErrorKind {
    FifoFull,
    StackOverflow,
    InvalidRequest,
    Timeout,
}

/// Shared memory for CTAP request/response data
/// Core 0 writes request, Core 1 reads it and writes response
pub struct CtapBuffer {
    /// Channel ID for the request
    pub cid: Mutex<RefCell<u32>>,
    /// Request data (written by Core 0, read by Core 1)
    pub request: Mutex<RefCell<Vec<u8, MAX_SHARED_BUFFER>>>,
    /// Response data (written by Core 1, read by Core 0)
    pub response: Mutex<RefCell<Vec<u8, MAX_SHARED_BUFFER>>>,
}

impl CtapBuffer {
    pub const fn new() -> Self {
        Self {
            cid: Mutex::new(RefCell::new(0)),
            request: Mutex::new(RefCell::new(Vec::new())),
            response: Mutex::new(RefCell::new(Vec::new())),
        }
    }

    /// Write request data (Core 0)
    pub fn write_request(&self, cid: u32, data: &[u8]) -> Result<(), ()> {
        critical_section::with(|cs| {
            *self.cid.borrow_ref_mut(cs) = cid;
            let mut req = self.request.borrow_ref_mut(cs);
            req.clear();
            req.extend_from_slice(data).map_err(|_| ())
        })
    }

    /// Read request data (Core 1)
    pub fn read_request(&self) -> (u32, Vec<u8, MAX_SHARED_BUFFER>) {
        critical_section::with(|cs| {
            let cid = *self.cid.borrow_ref(cs);
            let req = self.request.borrow_ref(cs);
            let mut data: Vec<u8, MAX_SHARED_BUFFER> = Vec::new();
            let _ = data.extend_from_slice(&req);
            (cid, data)
        })
    }

    /// Write response data (Core 1)
    pub fn write_response(&self, data: &[u8]) -> Result<(), ()> {
        critical_section::with(|cs| {
            let mut resp = self.response.borrow_ref_mut(cs);
            resp.clear();
            resp.extend_from_slice(data).map_err(|_| ())
        })
    }

    /// Read response data (Core 0)
    pub fn read_response(&self) -> Vec<u8, MAX_SHARED_BUFFER> {
        critical_section::with(|cs| {
            let resp = self.response.borrow_ref(cs);
            let mut data: Vec<u8, MAX_SHARED_BUFFER> = Vec::new();
            let _ = data.extend_from_slice(&resp);
            data
        })
    }
}

/// Shared state for inter-core communication (via shared memory, not queues)
pub struct SharedState {
    /// Credential count (updated by Core 1, read by Core 0)
    pub credential_count: Mutex<RefCell<usize>>,
    /// CTAP buffer for request/response
    pub ctap_buffer: CtapBuffer,
}

impl SharedState {
    pub const fn new() -> Self {
        Self {
            credential_count: Mutex::new(RefCell::new(0)),
            ctap_buffer: CtapBuffer::new(),
        }
    }

    /// Set credential count (Core 1)
    pub fn set_credential_count(&self, count: usize) {
        critical_section::with(|cs| {
            let old = *self.credential_count.borrow_ref(cs);
            *self.credential_count.borrow_ref_mut(cs) = count;
            if old != count {
                defmt::debug!("SHARED_STATE: credential_count {} -> {}", old, count);
            }
        });
    }

    /// Get credential count (Core 0)
    pub fn get_credential_count(&self) -> usize {
        critical_section::with(|cs| *self.credential_count.borrow_ref(cs))
    }
}

/// Global shared state instance
pub static SHARED_STATE: SharedState = SharedState::new();

/// Reason why Core 1 could not start.  Without a random source or a storage
/// key the security core must not run; Core 0 shows the error and rejects all
/// CTAP requests.
#[derive(Debug, Clone, Copy, PartialEq, Eq, defmt::Format)]
#[repr(u8)]
pub enum StartupError {
    Rng = 1,
    DeviceKey = 2,
}

impl StartupError {
    /// Short text for the display.
    pub fn message(self) -> &'static str {
        match self {
            StartupError::Rng => "RNG failure",
            StartupError::DeviceKey => "OTP key failure",
        }
    }
}

static STARTUP_ERROR: AtomicU8 = AtomicU8::new(0);

/// Report that Core 1 failed to start (Core 1).
pub fn set_startup_error(error: StartupError) {
    STARTUP_ERROR.store(error as u8, Ordering::Release);
}

/// The error that kept Core 1 from starting, if any (Core 0).
pub fn startup_error() -> Option<StartupError> {
    match STARTUP_ERROR.load(Ordering::Acquire) {
        1 => Some(StartupError::Rng),
        2 => Some(StartupError::DeviceKey),
        _ => None,
    }
}

// Flash write coordination
// Core 1 writes serialized data to this buffer and signals Core 0.
// Core 0 performs the actual flash write from this buffer.

/// Flash write buffer (16KB) - holds serialized storage state
pub static FLASH_WRITE_BUFFER: Mutex<RefCell<[u8; crate::storage::FLASH_STATE_SIZE]>> =
    Mutex::new(RefCell::new([0u8; crate::storage::FLASH_STATE_SIZE]));

/// Flash write slot number (0 or 1)
pub static FLASH_WRITE_SLOT: Mutex<RefCell<usize>> = Mutex::new(RefCell::new(0));

/// Flash write pending flag - Core 1 sets to true, Core 0 clears after write
pub static FLASH_WRITE_PENDING: AtomicBool = AtomicBool::new(false);
