//! CTAPHID packet parsing and assembly.

#![allow(dead_code)]

use heapless::{Deque, Vec};

pub const REPORT_SIZE: usize = 64;
pub const INIT_DATA_SIZE: usize = 57;
pub const CONT_DATA_SIZE: usize = 59;
/// One init packet plus the continuation packets for a 1024-byte message.
pub const MAX_RESPONSE_FRAMES: usize = 1 + (1024 - INIT_DATA_SIZE).div_ceil(CONT_DATA_SIZE);

pub const CMD_PING: u8 = 0x01;
pub const CMD_MSG: u8 = 0x03;
pub const CMD_INIT: u8 = 0x06;
pub const CMD_WINK: u8 = 0x08;
pub const CMD_CBOR: u8 = 0x10;
pub const CMD_CANCEL: u8 = 0x11;
pub const CMD_KEEPALIVE: u8 = 0x3B;
pub const CMD_ERROR: u8 = 0x3F;

pub const CAPABILITY_WINK: u8 = 0x01;
pub const CAPABILITY_CBOR: u8 = 0x04;
pub const CAPABILITY_NMSG: u8 = 0x08;

pub const ERR_INVALID_CMD: u8 = 0x01;
pub const ERR_INVALID_PAR: u8 = 0x02;
pub const ERR_INVALID_LEN: u8 = 0x03;
pub const ERR_INVALID_SEQ: u8 = 0x04;
pub const ERR_MSG_TIMEOUT: u8 = 0x05;
pub const ERR_CHANNEL_BUSY: u8 = 0x06;
pub const ERR_LOCK_REQUIRED: u8 = 0x0A;
pub const ERR_INVALID_CHANNEL: u8 = 0x0B;
pub const ERR_OTHER: u8 = 0x7F;

pub const KEEPALIVE_STATUS_PROCESSING: u8 = 0x01;
pub const KEEPALIVE_STATUS_UP_NEEDED: u8 = 0x02;

#[repr(C, packed)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct CtapHidInitHeader {
    cid: [u8; 4],
    cmd: u8,
    len: [u8; 2],
}

impl CtapHidInitHeader {
    fn to_bytes(self) -> [u8; 7] {
        let mut out = [0u8; 7];
        out[0..4].copy_from_slice(&self.cid);
        out[4] = self.cmd;
        out[5..7].copy_from_slice(&self.len);
        out
    }
}

#[repr(C, packed)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct CtapHidContHeader {
    cid: [u8; 4],
    seq: u8,
}

impl CtapHidContHeader {
    fn to_bytes(self) -> [u8; 5] {
        let mut out = [0u8; 5];
        out[0..4].copy_from_slice(&self.cid);
        out[4] = self.seq;
        out
    }
}

#[repr(C, packed)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct CtapHidInitResponsePayload {
    nonce: [u8; 8],
    new_cid: [u8; 4],
    protocol_version: u8,
    major: u8,
    minor: u8,
    build: u8,
    capabilities: u8,
}

impl CtapHidInitResponsePayload {
    fn to_bytes(self) -> [u8; 17] {
        let mut out = [0u8; 17];
        out[0..8].copy_from_slice(&self.nonce);
        out[8..12].copy_from_slice(&self.new_cid);
        out[12] = self.protocol_version;
        out[13] = self.major;
        out[14] = self.minor;
        out[15] = self.build;
        out[16] = self.capabilities;
        out
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CtapHidError {
    InvalidPacket,
    Sequence,
    Overflow,
    LengthMismatch,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CtapHidPacket<'a> {
    Init {
        cid: u32,
        cmd: u8,
        len: u16,
        data: &'a [u8],
    },
    Cont {
        cid: u32,
        seq: u8,
        data: &'a [u8],
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CtapHidMessage<const N: usize> {
    pub cid: u32,
    pub cmd: u8,
    pub data: Vec<u8, N>,
}

pub fn parse_packet(buf: &[u8; REPORT_SIZE]) -> Result<CtapHidPacket<'_>, CtapHidError> {
    let cid = u32::from_be_bytes([buf[0], buf[1], buf[2], buf[3]]);
    let tag = buf[4];
    if (tag & 0x80) != 0 {
        // Init packet
        let cmd = tag & 0x7F;
        let len = u16::from_be_bytes([buf[5], buf[6]]);
        Ok(CtapHidPacket::Init {
            cid,
            cmd,
            len,
            data: &buf[7..],
        })
    } else {
        // Continuation packet
        Ok(CtapHidPacket::Cont {
            cid,
            seq: tag,
            data: &buf[5..],
        })
    }
}

pub struct CtapHidAssembler<const N: usize> {
    cid: u32,
    cmd: u8,
    len: u16,
    next_seq: u8,
    active: bool,
    buffer: Vec<u8, N>,
}

pub fn build_init_response(
    request_cid: u32,
    nonce: &[u8; 8],
    new_cid: u32,
) -> ([u8; REPORT_SIZE], usize) {
    let payload = CtapHidInitResponsePayload {
        nonce: *nonce,
        new_cid: new_cid.to_be_bytes(),
        protocol_version: 2,
        major: 1,
        minor: 0,
        build: 0,
        capabilities: CAPABILITY_CBOR | CAPABILITY_WINK | CAPABILITY_NMSG,
    };

    build_init_packet(request_cid, CMD_INIT, &payload.to_bytes())
}

pub fn build_ping_response(cid: u32, data: &[u8]) -> ([u8; REPORT_SIZE], usize) {
    build_init_packet(cid, CMD_PING, data)
}

pub fn build_error_response(cid: u32, code: u8) -> ([u8; REPORT_SIZE], usize) {
    build_init_packet(cid, CMD_ERROR, &[code])
}

pub fn build_keepalive_response(cid: u32, status: u8) -> ([u8; REPORT_SIZE], usize) {
    build_init_packet(cid, CMD_KEEPALIVE, &[status])
}

pub fn build_init_packet(cid: u32, cmd: u8, payload: &[u8]) -> ([u8; REPORT_SIZE], usize) {
    let mut out = [0u8; REPORT_SIZE];
    let header = CtapHidInitHeader {
        cid: cid.to_be_bytes(),
        cmd: cmd | 0x80,
        len: (payload.len() as u16).to_be_bytes(),
    };
    let header_bytes = header.to_bytes();
    out[0..header_bytes.len()].copy_from_slice(&header_bytes);

    let len = payload.len().min(INIT_DATA_SIZE);
    out[header_bytes.len()..header_bytes.len() + len].copy_from_slice(&payload[..len]);
    (out, header_bytes.len() + len)
}

pub fn build_response_packets(
    cid: u32,
    cmd: u8,
    payload: &[u8],
) -> Result<Vec<[u8; REPORT_SIZE], MAX_RESPONSE_FRAMES>, CtapHidError> {
    let mut packets: Vec<[u8; REPORT_SIZE], MAX_RESPONSE_FRAMES> = Vec::new();

    let total_len = payload.len();
    let mut offset = 0usize;

    // Init packet
    let mut init = [0u8; REPORT_SIZE];
    let init_header = CtapHidInitHeader {
        cid: cid.to_be_bytes(),
        cmd: cmd | 0x80,
        len: (total_len as u16).to_be_bytes(),
    };
    let init_header_bytes = init_header.to_bytes();
    init[0..init_header_bytes.len()].copy_from_slice(&init_header_bytes);

    let init_len = core::cmp::min(INIT_DATA_SIZE, total_len);
    init[init_header_bytes.len()..init_header_bytes.len() + init_len]
        .copy_from_slice(&payload[..init_len]);
    offset += init_len;
    packets.push(init).map_err(|_| CtapHidError::Overflow)?;

    // Continuation packets
    let mut seq: u8 = 0;
    while offset < total_len {
        let mut cont = [0u8; REPORT_SIZE];
        let cont_header = CtapHidContHeader {
            cid: cid.to_be_bytes(),
            seq,
        };
        let cont_header_bytes = cont_header.to_bytes();
        cont[0..cont_header_bytes.len()].copy_from_slice(&cont_header_bytes);
        let remaining = total_len - offset;
        let chunk = core::cmp::min(CONT_DATA_SIZE, remaining);
        cont[cont_header_bytes.len()..cont_header_bytes.len() + chunk]
            .copy_from_slice(&payload[offset..offset + chunk]);
        offset += chunk;
        seq = seq.wrapping_add(1);
        packets.push(cont).map_err(|_| CtapHidError::Overflow)?;
    }

    Ok(packets)
}

/// The endpoint still holds the previous report; try again later.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EndpointBusy;

/// Reports waiting for the USB endpoint, sent strictly in order.
///
/// `write` hands one report to the endpoint.
pub struct TxQueue<const N: usize> {
    queue: Deque<[u8; REPORT_SIZE], N>,
}

impl<const N: usize> TxQueue<N> {
    pub const fn new() -> Self {
        Self {
            queue: Deque::new(),
        }
    }

    pub fn is_empty(&self) -> bool {
        self.queue.is_empty()
    }

    /// Send a report behind everything already queued.
    ///
    /// Returns `false` if the queue is full and the report was dropped.
    pub fn send(
        &mut self,
        report: [u8; REPORT_SIZE],
        mut write: impl FnMut(&[u8; REPORT_SIZE]) -> Result<(), EndpointBusy>,
    ) -> bool {
        self.flush(&mut write);
        if self.queue.is_empty() && write(&report).is_ok() {
            return true;
        }
        self.queue.push_back(report).is_ok()
    }

    /// Hand over queued reports until the endpoint is busy.
    pub fn flush(&mut self, mut write: impl FnMut(&[u8; REPORT_SIZE]) -> Result<(), EndpointBusy>) {
        while let Some(report) = self.queue.front() {
            if write(report).is_err() {
                break;
            }
            self.queue.pop_front();
        }
    }
}

impl<const N: usize> CtapHidAssembler<N> {
    pub fn new() -> Self {
        Self {
            cid: 0,
            cmd: 0,
            len: 0,
            next_seq: 0,
            active: false,
            buffer: Vec::new(),
        }
    }

    pub fn reset(&mut self) {
        self.cid = 0;
        self.cmd = 0;
        self.len = 0;
        self.next_seq = 0;
        self.active = false;
        self.buffer.clear();
    }

    pub fn ingest(
        &mut self,
        packet: CtapHidPacket<'_>,
    ) -> Result<Option<CtapHidMessage<N>>, CtapHidError> {
        match packet {
            CtapHidPacket::Init {
                cid,
                cmd,
                len,
                data,
            } => {
                self.reset();
                self.cid = cid;
                self.cmd = cmd;
                self.len = len;
                self.active = true;

                let take = core::cmp::min(len as usize, data.len());
                self.buffer
                    .extend_from_slice(&data[..take])
                    .map_err(|_| CtapHidError::Overflow)?;

                if self.buffer.len() >= len as usize {
                    let msg = CtapHidMessage {
                        cid: self.cid,
                        cmd: self.cmd,
                        data: self.buffer.clone(),
                    };
                    self.reset();
                    Ok(Some(msg))
                } else {
                    Ok(None)
                }
            }
            CtapHidPacket::Cont { cid, seq, data } => {
                if !self.active || cid != self.cid || seq != self.next_seq {
                    return Err(CtapHidError::Sequence);
                }
                self.next_seq = self.next_seq.wrapping_add(1);

                let remaining = self.len as usize - self.buffer.len();
                let take = core::cmp::min(remaining, data.len());
                self.buffer
                    .extend_from_slice(&data[..take])
                    .map_err(|_| CtapHidError::Overflow)?;

                if self.buffer.len() == self.len as usize {
                    let msg = CtapHidMessage {
                        cid: self.cid,
                        cmd: self.cmd,
                        data: self.buffer.clone(),
                    };
                    self.reset();
                    Ok(Some(msg))
                } else if self.buffer.len() < self.len as usize {
                    Ok(None)
                } else {
                    Err(CtapHidError::LengthMismatch)
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reports_stay_in_order_when_the_host_polls_in_between() {
        let mut queue = TxQueue::<8>::new();
        let mut sent = std::vec::Vec::new();
        // The endpoint takes one report whenever the host has polled.
        let mut free = true;
        for n in 0..6u8 {
            // The host polls before every second report.
            free |= n % 2 == 0;
            assert!(queue.send([n; REPORT_SIZE], |r| {
                if !core::mem::take(&mut free) {
                    return Err(EndpointBusy);
                }
                sent.push(r[0]);
                Ok(())
            }));
        }
        assert!(!queue.is_empty());
        queue.flush(|r| {
            sent.push(r[0]);
            Ok(())
        });
        assert_eq!(sent, [0, 1, 2, 3, 4, 5]);
        assert!(queue.is_empty());
    }

    #[test]
    fn a_full_queue_reports_the_drop() {
        let mut queue = TxQueue::<2>::new();
        let busy = |_: &[u8; REPORT_SIZE]| Err(EndpointBusy);
        assert!(queue.send([0; REPORT_SIZE], busy));
        assert!(queue.send([1; REPORT_SIZE], busy));
        assert!(!queue.send([2; REPORT_SIZE], busy));
    }
}
