use core::ops::FnMut;
use core::ops::FnOnce;
use core::result::Result::{self, Err, Ok};
use heapless::Vec;

const CBOR_BYTES: u8 = 0x40;
const CBOR_TEXT: u8 = 0x60;
const CBOR_ARRAY: u8 = 0x80;
const CBOR_MAP: u8 = 0xA0;
const CBOR_BOOL_FALSE: u8 = 0xF4;
const CBOR_BOOL_TRUE: u8 = 0xF5;

/// Trait for writing CBOR data to a buffer.
pub trait CborWriter {
    /// Pushes a u32 value as CBOR unsigned integer.
    fn push_u32(&mut self, value: u32) -> Result<(), ()>;
    /// Pushes an i32 value as CBOR integer.
    fn push_i32(&mut self, value: i32) -> Result<(), ()>;
    /// Pushes a text string as CBOR text.
    fn push_text(&mut self, text: &str) -> Result<(), ()>;
    /// Pushes bytes as CBOR byte string.
    fn push_bytes(&mut self, data: &[u8]) -> Result<(), ()>;
    /// Pushes an array of items, encoding each with the provided function.
    fn push_array<F, T>(&mut self, items: &[T], encode_item: F) -> Result<(), ()>
    where
        F: FnMut(&mut Self, &T) -> Result<(), ()>;
    /// Starts a CBOR map with the given length.
    fn push_map_start(&mut self, len: u8) -> Result<(), ()>;
    /// Pushes a boolean value.
    fn push_bool(&mut self, b: bool) -> Result<(), ()>;
    /// Pushes raw bytes directly.
    fn push_raw(&mut self, data: &[u8]) -> Result<(), ()>;
    /// Pushes a tiny unsigned integer (0-23).
    fn push_tiny(&mut self, value: u8) -> Result<(), ()>;
    /// Pushes a key-value pair with u8 key.
    fn push_kv<F>(&mut self, key: u8, value_fn: F) -> Result<(), ()>
    where
        F: FnOnce(&mut Self) -> Result<(), ()>;
    /// Pushes a key-value pair with text key.
    fn push_kv_text<F>(&mut self, key: &str, value_fn: F) -> Result<(), ()>
    where
        F: FnOnce(&mut Self) -> Result<(), ()>;
}

impl<const N: usize> CborWriter for Vec<u8, N> {
    fn push_u32(&mut self, value: u32) -> Result<(), ()> {
        if value < 24 {
            self.push(value as u8).map_err(|_| ())?
        } else if value <= 0xFF {
            self.push(0x18).map_err(|_| ())?;
            self.push(value as u8).map_err(|_| ())?;
        } else if value <= 0xFFFF {
            self.push(0x19).map_err(|_| ())?;
            self.extend_from_slice(&(value as u16).to_be_bytes())
                .map_err(|_| ())?;
        } else {
            self.push(0x1A).map_err(|_| ())?;
            self.extend_from_slice(&value.to_be_bytes())
                .map_err(|_| ())?;
        }
        Ok(())
    }

    fn push_i32(&mut self, value: i32) -> Result<(), ()> {
        if value >= 0 {
            return self.push_u32(value as u32);
        }
        let minor = (-1 - value) as u32;
        if minor < 24 {
            self.push(0x20 | minor as u8).map_err(|_| ())?;
        } else if minor <= 0xFF {
            self.push(0x38).map_err(|_| ())?;
            self.push(minor as u8).map_err(|_| ())?;
        } else if minor <= 0xFFFF {
            self.push(0x39).map_err(|_| ())?;
            self.extend_from_slice(&(minor as u16).to_be_bytes())
                .map_err(|_| ())?;
        } else {
            self.push(0x3A).map_err(|_| ())?;
            self.extend_from_slice(&minor.to_be_bytes())
                .map_err(|_| ())?;
        }
        Ok(())
    }

    fn push_text(&mut self, text: &str) -> Result<(), ()> {
        let len = text.len();
        if len < 24 {
            self.push(CBOR_TEXT | len as u8).map_err(|_| ())?;
        } else if len < 256 {
            self.push(0x78).map_err(|_| ())?;
            self.push(len as u8).map_err(|_| ())?;
        } else {
            return Err(());
        }
        self.extend_from_slice(text.as_bytes()).map_err(|_| ())?;
        Ok(())
    }

    fn push_bytes(&mut self, data: &[u8]) -> Result<(), ()> {
        if data.len() < 24 {
            self.push(CBOR_BYTES | data.len() as u8).map_err(|_| ())?;
        } else if data.len() < 256 {
            self.push(0x58).map_err(|_| ())?;
            self.push(data.len() as u8).map_err(|_| ())?;
        } else {
            return Err(());
        }
        self.extend_from_slice(data).map_err(|_| ())?;
        Ok(())
    }

    fn push_array<F, T>(&mut self, items: &[T], mut encode_item: F) -> Result<(), ()>
    where
        F: FnMut(&mut Self, &T) -> Result<(), ()>,
    {
        self.push(CBOR_ARRAY | items.len() as u8).map_err(|_| ())?;
        for item in items {
            encode_item(self, item)?;
        }
        Ok(())
    }

    fn push_map_start(&mut self, len: u8) -> Result<(), ()> {
        self.push(CBOR_MAP | len).map_err(|_| ())
    }

    fn push_bool(&mut self, b: bool) -> Result<(), ()> {
        self.push(if b { CBOR_BOOL_TRUE } else { CBOR_BOOL_FALSE })
            .map_err(|_| ())
    }

    fn push_raw(&mut self, data: &[u8]) -> Result<(), ()> {
        self.extend_from_slice(data).map_err(|_| ())
    }

    fn push_tiny(&mut self, value: u8) -> Result<(), ()> {
        if value < 24 {
            self.push(value).map_err(|_| ())
        } else {
            Err(())
        }
    }

    fn push_kv<F>(&mut self, key: u8, value_fn: F) -> Result<(), ()>
    where
        F: FnOnce(&mut Self) -> Result<(), ()>,
    {
        self.push_tiny(key)?;
        value_fn(self)
    }

    fn push_kv_text<F>(&mut self, key: &str, value_fn: F) -> Result<(), ()>
    where
        F: FnOnce(&mut Self) -> Result<(), ()>,
    {
        self.push_text(key)?;
        value_fn(self)
    }
}
