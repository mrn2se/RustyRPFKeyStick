//! RNG provider using RP2350 TRNG + ChaCha20 CSPRNG.

use rand_chacha::ChaCha20Rng;
use rand_core::{Rng, SeedableRng, TryCryptoRng, TryRng};
use rp235x_hal as hal;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RngError {
    Unavailable,
}

impl core::fmt::Display for RngError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("TRNG unavailable")
    }
}

impl core::error::Error for RngError {}

/// Longest time to wait for one 192-bit block from the TRNG.
const CAPTURE_TIMEOUT_US: u32 = 3_000_000;
/// CPU cycles per microsecond at the 150 MHz system clock.
const CYCLES_PER_US: u32 = 150;

/// How often to try to get the initial seed from the TRNG.
const SEED_ATTEMPTS: usize = 5;

pub struct RngProvider {
    csprng: ChaCha20Rng,
    reseed_bytes: usize,
    trng: hal::pac::TRNG,
    #[cfg(test)]
    test_mode: bool,
}

impl RngProvider {
    /// Seed the CSPRNG from the TRNG.
    ///
    /// `release_trng_reset` must have run before.
    ///
    /// Fails if the TRNG delivers no seed.  There is no fallback: every key
    /// of the device, including the permanent OTP key, depends on this seed.
    pub fn new(trng: hal::pac::TRNG) -> Result<Self, RngError> {
        // A healthy TRNG trips its health tests now and then; try again.
        let seed = (0..SEED_ATTEMPTS)
            .find_map(|_| Self::trng_seed(&trng).ok())
            .ok_or(RngError::Unavailable)?;
        Ok(Self {
            csprng: ChaCha20Rng::from_seed(seed),
            reseed_bytes: 0,
            trng,
            #[cfg(test)]
            test_mode: false,
        })
    }

    /// Create a test RNG with a fixed seed for deterministic testing.
    /// This bypasses hardware TRNG and should only be used in tests.
    #[cfg(test)]
    pub fn new_test() -> Self {
        // Use a fixed seed for reproducible tests
        let test_seed = [
            0x01, 0x23, 0x45, 0x67, 0x89, 0xAB, 0xCD, 0xEF, 0xFE, 0xDC, 0xBA, 0x98, 0x76, 0x54,
            0x32, 0x10, 0x0F, 0x1E, 0x2D, 0x3C, 0x4B, 0x5A, 0x69, 0x78, 0x87, 0x96, 0xA5, 0xB4,
            0xC3, 0xD2, 0xE1, 0xF0,
        ];

        // Create a fake TRNG peripheral (will never be used in test mode)
        // SAFETY: This is only for testing and the TRNG field is never accessed when test_mode=true
        let fake_trng = unsafe { core::mem::zeroed() };

        Self {
            csprng: ChaCha20Rng::from_seed(test_seed),
            reseed_bytes: 0,
            trng: fake_trng,
            test_mode: true,
        }
    }

    pub fn fill(&mut self, dest: &mut [u8]) -> Result<(), RngError> {
        self.csprng.fill_bytes(dest);
        self.reseed_bytes = self.reseed_bytes.saturating_add(dest.len());

        // Skip reseeding in test mode to avoid accessing hardware
        #[cfg(test)]
        if self.test_mode {
            return Ok(());
        }

        if self.reseed_bytes >= 1024 {
            if let Ok(seed) = Self::trng_seed(&self.trng) {
                self.csprng = ChaCha20Rng::from_seed(seed);
                self.reseed_bytes = 0;
            }
        }
        Ok(())
    }

    /// Take the TRNG out of reset.  Call it before Core 1 starts: both cores
    /// would otherwise change the shared RESETS register at the same time.
    pub fn release_trng_reset(resets: &mut hal::pac::RESETS) {
        resets.reset().modify(|_, w| w.trng().clear_bit());
        while resets.reset_done().read().trng().bit_is_clear() {}
    }

    fn trng_seed(trng: &hal::pac::TRNG) -> Result<[u8; 32], RngError> {
        let mut seed = [0u8; 32];
        let mut offset = 0usize;
        while offset < seed.len() {
            let words = trng_capture_words(trng)?;
            for word in words.iter() {
                let bytes = word.to_le_bytes();
                let take = core::cmp::min(seed.len() - offset, bytes.len());
                seed[offset..offset + take].copy_from_slice(&bytes[..take]);
                offset += take;
                if offset >= seed.len() {
                    break;
                }
            }
        }
        Ok(seed)
    }
}

impl TryRng for RngProvider {
    type Error = RngError;

    fn try_next_u32(&mut self) -> Result<u32, RngError> {
        let mut buf = [0u8; 4];
        self.fill(&mut buf)?;
        Ok(u32::from_le_bytes(buf))
    }

    fn try_next_u64(&mut self) -> Result<u64, RngError> {
        let mut buf = [0u8; 8];
        self.fill(&mut buf)?;
        Ok(u64::from_le_bytes(buf))
    }

    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), RngError> {
        self.fill(dest)
    }
}

// Output comes from a ChaCha20 CSPRNG seeded (and periodically reseeded) by the TRNG.
impl TryCryptoRng for RngProvider {}

fn trng_capture_words(trng: &hal::pac::TRNG) -> Result<[u32; 6], RngError> {
    // Reset RNG block.
    trng.trng_sw_reset().write(|w| w.trng_sw_reset().set_bit());

    // Disable interrupts (mask all) and clear status.
    trng.rng_imr().write(|w| unsafe { w.bits(0) });
    trng.rng_icr().write(|w| unsafe { w.bits(0x0F) });

    // Configure sampling: keep default sample rate and keep health tests enabled.
    trng.sample_cnt1().write(|w| unsafe { w.bits(0xFFFF) });
    trng.trng_debug_control().write(|w| {
        w.vnc_bypass().clear_bit();
        w.trng_crngt_bypass().clear_bit();
        w.auto_correlate_bypass().clear_bit()
    });

    // Enable entropy source.
    trng.rnd_source_enable().write(|w| w.rnd_src_en().set_bit());

    // Wait for the 192 bits.  At this sample rate that takes a good part of a
    // second, so bound it by time and not by how fast this loop runs.
    let mut waited_us = 0u32;
    while trng.trng_busy().read().trng_busy().bit_is_set()
        || trng.trng_valid().read().ehr_valid().bit_is_clear()
    {
        let isr = trng.rng_isr().read();
        let failed = isr.vn_err().bit_is_set()
            || isr.crngt_err().bit_is_set()
            || isr.autocorr_err().bit_is_set();
        if failed || waited_us >= CAPTURE_TIMEOUT_US {
            return Err(RngError::Unavailable);
        }
        cortex_m::asm::delay(10 * CYCLES_PER_US);
        waited_us += 10;
    }

    let isr = trng.rng_isr().read();
    if isr.vn_err().bit_is_set() || isr.crngt_err().bit_is_set() || isr.autocorr_err().bit_is_set()
    {
        trng.rng_icr().write(|w| {
            w.vn_err().set_bit();
            w.crngt_err().set_bit();
            w.autocorr_err().set_bit()
        });
        return Err(RngError::Unavailable);
    }

    let words = [
        trng.ehr_data0().read().ehr_data0().bits(),
        trng.ehr_data1().read().ehr_data1().bits(),
        trng.ehr_data2().read().ehr_data2().bits(),
        trng.ehr_data3().read().ehr_data3().bits(),
        trng.ehr_data4().read().ehr_data4().bits(),
        trng.ehr_data5().read().ehr_data5().bits(),
    ];

    // Clear EHR_VALID flag.
    trng.rng_icr().write(|w| w.ehr_valid().set_bit());

    Ok(words)
}
