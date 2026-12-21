#![cfg_attr(not(test), no_std)]

pub mod cbor;
#[cfg(test)]
#[allow(dead_code)]
mod ctap;
#[cfg(test)]
mod ctaphid;
pub mod otp_key;
pub mod storage;

#[cfg(not(test))]
pub mod rng;

#[cfg(test)]
pub mod rng {
    use core::result::Result::Ok;
    use rand_chacha::ChaCha20Rng;
    use rand_core::{Rng, SeedableRng, TryCryptoRng, TryRng};

    pub struct RngProvider {
        csprng: ChaCha20Rng,
    }

    impl RngProvider {
        pub fn new_test() -> Self {
            let test_seed = [
                0x01, 0x23, 0x45, 0x67, 0x89, 0xAB, 0xCD, 0xEF, 0xFE, 0xDC, 0xBA, 0x98, 0x76, 0x54,
                0x32, 0x10, 0x0F, 0x1E, 0x2D, 0x3C, 0x4B, 0x5A, 0x69, 0x78, 0x87, 0x96, 0xA5, 0xB4,
                0xC3, 0xD2, 0xE1, 0xF0,
            ];
            Self {
                csprng: ChaCha20Rng::from_seed(test_seed),
            }
        }

        pub fn fill(&mut self, dest: &mut [u8]) -> Result<(), ()> {
            self.csprng.fill_bytes(dest);
            Ok(())
        }
    }

    impl TryRng for RngProvider {
        type Error = core::convert::Infallible;

        fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
            Ok(self.csprng.next_u32())
        }
        fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
            Ok(self.csprng.next_u64())
        }
        fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), Self::Error> {
            self.csprng.fill_bytes(dest);
            Ok(())
        }
    }

    impl TryCryptoRng for RngProvider {}
}

/// Discards defmt output so code that logs can be linked into host tests.
#[cfg(test)]
mod test_logger {
    #[defmt::global_logger]
    struct NullLogger;

    unsafe impl defmt::Logger for NullLogger {
        fn acquire() {}
        unsafe fn flush() {}
        unsafe fn release() {}
        unsafe fn write(_bytes: &[u8]) {}
    }

    defmt::timestamp!("");
}
