#![cfg_attr(not(test), no_std)]

pub mod cbor;
pub mod otp_key;
pub mod storage;

#[cfg(not(test))]
pub mod rng;

#[cfg(test)]
pub mod rng {
    use core::result::Result::Ok;
    use rand_chacha::ChaCha20Rng;
    use rand_core::{RngCore, SeedableRng};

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
}
