//! The pieces of the Gossamer standard library `jwt.rs` was written
//! against: its error type and the hash, MAC, and comparison helpers.

use std::fmt;

/// An error with the message a Gossamer `errors::Error` carries.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Error(String);

impl Error {
    /// An error reading `message`.
    pub fn new(message: impl Into<String>) -> Self {
        Self(message.into())
    }

    /// The message.
    #[must_use]
    pub fn message(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for Error {}

pub mod crypto {
    pub mod sha512 {
        use sha2::Digest;

        /// The SHA-512 digest of `input`.
        #[must_use]
        pub fn digest(input: &[u8]) -> [u8; 64] {
            sha2::Sha512::digest(input).into()
        }
    }

    pub mod hmac {
        use hmac::Mac;

        /// The HMAC-SHA-1 of `message` under `key`.
        #[must_use]
        pub fn sha1_mac(key: &[u8], message: &[u8]) -> [u8; 20] {
            // HMAC takes a key of any length, so construction cannot fail.
            let mut mac = <hmac::Hmac<sha1::Sha1>>::new_from_slice(key)
                .unwrap_or_else(|_| unreachable!("HMAC accepts every key length"));
            mac.update(message);
            mac.finalize().into_bytes().into()
        }

        /// The HMAC-SHA-256 of `message` under `key`.
        #[must_use]
        pub fn sha256_mac(key: &[u8], message: &[u8]) -> [u8; 32] {
            // HMAC takes a key of any length, so construction cannot fail.
            let mut mac = <hmac::Hmac<sha2::Sha256>>::new_from_slice(key)
                .unwrap_or_else(|_| unreachable!("HMAC accepts every key length"));
            mac.update(message);
            mac.finalize().into_bytes().into()
        }
    }

    pub mod subtle {
        /// Whether `a` and `b` are equal, in time that depends only on their
        /// lengths.
        #[must_use]
        pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
            if a.len() != b.len() {
                return false;
            }
            a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
        }
    }

    #[cfg(test)]
    pub mod rand {
        /// The OS random source, in the forms P-256 (`rand_core` 0.10) and
        /// Ed25519 (`rand_core` 0.6) generate keys from.
        pub struct OsRng;

        fn fill(dest: &mut [u8]) {
            getrandom::fill(dest).unwrap_or_else(|e| panic!("the OS random source failed: {e}"));
        }

        impl rand_core::CryptoRng for OsRng {}

        impl p256::elliptic_curve::rand_core::TryCryptoRng for OsRng {}

        impl p256::elliptic_curve::rand_core::TryRng for OsRng {
            type Error = core::convert::Infallible;

            fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
                Ok(rand_core::RngCore::next_u32(self))
            }

            fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
                Ok(rand_core::RngCore::next_u64(self))
            }

            fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), Self::Error> {
                fill(dest);
                Ok(())
            }
        }

        impl rand_core::RngCore for OsRng {
            fn next_u32(&mut self) -> u32 {
                let mut buf = [0u8; 4];
                fill(&mut buf);
                u32::from_le_bytes(buf)
            }

            fn next_u64(&mut self) -> u64 {
                let mut buf = [0u8; 8];
                fill(&mut buf);
                u64::from_le_bytes(buf)
            }

            fn fill_bytes(&mut self, dest: &mut [u8]) {
                fill(dest);
            }

            fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), rand_core::Error> {
                fill(dest);
                Ok(())
            }
        }
    }

    #[cfg(test)]
    pub mod ecdsa {
        use p256::ecdsa::SigningKey;
        use p256::elliptic_curve::Generate;
        use p256::pkcs8::{EncodePrivateKey, EncodePublicKey, LineEnding};

        /// A fresh P-256 key pair as PKCS#8 and SPKI PEM.
        pub fn keypair_pem() -> Result<(String, String), crate::support::Error> {
            let signing = SigningKey::generate_from_rng(&mut super::rand::OsRng);
            let secret = signing
                .to_pkcs8_pem(LineEnding::LF)
                .map_err(|e| crate::support::Error::new(e.to_string()))?
                .to_string();
            let public = signing
                .verifying_key()
                .to_public_key_pem(LineEnding::LF)
                .map_err(|e| crate::support::Error::new(e.to_string()))?;
            Ok((secret, public))
        }
    }
}
