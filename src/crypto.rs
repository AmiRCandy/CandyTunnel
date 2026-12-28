//! Wire encryption modes for CandyTunnel frames.
//!
//! Default behaviour is unchanged:
//! - `enable_xor = false` → plaintext
//! - `enable_xor = true`  → legacy ChaCha20 (`[nonce:12][ciphertext]`)
//!
//! Authenticated encryption is opt-in via `crypto_mode = "aead"` and uses
//! ChaCha20-Poly1305 (`[nonce:12][ciphertext][tag:16]`). Both peers must use
//! the same mode; old peers cannot decode AEAD frames.

use bytes::{BufMut, Bytes, BytesMut};
use chacha20poly1305::aead::{Aead, KeyInit};
use chacha20poly1305::{ChaCha20Poly1305, Nonce};
use sha2::{Digest, Sha256};

use crate::xor::{XorCipher, XOR_NONCE_LEN};

/// Poly1305 tag length appended to AEAD frames.
pub const AEAD_TAG_LEN: usize = 16;
/// Nonce length shared by legacy ChaCha20 and AEAD modes.
pub const AEAD_NONCE_LEN: usize = 12;

/// Selected wire encryption mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CryptoMode {
    /// No encryption.
    None,
    /// Legacy ChaCha20 stream cipher (no tag). Compatible with v4.1.
    ChaCha20,
    /// ChaCha20-Poly1305 AEAD. Opt-in; not wire-compatible with ChaCha20.
    Aead,
}

impl CryptoMode {
    pub fn parse(s: &str) -> anyhow::Result<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "" | "auto" => Ok(Self::None), // caller substitutes enable_xor
            "none" | "off" | "plain" => Ok(Self::None),
            "chacha20" | "xor" | "stream" => Ok(Self::ChaCha20),
            "aead" | "chacha20poly1305" | "chacha20-poly1305" => Ok(Self::Aead),
            other => anyhow::bail!("unknown crypto_mode '{other}' (none|chacha20|aead)"),
        }
    }

    /// Extra bytes added on the wire versus plaintext.
    pub fn overhead(self) -> usize {
        match self {
            Self::None => 0,
            Self::ChaCha20 => XOR_NONCE_LEN,
            Self::Aead => AEAD_NONCE_LEN + AEAD_TAG_LEN,
        }
    }
}

/// Frame encryptor/decryptor covering all supported modes.
#[derive(Clone)]
pub struct FrameCrypto {
    mode: CryptoMode,
    xor: Option<XorCipher>,
    aead: Option<ChaCha20Poly1305>,
}

impl std::fmt::Debug for FrameCrypto {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FrameCrypto").field("mode", &self.mode).finish()
    }
}

impl FrameCrypto {
    pub fn none() -> Self {
        Self { mode: CryptoMode::None, xor: None, aead: None }
    }

    pub fn from_mode(mode: CryptoMode, key: &str) -> Self {
        match mode {
            CryptoMode::None => Self::none(),
            CryptoMode::ChaCha20 => Self {
                mode,
                xor: Some(XorCipher::new(key)),
                aead: None,
            },
            CryptoMode::Aead => {
                let mut h = Sha256::new();
                h.update(b"CandyTunnel-ChaCha20Poly1305-v1:");
                h.update(key.as_bytes());
                let hash: [u8; 32] = h.finalize().into();
                Self {
                    mode,
                    xor: None,
                    aead: Some(ChaCha20Poly1305::new((&hash).into())),
                }
            }
        }
    }

    pub fn mode(&self) -> CryptoMode {
        self.mode
    }

    pub fn is_enabled(&self) -> bool {
        self.mode != CryptoMode::None
    }

    /// Encrypt `plaintext` according to the configured mode.
    pub fn encrypt(&self, plaintext: &[u8]) -> Bytes {
        match self.mode {
            CryptoMode::None => Bytes::copy_from_slice(plaintext),
            CryptoMode::ChaCha20 => self.xor.as_ref().unwrap().encrypt(plaintext),
            CryptoMode::Aead => self.encrypt_aead(plaintext),
        }
    }

    /// Encrypt into `out`, replacing its contents.
    pub fn encrypt_into(&self, plaintext: &[u8], out: &mut BytesMut) {
        out.clear();
        match self.mode {
            CryptoMode::None => out.extend_from_slice(plaintext),
            CryptoMode::ChaCha20 => {
                let enc = self.xor.as_ref().unwrap().encrypt(plaintext);
                out.extend_from_slice(&enc);
            }
            CryptoMode::Aead => {
                let enc = self.encrypt_aead(plaintext);
                out.extend_from_slice(&enc);
            }
        }
    }

    /// Decrypt a frame. Returns `None` on truncation or AEAD tag failure.
    pub fn decrypt(&self, frame: Bytes) -> Option<Bytes> {
        match self.mode {
            CryptoMode::None => Some(frame),
            CryptoMode::ChaCha20 => self.xor.as_ref().unwrap().decrypt(frame),
            CryptoMode::Aead => self.decrypt_aead(frame),
        }
    }

    fn encrypt_aead(&self, plaintext: &[u8]) -> Bytes {
        let nonce_bytes: [u8; 12] = rand::random();
        let nonce = Nonce::from_slice(&nonce_bytes);
        let cipher = self.aead.as_ref().unwrap();
        let ct = cipher
            .encrypt(nonce, plaintext)
            .expect("ChaCha20-Poly1305 encrypt");
        let mut out = BytesMut::with_capacity(AEAD_NONCE_LEN + ct.len());
        out.put_slice(&nonce_bytes);
        out.extend_from_slice(&ct);
        out.freeze()
    }

    fn decrypt_aead(&self, frame: Bytes) -> Option<Bytes> {
        if frame.len() < AEAD_NONCE_LEN + AEAD_TAG_LEN {
            return None;
        }
        let nonce = Nonce::from_slice(&frame[..AEAD_NONCE_LEN]);
        let cipher = self.aead.as_ref()?;
        let pt = cipher.decrypt(nonce, &frame[AEAD_NONCE_LEN..]).ok()?;
        Some(Bytes::from(pt))
    }
}

/// Apply optional encryption used by the raw sender path.
pub fn maybe_encrypt(crypto: &FrameCrypto, payload: Bytes) -> Bytes {
    if crypto.is_enabled() {
        crypto.encrypt(&payload)
    } else {
        payload
    }
}

/// Apply optional decryption used by the raw receiver path.
pub fn maybe_decrypt(crypto: &FrameCrypto, payload: Bytes) -> Option<Bytes> {
    if crypto.is_enabled() {
        crypto.decrypt(payload)
    } else {
        Some(payload)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn aead_roundtrip() {
        let c = FrameCrypto::from_mode(CryptoMode::Aead, "secret-key");
        let pt = b"CandyTunnel AEAD payload";
        let enc = c.encrypt(pt);
        assert_eq!(enc.len(), pt.len() + AEAD_NONCE_LEN + AEAD_TAG_LEN);
        let dec = c.decrypt(enc).unwrap();
        assert_eq!(&dec[..], pt);
    }

    #[test]
    fn aead_tamper_rejected() {
        let c = FrameCrypto::from_mode(CryptoMode::Aead, "secret-key");
        let mut enc = c.encrypt(b"authenticated").to_vec();
        let last = enc.len() - 1;
        enc[last] ^= 0x01;
        assert!(c.decrypt(Bytes::from(enc)).is_none());
    }

    #[test]
    fn aead_wrong_key_rejected() {
        let a = FrameCrypto::from_mode(CryptoMode::Aead, "key-a");
        let b = FrameCrypto::from_mode(CryptoMode::Aead, "key-b");
        let enc = a.encrypt(b"hello");
        assert!(b.decrypt(enc).is_none());
    }

    #[test]
    fn chacha20_legacy_still_works() {
        let c = FrameCrypto::from_mode(CryptoMode::ChaCha20, "legacy");
        let enc = c.encrypt(b"legacy-frame");
        assert_eq!(enc.len(), 12 + 12);
        let dec = c.decrypt(enc).unwrap();
        assert_eq!(&dec[..], b"legacy-frame");
    }

    #[test]
    fn none_is_identity() {
        let c = FrameCrypto::none();
        let enc = c.encrypt(b"plain");
        assert_eq!(&enc[..], b"plain");
        assert_eq!(&c.decrypt(enc).unwrap()[..], b"plain");
    }

    #[test]
    fn overhead_sizes() {
        assert_eq!(CryptoMode::None.overhead(), 0);
        assert_eq!(CryptoMode::ChaCha20.overhead(), 12);
        assert_eq!(CryptoMode::Aead.overhead(), 28);
    }
}
