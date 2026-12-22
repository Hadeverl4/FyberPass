//! Vault file format.
//!
//! ```text
//! magic[8] m_cost:u32 t_cost:u32 p_cost:u32 salt[16] phrase_len:u16 phrase   <- header
//! wrap_nonce[24] wrapped_key[48]                                             <- key slot
//! body_nonce[24] ciphertext...
//! ```
//! master password --Argon2id--> KEK --XChaCha20-Poly1305--> data key --> body.
//! The header authenticates the key slot, and header + key slot authenticate
//! the body, so no field can be changed without decryption failing.

use crate::model::VaultData;
use crate::MAX_PHRASE_LEN;
use argon2::{Algorithm, Argon2, Params, Version};
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use unicode_normalization::UnicodeNormalization;
use zeroize::Zeroizing;

const MAGIC: &[u8; 8] = b"FYBRPSV1";
const SALT: usize = 16;
const NONCE: usize = 24;
const KEY: usize = 32;
const TAG: usize = 16;
const FIXED: usize = 8 + 12 + SALT + 2;

#[derive(Debug, PartialEq, Eq)]
pub enum VaultError {
    /// Not a vault file, or a header with out-of-range values.
    Format,
    /// Wrong password, or the file was modified. Indistinguishable by design.
    Decrypt,
    Kdf,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KdfParams {
    pub m_kib: u32,
    pub t: u32,
    pub p: u32,
}

impl Default for KdfParams {
    fn default() -> Self {
        Self { m_kib: 256 * 1024, t: 3, p: 1 }
    }
}

impl KdfParams {
    /// Checked before allocating anything, so a crafted file can neither
    /// exhaust memory nor downgrade to a trivial KDF.
    fn valid(&self) -> bool {
        (19 * 1024..=1024 * 1024).contains(&self.m_kib)
            && (1..=16).contains(&self.t)
            && (1..=8).contains(&self.p)
    }
}

fn random<const N: usize>() -> [u8; N] {
    let mut b = [0u8; N];
    getrandom::fill(&mut b).expect("system RNG failed");
    b
}

fn derive(password: &str, salt: &[u8], k: KdfParams) -> Result<Zeroizing<[u8; KEY]>, VaultError> {
    // NFC: different keyboards and IMEs encode the same Vietnamese letter
    // either composed or decomposed. Without this the same typed password
    // could fail to open the vault.
    let mut norm = Zeroizing::new(String::with_capacity(password.len() * 4));
    norm.extend(password.nfc());
    let params = Params::new(k.m_kib, k.t, k.p, Some(KEY)).map_err(|_| VaultError::Kdf)?;
    let mut out = Zeroizing::new([0u8; KEY]);
    Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
        .hash_password_into(norm.as_bytes(), salt, out.as_mut())
        .map_err(|_| VaultError::Kdf)?;
    Ok(out)
}

fn cipher(key: &[u8; KEY]) -> XChaCha20Poly1305 {
    XChaCha20Poly1305::new(key.into())
}

struct Parsed<'a> {
    kdf: KdfParams,
    salt: &'a [u8],
    phrase: &'a str,
    header: &'a [u8],
    /// Header plus key slot: the associated data of the body.
    prefix: &'a [u8],
    wrap_nonce: &'a [u8],
    wrapped: &'a [u8],
    body_nonce: &'a [u8],
    body: &'a [u8],
}

fn parse(f: &[u8]) -> Result<Parsed<'_>, VaultError> {
    if f.len() < FIXED || &f[..8] != MAGIC {
        return Err(VaultError::Format);
    }
    let u32_at = |i: usize| u32::from_le_bytes([f[i], f[i + 1], f[i + 2], f[i + 3]]);
    let kdf = KdfParams { m_kib: u32_at(8), t: u32_at(12), p: u32_at(16) };
    let phrase_len = u16::from_le_bytes([f[FIXED - 2], f[FIXED - 1]]) as usize;
    let h = FIXED + phrase_len;
    let slot = h + NONCE + KEY + TAG;
    if !kdf.valid() || phrase_len > MAX_PHRASE_LEN || f.len() < slot + NONCE + TAG {
        return Err(VaultError::Format);
    }
    Ok(Parsed {
        kdf,
        salt: &f[20..20 + SALT],
        phrase: std::str::from_utf8(&f[FIXED..h]).map_err(|_| VaultError::Format)?,
        header: &f[..h],
        prefix: &f[..slot],
        wrap_nonce: &f[h..h + NONCE],
        wrapped: &f[h + NONCE..slot],
        body_nonce: &f[slot..slot + NONCE],
        body: &f[slot + NONCE..],
    })
}

/// The anti-phishing phrase, readable without the password.
pub fn phrase(file: &[u8]) -> Result<String, VaultError> {
    Ok(parse(file)?.phrase.to_owned())
}

/// An unlocked vault's key material. Wiped on drop.
pub struct Keys {
    prefix: Vec<u8>,
    data_key: Zeroizing<[u8; KEY]>,
}

impl Keys {
    /// New salt, new data key, wrapped under `password`.
    pub fn create(password: &str, phrase: &str, kdf: KdfParams) -> Result<Self, VaultError> {
        if !kdf.valid() || phrase.len() > MAX_PHRASE_LEN {
            return Err(VaultError::Format);
        }
        let salt: [u8; SALT] = random();
        let mut prefix = Vec::with_capacity(FIXED + phrase.len() + NONCE + KEY + TAG);
        prefix.extend_from_slice(MAGIC);
        for v in [kdf.m_kib, kdf.t, kdf.p] {
            prefix.extend_from_slice(&v.to_le_bytes());
        }
        prefix.extend_from_slice(&salt);
        prefix.extend_from_slice(&(phrase.len() as u16).to_le_bytes());
        prefix.extend_from_slice(phrase.as_bytes());

        let data_key = Zeroizing::new(random::<KEY>());
        let kek = derive(password, &salt, kdf)?;
        let nonce: [u8; NONCE] = random();
        let wrapped = cipher(&kek)
            .encrypt(XNonce::from_slice(&nonce), Payload { msg: data_key.as_ref(), aad: &prefix })
            .map_err(|_| VaultError::Kdf)?;
        prefix.extend_from_slice(&nonce);
        prefix.extend_from_slice(&wrapped);
        Ok(Self { prefix, data_key })
    }

    /// Encrypts `data` under a fresh nonce and returns the whole file.
    pub fn seal(&self, data: &VaultData) -> Result<Vec<u8>, VaultError> {
        let mut plain = Zeroizing::new(Vec::with_capacity(data.json_bound()));
        serde_json::to_writer(&mut *plain, data).map_err(|_| VaultError::Format)?;
        let nonce: [u8; NONCE] = random();
        let body = cipher(&self.data_key)
            .encrypt(XNonce::from_slice(&nonce), Payload { msg: plain.as_slice(), aad: &self.prefix })
            .map_err(|_| VaultError::Format)?;
        Ok([self.prefix.as_slice(), nonce.as_slice(), body.as_slice()].concat())
    }
}

pub fn open(file: &[u8], password: &str) -> Result<(Keys, VaultData), VaultError> {
    let p = parse(file)?;
    let kek = derive(password, p.salt, p.kdf)?;
    let dk = Zeroizing::new(
        cipher(&kek)
            .decrypt(XNonce::from_slice(p.wrap_nonce), Payload { msg: p.wrapped, aad: p.header })
            .map_err(|_| VaultError::Decrypt)?,
    );
    let mut data_key = Zeroizing::new([0u8; KEY]);
    data_key.copy_from_slice(&dk);
    let plain = Zeroizing::new(
        cipher(&data_key)
            .decrypt(XNonce::from_slice(p.body_nonce), Payload { msg: p.body, aad: p.prefix })
            .map_err(|_| VaultError::Decrypt)?,
    );
    let data = serde_json::from_slice(&plain).map_err(|_| VaultError::Format)?;
    Ok((Keys { prefix: p.prefix.to_vec(), data_key }, data))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::Entry;

    const FAST: KdfParams = KdfParams { m_kib: 19 * 1024, t: 1, p: 1 };
    const PW: &str = "mật khẩu chính rất dài";

    fn sample() -> VaultData {
        VaultData {
            entries: vec![Entry {
                id: "1".into(),
                title: "Ngân hàng".into(),
                username: "an".into(),
                password: "bí-mật-\"\\\u{1}-123".into(),
                url: String::new(),
                notes: String::new(),
                updated: 0,
            }],
        }
    }

    fn file() -> Vec<u8> {
        Keys::create(PW, "mèo xanh", FAST).unwrap().seal(&sample()).unwrap()
    }

    #[test]
    fn round_trip() {
        let f = file();
        assert_eq!(phrase(&f).unwrap(), "mèo xanh");
        let (keys, data) = open(&f, PW).unwrap();
        assert!(data.entries == sample().entries);
        assert!(open(&keys.seal(&data).unwrap(), PW).is_ok());
    }

    #[test]
    fn wrong_password() {
        assert_eq!(open(&file(), "sai mật khẩu rồi").err(), Some(VaultError::Decrypt));
    }

    #[test]
    fn decomposed_unicode_password_opens() {
        let nfd: String = PW.nfd().collect();
        assert_ne!(nfd, PW);
        assert!(open(&file(), &nfd).is_ok());
    }

    #[test]
    fn plaintext_not_in_file() {
        let f = file();
        for needle in ["Ngân hàng", "bí-mật", PW] {
            assert!(!f.windows(needle.len()).any(|w| w == needle.as_bytes()));
        }
    }

    #[test]
    fn every_region_is_authenticated() {
        let f = file();
        // Salt, phrase, wrap nonce, wrapped key, body nonce, body, tag.
        let h = FIXED + "mèo xanh".len();
        for i in [20, FIXED, h, h + NONCE, h + NONCE + 48, h + 2 * NONCE + 48, f.len() - 1] {
            let mut bad = f.clone();
            bad[i] ^= 1;
            assert!(open(&bad, PW).is_err(), "flip at {i} accepted");
        }
    }

    #[test]
    fn nonces_and_salts_are_fresh() {
        let k = Keys::create(PW, "", FAST).unwrap();
        assert_ne!(k.seal(&sample()).unwrap(), k.seal(&sample()).unwrap());
        assert_ne!(file()[20..36], file()[20..36]);
    }

    #[test]
    fn truncated_or_hostile_headers_are_rejected() {
        let f = file();
        for n in 0..FIXED + 100 {
            assert!(parse(&f[..n]).is_err());
        }
        for (at, v) in [(8, u32::MAX), (8, 8), (12, 0), (12, 1000), (16, 0)] {
            let mut bad = f.clone();
            bad[at..at + 4].copy_from_slice(&v.to_le_bytes());
            assert_eq!(open(&bad, PW).err(), Some(VaultError::Format));
        }
    }

    #[test]
    fn json_bound_holds() {
        let mut d = sample();
        d.entries[0].notes = "\u{1}".repeat(500);
        d.entries[0].updated = u64::MAX;
        assert!(serde_json::to_vec(&d).unwrap().len() <= d.json_bound());
    }
}
