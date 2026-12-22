//! Messages between the UI and the vault service: a u32 length, then JSON.

use crate::journal::Record;
use crate::model::{Entry, EntryMeta, Secret, VaultInfo};
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use std::io::{self, Read, Write};
use zeroize::Zeroizing;

const MAX_FRAME: usize = 64 * 1024 * 1024;

#[derive(Serialize, Deserialize)]
pub enum Request {
    /// Does not count as activity.
    Status,
    /// The user is active in the UI; postpones the idle lock.
    Touch,
    /// Whether the window may appear in screenshots. Kept by the service, where
    /// other programs cannot change it; works without a vault.
    AllowCapture(bool),
    /// Switches to another vault, locking the current one.
    Select { vault: String },
    /// Always makes an additional vault and switches to it; existing ones are
    /// never touched.
    Create { name: String, password: Secret, phrase: String },
    /// Destroys a vault for good. Needs no password, so that a forgotten vault
    /// can be removed, but the caller has to repeat its name.
    DeleteVault { vault: String, name: String },
    Unlock { password: Secret },
    Lock,
    List,
    Get { id: String },
    Save { entry: Entry },
    /// Adds many new entries in one write; exact duplicates are skipped.
    AddAll { entries: Vec<Entry> },
    Delete { id: String },
    ChangePassword { old: Secret, new: Secret, phrase: String },
    /// Returns the encrypted file exactly as stored, hex encoded.
    Export,
    /// With a vault unlocked: merges the backup into it. Otherwise: turns the
    /// backup into an additional vault called `name`.
    Import { name: String, file_hex: String, password: Secret },
    /// The journal as far as it concerns this user; works without a vault.
    Journal,
    /// The user has seen the journal up to this `logged` time.
    JournalSeen { upto: u64 },
    /// Something the UI noticed that only the service may write down.
    Report(Report),
}

#[derive(Serialize, Deserialize)]
pub enum Report {
    /// A program other than the browser bridge connected to the fill pipe.
    StrayFill { program: String },
}

#[derive(Serialize, Deserialize)]
pub enum Response {
    Ok,
    Status {
        /// Empty if the user has none yet.
        vaults: Vec<VaultInfo>,
        /// The selected one, which the remaining fields and requests are about.
        vault: String,
        unlocked: bool,
        phrase: String,
        /// The file is unreadable, so `phrase` is missing.
        damaged: bool,
        allow_capture: bool,
        /// Attacks logged since the user last looked at the journal.
        alerts: u32,
    },
    List(Vec<EntryMeta>),
    Entry(Entry),
    Saved { id: String },
    Added { added: usize, skipped: usize },
    Backup { file_hex: String },
    Imported { count: usize },
    Journal(Vec<Record>),
    Err(Failure),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Failure {
    Locked,
    WrongPassword,
    /// Too many wrong passwords; retry after this many seconds.
    Throttled(u64),
    WeakPassword,
    PhraseTooLong,
    NoVault,
    NotFound,
    BadFile,
    Storage,
}

/// First frame on every connection, sent by the launcher before it hands the
/// connection to the UI. Names the Windows user whose vault is served.
#[derive(Serialize, Deserialize)]
pub struct Hello {
    pub sid: String,
}

/// From the browser bridge to the UI: may this page have a login?
#[derive(Serialize, Deserialize)]
pub struct FillRequest {
    pub origin: String,
    /// Whether the page has a password field.
    pub password: bool,
}

#[derive(Serialize, Deserialize)]
pub enum FillReply {
    Login { username: Secret, password: Secret },
    Refused,
}

/// Growable buffer that wipes the old block whenever it has to move.
struct WipingBuf(Zeroizing<Vec<u8>>);

impl Write for WipingBuf {
    fn write(&mut self, b: &[u8]) -> io::Result<usize> {
        let need = self.0.len() + b.len();
        if need > self.0.capacity() {
            let mut bigger = Zeroizing::new(Vec::with_capacity(need.next_power_of_two()));
            bigger.extend_from_slice(&self.0);
            self.0 = bigger;
        }
        self.0.extend_from_slice(b);
        Ok(b.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

pub fn send<T: Serialize>(w: &mut impl Write, msg: &T) -> io::Result<()> {
    let mut buf = WipingBuf(Zeroizing::new(Vec::with_capacity(4096)));
    buf.write_all(&[0; 4])?;
    serde_json::to_writer(&mut buf, msg)?;
    let len = buf.0.len() - 4;
    if len > MAX_FRAME {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "frame too large"));
    }
    buf.0[..4].copy_from_slice(&(len as u32).to_le_bytes());
    w.write_all(&buf.0)
}

pub fn recv<T: DeserializeOwned>(r: &mut impl Read) -> io::Result<T> {
    let mut len = [0u8; 4];
    r.read_exact(&mut len)?;
    let len = u32::from_le_bytes(len) as usize;
    if len > MAX_FRAME {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "frame too large"));
    }
    let mut buf = Zeroizing::new(vec![0u8; len]);
    r.read_exact(&mut buf)?;
    Ok(serde_json::from_slice(&buf)?)
}

pub fn to_hex(b: &[u8]) -> String {
    const D: &[u8; 16] = b"0123456789abcdef";
    b.iter().flat_map(|&x| [D[(x >> 4) as usize] as char, D[(x & 15) as usize] as char]).collect()
}

pub fn from_hex(s: &str) -> Option<Vec<u8>> {
    let v = |c: u8| (c as char).to_digit(16).map(|d| d as u8);
    let b = s.as_bytes();
    if !b.len().is_multiple_of(2) {
        return None;
    }
    b.chunks(2).map(|p| Some((v(p[0])? << 4) | v(p[1])?)).collect()
}
