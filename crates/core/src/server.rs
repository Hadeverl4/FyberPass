//! Session logic of the vault service, independent of the transport.

use crate::journal::{clip, Event, Journal};
use crate::model::{Entry, EntryMeta, Secret, VaultData, VaultInfo};
use crate::proto::{self, from_hex, to_hex, Failure, Report, Request, Response};
use crate::vault::{self, KdfParams, Keys, VaultError};
use crate::{MAX_PHRASE_LEN, MIN_MASTER_LEN};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fs;
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard, Weak};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const FREE_ATTEMPTS: u32 = 3;
const MAX_DELAY_SECS: u64 = 300;
const MAX_VAULT_NAME: usize = 40;

/// Names and last choice, kept next to the vaults. The files themselves decide
/// which vaults exist, so losing this loses nothing but names.
#[derive(Default, Serialize, Deserialize)]
struct Index {
    last: String,
    vaults: Vec<VaultInfo>,
}

/// Vault ids are part of file names. The first vault has the empty id, which is
/// also what versions with a single vault used.
fn valid_id(id: &str) -> bool {
    id.is_empty() || (id.len() == 16 && id.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)))
}

/// File name without extension; also identifies the vault for the throttle.
fn stem(sid: &str, id: &str) -> String {
    if id.is_empty() {
        sid.to_owned()
    } else {
        format!("{sid}.{id}")
    }
}

struct Unlocked {
    keys: Keys,
    data: VaultData,
    last_used: Instant,
}

type Slot = Arc<Mutex<Option<Unlocked>>>;

#[derive(Default)]
struct Attempts {
    failures: u32,
    blocked_until: Option<Instant>,
}

#[derive(Default)]
struct Shared {
    /// One live connection per Windows user.
    sessions: HashMap<String, Weak<Mutex<Option<Unlocked>>>>,
    /// By vault, so a forgotten one does not hold up the others.
    attempts: HashMap<String, Attempts>,
}

pub struct Server {
    dir: PathBuf,
    kdf: KdfParams,
    idle: Duration,
    shared: Mutex<Shared>,
    journal: Journal,
}

/// A panic while holding a lock must not keep the vault unlocked or wedge the
/// service, so poisoning is ignored.
fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

fn valid_sid(s: &str) -> bool {
    s.len() <= 184 && s.starts_with("S-1-") && s[4..].bytes().all(|b| b.is_ascii_digit() || b == b'-')
}

impl Server {
    pub fn new(dir: PathBuf, kdf: KdfParams, idle: Duration) -> Arc<Self> {
        let s = Arc::new(Self { journal: Journal::new(dir.clone()), dir, kdf, idle, shared: Mutex::default() });
        let weak = Arc::downgrade(&s);
        std::thread::spawn(move || {
            while let Some(s) = weak.upgrade() {
                s.lock_idle();
                drop(s);
                std::thread::sleep(Duration::from_secs(1));
            }
        });
        s
    }

    fn slots(&self) -> Vec<Slot> {
        lock(&self.shared).sessions.values().filter_map(Weak::upgrade).collect()
    }

    fn lock_idle(&self) {
        for slot in self.slots() {
            let mut g = lock(&slot);
            if g.as_ref().is_some_and(|u| u.last_used.elapsed() >= self.idle) {
                *g = None;
            }
        }
    }

    /// Wipes every unlocked vault: screen lock, sign-out, sleep, shutdown.
    pub fn lock_all(&self) {
        for slot in self.slots() {
            *lock(&slot) = None;
        }
    }

    /// Serves one connection until it closes. The vault locks on return.
    pub fn serve(&self, stream: &mut (impl Read + Write), sid: &str) -> io::Result<()> {
        if !valid_sid(sid) {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "bad SID"));
        }
        let slot: Slot = Arc::default();
        {
            let mut sh = lock(&self.shared);
            if sh.sessions.get(sid).is_some_and(|w| w.strong_count() > 0) {
                return Err(io::Error::new(io::ErrorKind::AddrInUse, "already connected"));
            }
            sh.sessions.insert(sid.to_owned(), Arc::downgrade(&slot));
        }
        let mut vault = self.selected(sid);
        loop {
            let req: Request = match proto::recv(stream) {
                Ok(r) => r,
                Err(e) if matches!(e.kind(), io::ErrorKind::UnexpectedEof | io::ErrorKind::BrokenPipe) => {
                    return Ok(())
                }
                Err(e) => return Err(e),
            };
            let resp = {
                let mut g = lock(&slot);
                self.handle(&mut g, sid, &mut vault, req).unwrap_or_else(Response::Err)
            };
            proto::send(stream, &resp)?;
        }
    }

    fn path(&self, stem: &str) -> PathBuf {
        self.dir.join(format!("{stem}.fybr"))
    }

    fn index_path(&self, sid: &str) -> PathBuf {
        self.dir.join(format!("{sid}.vaults"))
    }

    fn index(&self, sid: &str) -> Index {
        let saved = fs::read(self.index_path(sid)).ok();
        saved.and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default()
    }

    /// Every vault the user has on disk, in the order they were made.
    fn vaults(&self, sid: &str) -> Vec<VaultInfo> {
        let index = self.index(sid);
        let mut ids: Vec<String> = fs::read_dir(&self.dir)
            .into_iter()
            .flatten()
            .flatten()
            .filter_map(|f| {
                let name = f.file_name().into_string().ok()?;
                let rest = name.strip_prefix(sid)?.strip_suffix(".fybr")?;
                let id = if rest.is_empty() { "" } else { rest.strip_prefix('.')? };
                (valid_id(id) && id.is_empty() == rest.is_empty()).then(|| id.to_owned())
            })
            .collect();
        let known = |id: &str| index.vaults.iter().position(|v| v.id == id);
        // The first vault, then known ones by age, then any without a name.
        ids.sort_by_key(|id| (!id.is_empty(), known(id).unwrap_or(usize::MAX), id.clone()));
        ids.into_iter()
            .enumerate()
            .map(|(i, id)| {
                let name = known(&id).map(|k| index.vaults[k].name.clone());
                VaultInfo { name: name.unwrap_or_else(|| format!("Két {}", i + 1)), id }
            })
            .collect()
    }

    fn selected(&self, sid: &str) -> String {
        let (vaults, last) = (self.vaults(sid), self.index(sid).last);
        let found = vaults.iter().find(|v| v.id == last).or(vaults.first());
        found.map(|v| v.id.clone()).unwrap_or_default()
    }

    fn save_index(&self, sid: &str, last: &str, vaults: Vec<VaultInfo>) -> Result<(), Failure> {
        let index = Index { last: last.to_owned(), vaults };
        let bytes = serde_json::to_vec(&index).map_err(|_| Failure::Storage)?;
        write_atomic(&self.index_path(sid), &bytes, false).map_err(|_| Failure::Storage)
    }

    /// Writes an additional vault, selects it, and returns its id.
    fn add_vault(&self, sid: &str, name: &str, keys: &Keys, data: &VaultData) -> Result<String, Failure> {
        let mut vaults = self.vaults(sid);
        let id = if vaults.is_empty() { String::new() } else { new_id()?[..16].to_owned() };
        let path = self.path(&stem(sid, &id));
        if path.exists() {
            return Err(Failure::Storage);
        }
        let mut base: String = name.trim().chars().filter(|c| !c.is_control()).take(MAX_VAULT_NAME).collect();
        if base.is_empty() {
            base = format!("Két {}", vaults.len() + 1);
        }
        // Names tell vaults apart, also when deleting one.
        let taken = |n: &str| vaults.iter().any(|v| v.name == n);
        let name = (1..)
            .map(|i| if i == 1 { base.clone() } else { format!("{base} ({i})") })
            .find(|n| !taken(n))
            .unwrap_or_default();
        store(&path, keys, data)?;
        vaults.push(VaultInfo { id: id.clone(), name });
        // The vault is safely on disk by now; without this it merely has no name.
        let _ = self.save_index(sid, &id, vaults);
        Ok(id)
    }

    /// Exists while the user allows screenshots of the window.
    fn capture_flag(&self, sid: &str) -> PathBuf {
        self.dir.join(format!("{sid}.allow-capture"))
    }

    fn read(&self, stem: &str) -> Result<Vec<u8>, Failure> {
        fs::read(self.path(stem)).map_err(|e| match e.kind() {
            io::ErrorKind::NotFound => Failure::NoVault,
            _ => Failure::Storage,
        })
    }

    fn vault_name(&self, sid: &str, id: &str) -> String {
        self.vaults(sid).into_iter().find(|v| v.id == id).map(|v| v.name).unwrap_or_default()
    }

    /// Opens `file` under the throttle named `key`. Failures are counted in the
    /// service, so reconnecting does not reset them, and logged under `label`.
    fn open(&self, sid: &str, key: &str, label: &str, file: &[u8], pw: &Secret) -> Result<(Keys, VaultData), Failure> {
        if let Some(t) = lock(&self.shared).attempts.get(key).and_then(|a| a.blocked_until) {
            let left = t.saturating_duration_since(Instant::now());
            if !left.is_zero() {
                return Err(Failure::Throttled(left.as_secs() + 1));
            }
        }
        let res = vault::open(file, &pw.0);
        let mut sh = lock(&self.shared);
        match res {
            Ok(v) => {
                sh.attempts.remove(key);
                Ok(v)
            }
            Err(VaultError::Decrypt) => {
                let a = sh.attempts.entry(key.to_owned()).or_default();
                a.failures += 1;
                if a.failures >= FREE_ATTEMPTS {
                    let exp = (a.failures - FREE_ATTEMPTS + 1).min(16);
                    let secs = (1u64 << exp).min(MAX_DELAY_SECS);
                    a.blocked_until = Some(Instant::now() + Duration::from_secs(secs));
                    drop(sh);
                    self.journal.record(sid, Event::WrongPassword { vault: label.to_owned() });
                    self.journal.record(sid, Event::Throttled { vault: label.to_owned(), secs });
                } else {
                    drop(sh);
                    self.journal.record(sid, Event::WrongPassword { vault: label.to_owned() });
                }
                Err(Failure::WrongPassword)
            }
            Err(_) => Err(Failure::BadFile),
        }
    }

    fn handle(
        &self,
        st: &mut Option<Unlocked>,
        sid: &str,
        vault: &mut String,
        req: Request,
    ) -> Result<Response, Failure> {
        let before = vault.clone();
        let note = match &req {
            Request::Unlock { .. } => Some(Note::Unlocked),
            Request::Create { .. } => Some(Note::Created),
            Request::DeleteVault { name, .. } => Some(Note::Deleted(name.clone())),
            Request::ChangePassword { .. } => Some(Note::PasswordChanged),
            Request::Export => Some(Note::Exported),
            Request::Import { .. } if st.is_some() => Some(Note::Merged),
            Request::Import { .. } => Some(Note::Restored),
            Request::AllowCapture(on) => Some(Note::Capture(*on)),
            _ => None,
        };
        let res = self.respond(st, sid, vault, req);
        if let (Some(note), Ok(r)) = (note, &res) {
            let name = |id: &str| self.vault_name(sid, id);
            let event = match note {
                Note::Unlocked => Event::Unlocked { vault: name(&before) },
                Note::Created => Event::Created { vault: name(vault) },
                Note::Deleted(n) => Event::Deleted { vault: n },
                Note::PasswordChanged => Event::PasswordChanged { vault: name(&before) },
                Note::Exported => Event::Exported { vault: name(&before) },
                Note::Restored => Event::Restored { vault: name(vault) },
                Note::Merged => {
                    let count = if let Response::Imported { count } = r { *count } else { 0 };
                    Event::Merged { vault: name(&before), count }
                }
                Note::Capture(on) => Event::CaptureAllowed(on),
            };
            self.journal.record(sid, event);
        }
        res
    }

    fn respond(
        &self,
        st: &mut Option<Unlocked>,
        sid: &str,
        vault: &mut String,
        req: Request,
    ) -> Result<Response, Failure> {
        // Polling the status must not keep the vault open.
        if !matches!(req, Request::Status) {
            if st.as_ref().is_some_and(|u| u.last_used.elapsed() >= self.idle) {
                *st = None;
            }
            if let Some(u) = st.as_mut() {
                u.last_used = Instant::now();
            }
        }
        let key = stem(sid, vault);
        let path = self.path(&key);
        match req {
            Request::Status => {
                let vaults = self.vaults(sid);
                let phrase = match self.read(&key) {
                    Ok(f) => vault::phrase(&f).ok(),
                    Err(Failure::NoVault) if vaults.is_empty() => Some(String::new()),
                    Err(_) => None,
                };
                Ok(Response::Status {
                    vaults,
                    vault: vault.clone(),
                    unlocked: st.is_some(),
                    damaged: phrase.is_none(),
                    phrase: phrase.unwrap_or_default(),
                    allow_capture: self.capture_flag(sid).exists(),
                    alerts: self.journal.alerts(sid),
                })
            }
            // Already counted as activity above.
            Request::Touch => Ok(Response::Ok),
            Request::Journal => Ok(Response::Journal(self.journal.for_user(sid))),
            Request::JournalSeen { upto } => {
                self.journal.mark_seen(sid, upto);
                Ok(Response::Ok)
            }
            Request::Report(Report::StrayFill { program }) => {
                self.journal.record(sid, Event::StrayFill { program: clip(&program) });
                Ok(Response::Ok)
            }
            Request::AllowCapture(on) => {
                let flag = self.capture_flag(sid);
                let res = if on { fs::write(&flag, []) } else { fs::remove_file(&flag) };
                match res {
                    Err(e) if e.kind() != io::ErrorKind::NotFound => Err(Failure::Storage),
                    _ => Ok(Response::Ok),
                }
            }
            Request::Select { vault: id } => {
                let vaults = self.vaults(sid);
                if !vaults.iter().any(|v| v.id == id) {
                    return Err(Failure::NotFound);
                }
                *st = None;
                // Only a convenience for the next start, so failing is fine.
                let _ = self.save_index(sid, &id, vaults);
                *vault = id;
                Ok(Response::Ok)
            }
            Request::Create { name, password, phrase } => {
                check_new(&password, &phrase)?;
                let keys = Keys::create(&password.0, &phrase, self.kdf).map_err(|_| Failure::Storage)?;
                let data = VaultData::default();
                *vault = self.add_vault(sid, &name, &keys, &data)?;
                *st = Some(Unlocked { keys, data, last_used: Instant::now() });
                Ok(Response::Ok)
            }
            Request::DeleteVault { vault: id, name } => {
                let mut vaults = self.vaults(sid);
                let i = vaults.iter().position(|v| v.id == id && v.name == name).ok_or(Failure::NotFound)?;
                if *vault == id {
                    *st = None;
                }
                let path = self.path(&stem(sid, &id));
                fs::remove_file(&path).map_err(|_| Failure::Storage)?;
                for ext in ["bak", "tmp"] {
                    let _ = fs::remove_file(path.with_extension(ext));
                }
                lock(&self.shared).attempts.remove(&stem(sid, &id));
                vaults.remove(i);
                if *vault == id {
                    *vault = vaults.first().map(|v| v.id.clone()).unwrap_or_default();
                }
                let _ = self.save_index(sid, vault, vaults);
                Ok(Response::Ok)
            }
            Request::Unlock { password } => {
                let label = self.vault_name(sid, vault);
                let (keys, data) = self.open(sid, &key, &label, &self.read(&key)?, &password)?;
                *st = Some(Unlocked { keys, data, last_used: Instant::now() });
                Ok(Response::Ok)
            }
            Request::Lock => {
                *st = None;
                Ok(Response::Ok)
            }
            Request::List => {
                let u = st.as_ref().ok_or(Failure::Locked)?;
                Ok(Response::List(u.data.entries.iter().map(EntryMeta::from).collect()))
            }
            Request::Get { id } => {
                let u = st.as_ref().ok_or(Failure::Locked)?;
                let e = u.data.entries.iter().find(|e| e.id == id).ok_or(Failure::NotFound)?;
                Ok(Response::Entry(e.clone()))
            }
            Request::Save { mut entry } => {
                let u = st.as_mut().ok_or(Failure::Locked)?;
                entry.updated = now();
                let mut data = u.data.clone();
                if entry.id.is_empty() {
                    entry.id = new_id()?;
                    data.entries.push(entry.clone());
                } else {
                    let old = data.entries.iter_mut().find(|e| e.id == entry.id);
                    *old.ok_or(Failure::NotFound)? = entry.clone();
                }
                // Memory changes only once the disk has.
                store(&path, &u.keys, &data)?;
                u.data = data;
                Ok(Response::Saved { id: entry.id.clone() })
            }
            Request::AddAll { entries } => {
                let u = st.as_mut().ok_or(Failure::Locked)?;
                let mut data = u.data.clone();
                let (mut added, mut skipped) = (0, 0);
                for mut e in entries {
                    if data.entries.iter().any(|x| same_content(x, &e)) {
                        skipped += 1;
                        continue;
                    }
                    e.id = new_id()?;
                    e.updated = now();
                    data.entries.push(e);
                    added += 1;
                }
                if added > 0 {
                    store(&path, &u.keys, &data)?;
                    u.data = data;
                }
                Ok(Response::Added { added, skipped })
            }
            Request::Delete { id } => {
                let u = st.as_mut().ok_or(Failure::Locked)?;
                let mut data = u.data.clone();
                let i = data.entries.iter().position(|e| e.id == id).ok_or(Failure::NotFound)?;
                data.entries.remove(i);
                store(&path, &u.keys, &data)?;
                u.data = data;
                Ok(Response::Ok)
            }
            Request::ChangePassword { old, new, phrase } => {
                let u = st.as_mut().ok_or(Failure::Locked)?;
                check_new(&new, &phrase)?;
                let label = self.vault_name(sid, vault);
                self.open(sid, &key, &label, &self.read(&key)?, &old)?;
                // Also replaces the data key, so a leaked old file and password
                // do not help against the new one.
                let keys = Keys::create(&new.0, &phrase, self.kdf).map_err(|_| Failure::Storage)?;
                store(&path, &keys, &u.data)?;
                u.keys = keys;
                // The previous version still opens with the old password.
                let _ = fs::remove_file(path.with_extension("bak"));
                Ok(Response::Ok)
            }
            Request::Export => {
                st.as_ref().ok_or(Failure::Locked)?;
                Ok(Response::Backup { file_hex: to_hex(&self.read(&key)?) })
            }
            Request::Import { name, file_hex, password } => {
                let file = from_hex(&file_hex).ok_or(Failure::BadFile)?;
                let (keys, incoming) = self.open(sid, &format!("{sid}/import"), "", &file, &password)?;
                let count = incoming.entries.len();
                match st.as_mut() {
                    Some(u) => {
                        let mut data = u.data.clone();
                        for e in &incoming.entries {
                            match data.entries.iter_mut().find(|x| x.id == e.id) {
                                Some(x) if e.updated > x.updated => *x = e.clone(),
                                Some(_) => {}
                                None => data.entries.push(e.clone()),
                            }
                        }
                        store(&path, &u.keys, &data)?;
                        u.data = data;
                    }
                    None => {
                        *vault = self.add_vault(sid, &name, &keys, &incoming)?;
                        *st = Some(Unlocked { keys, data: incoming, last_used: Instant::now() });
                    }
                }
                Ok(Response::Imported { count })
            }
        }
    }
}

/// What a request did, to be written to the journal once it succeeded.
enum Note {
    Unlocked,
    Created,
    Deleted(String),
    PasswordChanged,
    Exported,
    Restored,
    Merged,
    Capture(bool),
}

fn new_id() -> Result<String, Failure> {
    let mut b = [0u8; 16];
    getrandom::fill(&mut b).map_err(|_| Failure::Storage)?;
    Ok(to_hex(&b))
}

fn same_content(a: &Entry, b: &Entry) -> bool {
    a.title == b.title
        && a.username == b.username
        && a.password == b.password
        && a.url == b.url
        && a.notes == b.notes
}

fn check_new(password: &Secret, phrase: &str) -> Result<(), Failure> {
    if password.0.chars().count() < MIN_MASTER_LEN {
        return Err(Failure::WeakPassword);
    }
    if phrase.len() > MAX_PHRASE_LEN {
        return Err(Failure::PhraseTooLong);
    }
    Ok(())
}

fn now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs())
}

fn store(path: &Path, keys: &Keys, data: &VaultData) -> Result<(), Failure> {
    let file = keys.seal(data).map_err(|_| Failure::Storage)?;
    write_atomic(path, &file, true).map_err(|_| Failure::Storage)
}

/// Write-then-rename: a crash leaves either the old or the new file, whole.
/// With `backup`, the previous version stays next to it as `.bak`.
fn write_atomic(path: &Path, bytes: &[u8], backup: bool) -> io::Result<()> {
    let tmp = path.with_extension("tmp");
    let mut f = fs::File::create(&tmp)?;
    f.write_all(bytes)?;
    f.sync_all()?;
    drop(f);
    if backup && path.exists() {
        fs::copy(path, path.with_extension("bak"))?;
    }
    fs::rename(&tmp, path)
}
