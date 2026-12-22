//! What happened to FyberPass: accesses Windows refused, and use of the vaults.
//!
//! Two append-only files in the vault folder, which only the services and
//! administrators can write: one filled by the launcher from the Windows
//! Security log, one by the vault service. A program running as the user can
//! neither read nor erase them; an administrator can do both.

use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

/// Written by the launcher; about the whole machine.
pub const ATTACKS: &str = "attacks.jsonl";
/// Written by the vault service; each record belongs to one Windows user.
pub const EVENTS: &str = "events.jsonl";
/// Past this size a file keeps only its newer half.
const MAX_BYTES: u64 = 1 << 20;
/// At most this many records go to the UI.
const MAX_SHOWN: usize = 2000;
/// Longest program path or name kept.
const MAX_TEXT: usize = 300;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Event {
    /// A program was refused access to the vault folder or a file in it.
    FileDenied { program: String, user: String, path: String, mask: u32 },
    /// A program was refused access to a FyberPass process. `target` is the
    /// file name of that process.
    ProcessDenied { program: String, user: String, target: String, mask: u32 },
    /// The Windows Security log was cleared: earlier refusals may be gone.
    AuditCleared,
    /// Windows stopped recording refused accesses.
    AuditOff,
    AuditOn,
    /// A program other than the browser bridge asked for a password.
    StrayFill { program: String },
    /// An empty name means a backup being restored.
    WrongPassword { vault: String },
    Throttled { vault: String, secs: u64 },
    Unlocked { vault: String },
    Created { vault: String },
    Deleted { vault: String },
    PasswordChanged { vault: String },
    Exported { vault: String },
    Restored { vault: String },
    Merged { vault: String, count: usize },
    CaptureAllowed(bool),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Level {
    /// Somebody tried something, or the record of it may be incomplete.
    Attack,
    /// Could be a typo, could be guessing.
    Warning,
    Info,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Record {
    /// Unix milliseconds when it happened.
    pub time: u64,
    /// Unix milliseconds when it was written here; later than `time` for
    /// refusals, which are read from the Security log every few seconds.
    pub logged: u64,
    /// How many identical events this stands for.
    #[serde(default = "one")]
    pub count: u32,
    /// The Windows user it concerns; empty for the whole machine.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub sid: String,
    pub event: Event,
}

fn one() -> u32 {
    1
}

pub fn now_ms() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_millis() as u64)
}

/// Untrusted text from the Security log or from the UI, kept short.
pub fn clip(s: &str) -> String {
    s.chars().filter(|c| !c.is_control()).take(MAX_TEXT).collect()
}

impl Record {
    pub fn new(sid: &str, event: Event) -> Self {
        let t = now_ms();
        Self { time: t, logged: t, count: 1, sid: sid.to_owned(), event }
    }
}

impl Event {
    pub fn level(&self) -> Level {
        use Event::*;
        match self {
            FileDenied { .. } | ProcessDenied { .. } | AuditCleared | AuditOff | StrayFill { .. } | Throttled { .. } => {
                Level::Attack
            }
            WrongPassword { .. } => Level::Warning,
            _ => Level::Info,
        }
    }

    /// The program behind it, in full, if one is known.
    pub fn program(&self) -> Option<&str> {
        match self {
            Event::FileDenied { program, .. } | Event::ProcessDenied { program, .. } | Event::StrayFill { program } => {
                Some(program)
            }
            _ => None,
        }
    }

    pub fn describe(&self) -> String {
        use Event::*;
        let by = |program: &str, user: &str| {
            let name = file_name(program);
            let name = if name.is_empty() { "Một chương trình không rõ" } else { name };
            if user.is_empty() || user == "-" {
                name.to_owned()
            } else {
                format!("{name} ({user})")
            }
        };
        match self {
            FileDenied { program, user, path, mask } => {
                let (actions, target) = file_access(path, *mask);
                format!("{} định {actions} {target}. Windows đã chặn.", by(program, user))
            }
            ProcessDenied { program, user, target, mask } => {
                let target = if target.eq_ignore_ascii_case("fyberpass-ui.exe") {
                    "cửa sổ FyberPass"
                } else {
                    "dịch vụ két FyberPass"
                };
                format!("{} định {} {target}. Windows đã chặn.", by(program, user), process_access(*mask))
            }
            AuditCleared => "Security log của Windows vừa bị xóa (cần quyền admin). Dấu vết tấn công trước đó có thể đã mất.".into(),
            AuditOff => "Windows đã ngừng ghi các lần truy cập bị chặn. Từ giờ nhật ký không thấy được đòn đọc file hay bộ nhớ.".into(),
            AuditOn => "Windows ghi lại các lần truy cập bị chặn.".into(),
            StrayFill { program } => {
                format!("{} giả làm trình duyệt để xin mật khẩu. FyberPass đã từ chối.", by(program, ""))
            }
            WrongPassword { vault } if vault.is_empty() => "Sai mật khẩu của bản sao lưu đang khôi phục.".into(),
            WrongPassword { vault } => format!("Sai mật khẩu chính của két “{vault}”."),
            Throttled { vault, secs } if vault.is_empty() => {
                format!("Sai mật khẩu bản sao lưu quá nhiều lần: phải chờ {secs} giây.")
            }
            Throttled { vault, secs } => {
                format!("Sai mật khẩu quá nhiều lần: két “{vault}” bị tạm khóa {secs} giây.")
            }
            Unlocked { vault } => format!("Mở khóa két “{vault}”."),
            Created { vault } => format!("Tạo két “{vault}”."),
            Deleted { vault } => format!("Xóa két “{vault}”."),
            PasswordChanged { vault } => format!("Đổi mật khẩu chính của két “{vault}”."),
            Exported { vault } => format!("Sao lưu két “{vault}” ra file."),
            Restored { vault } => format!("Khôi phục bản sao lưu thành két “{vault}”."),
            Merged { vault, count } => format!("Gộp {count} mục từ bản sao lưu vào két “{vault}”."),
            CaptureAllowed(true) => "Tắt chặn chụp màn hình.".into(),
            CaptureAllowed(false) => "Bật chặn chụp màn hình.".into(),
        }
    }
}

/// The ends of the vault folder's and the program folder's paths, which may
/// come in the C:\ form or the \Device\HarddiskVolumeN form.
const FOLDER: &str = r"\programdata\fyberpass";
const PROGRAM: &str = r"\program files\fyberpass";

fn under(lower: &str, folder: &str) -> bool {
    lower.find(folder).is_some_and(|i| {
        let rest = &lower[i + folder.len()..];
        rest.is_empty() || rest.starts_with('\\')
    })
}

/// Turns a refusal from the Security log (event 4656) into an event, if it
/// concerns FyberPass.
pub fn from_refusal(kind: &str, object: &str, mask: u32, program: &str, user: &str) -> Option<Event> {
    let lower = object.trim_end_matches('\\').to_ascii_lowercase();
    let (program, user) = (clip(program), clip(user));
    if kind.eq_ignore_ascii_case("File") {
        let ours = under(&lower, FOLDER) || under(&lower, PROGRAM);
        return ours.then(|| Event::FileDenied { program, user, path: clip(object), mask });
    }
    if kind.eq_ignore_ascii_case("Process") {
        let name = file_name(&lower);
        let ours = lower.contains(r"\fyberpass\") && matches!(name, "fyberpass-ui.exe" | "fyberpass-service.exe");
        return ours.then(|| Event::ProcessDenied { program, user, target: name.to_owned(), mask });
    }
    None
}

fn file_name(path: &str) -> &str {
    path.rsplit(['\\', '/']).next().unwrap_or(path)
}

fn join(parts: Vec<&str>, fallback: &str) -> String {
    if parts.is_empty() {
        fallback.to_owned()
    } else {
        parts.join(", ")
    }
}

/// What a refused file request wanted, and what it was for.
fn file_access(path: &str, mask: u32) -> (String, &'static str) {
    let lower = path.trim_end_matches('\\').to_ascii_lowercase();
    let folder = lower.ends_with(FOLDER) || lower.ends_with(PROGRAM);
    let target = if lower.ends_with(PROGRAM) {
        "thư mục chương trình FyberPass"
    } else if under(&lower, PROGRAM) {
        "file chương trình FyberPass"
    } else if folder {
        "thư mục két"
    } else if lower.ends_with(".fybr") {
        "file két"
    } else if lower.ends_with(".bak") {
        "bản dự phòng của két"
    } else if lower.ends_with(".jsonl") {
        "nhật ký này"
    } else {
        "file trong thư mục két"
    };
    let mut a = Vec::new();
    let has = |bits: u32| mask & bits != 0;
    if folder {
        if has(0x1) {
            a.push("liệt kê");
        }
        if has(0x2 | 0x4) {
            a.push("tạo file trong");
        }
        if has(0x40) {
            a.push("xóa file trong");
        }
    } else {
        if has(0x1 | 0x8) {
            a.push("đọc");
        }
        if has(0x2 | 0x4) {
            a.push("ghi đè");
        }
        if has(0x10000) {
            a.push("xóa");
        }
    }
    if has(0x10 | 0x100) {
        a.push("sửa thuộc tính");
    }
    if has(0x40000) {
        a.push("đổi quyền truy cập");
    }
    if has(0x80000) {
        a.push("chiếm quyền sở hữu");
    }
    if has(0x20000) && a.is_empty() {
        a.push("xem quyền của");
    }
    (join(a, "mở"), target)
}

fn process_access(mask: u32) -> String {
    let has = |bits: u32| mask & bits != 0;
    let mut a = Vec::new();
    if has(0x10) {
        a.push("đọc bộ nhớ");
    }
    if has(0x8 | 0x20) {
        a.push("ghi vào bộ nhớ");
    }
    if has(0x2) {
        a.push("chèn mã vào");
    }
    if has(0x40) {
        a.push("lấy handle của");
    }
    if has(0x80) {
        a.push("mượn danh");
    }
    if has(0x1) {
        a.push("tắt");
    }
    if has(0x800) {
        a.push("tạm dừng");
    }
    if has(0x4 | 0x100 | 0x200 | 0x2000) {
        a.push("đổi thiết lập của");
    }
    if has(0x40000) {
        a.push("đổi quyền truy cập của");
    }
    if has(0x80000) {
        a.push("chiếm quyền sở hữu");
    }
    join(a, "mở")
}

/// Adds records to a journal file, first dropping the older half of it if it
/// has grown too large, so a flood cannot fill the disk.
pub fn append(path: &Path, records: &[Record]) -> io::Result<()> {
    if records.is_empty() {
        return Ok(());
    }
    if fs::metadata(path).is_ok_and(|m| m.len() > MAX_BYTES) {
        let old = fs::read(path)?;
        let cut = old.len() / 2;
        let start = old[cut..].iter().position(|&b| b == b'\n').map_or(old.len(), |i| cut + i + 1);
        let tmp = path.with_extension("tmp");
        fs::write(&tmp, &old[start..])?;
        fs::rename(&tmp, path)?;
    }
    let mut out = Vec::new();
    for r in records {
        serde_json::to_writer(&mut out, r)?;
        out.push(b'\n');
    }
    OpenOptions::new().create(true).append(true).open(path)?.write_all(&out)
}

/// Every record that can still be read. A torn last line, or a kind of event
/// from a newer version, is skipped.
pub fn read(path: &Path) -> Vec<Record> {
    let Ok(text) = fs::read_to_string(path) else { return Vec::new() };
    text.lines().filter_map(|l| serde_json::from_str(l).ok()).collect()
}

type Cached = (u64, Option<SystemTime>, Arc<Vec<Record>>);

/// The vault service's view: writes its own file, reads both.
pub struct Journal {
    dir: PathBuf,
    write: Mutex<()>,
    /// Parsed files, until they change. The status is asked for every few
    /// seconds and includes the number of alerts.
    cache: Mutex<HashMap<PathBuf, Cached>>,
}

impl Journal {
    pub fn new(dir: PathBuf) -> Self {
        Self { dir, write: Mutex::default(), cache: Mutex::default() }
    }

    /// Best effort: an action is never refused because it could not be logged.
    pub fn record(&self, sid: &str, event: Event) {
        let _g = self.write.lock().unwrap_or_else(|e| e.into_inner());
        let _ = append(&self.dir.join(EVENTS), &[Record::new(sid, event)]);
    }

    fn file(&self, name: &str) -> Arc<Vec<Record>> {
        let path = self.dir.join(name);
        let meta = fs::metadata(&path).ok();
        let stamp = (meta.as_ref().map_or(0, |m| m.len()), meta.and_then(|m| m.modified().ok()));
        let mut cache = self.cache.lock().unwrap_or_else(|e| e.into_inner());
        if let Some((len, modified, records)) = cache.get(&path) {
            if (*len, *modified) == stamp {
                return records.clone();
            }
        }
        let records = Arc::new(read(&path));
        cache.insert(path, (stamp.0, stamp.1, records.clone()));
        records
    }

    fn concerning(&self, sid: &str) -> Vec<Record> {
        let (attacks, events) = (self.file(ATTACKS), self.file(EVENTS));
        let mine = |r: &&Record| r.sid.is_empty() || r.sid == sid;
        let mut all: Vec<Record> = attacks.iter().chain(events.iter()).filter(mine).cloned().collect();
        all.sort_by_key(|r| (r.time, r.logged));
        all
    }

    /// Oldest first, the newest `MAX_SHOWN` at most.
    pub fn for_user(&self, sid: &str) -> Vec<Record> {
        let mut all = self.concerning(sid);
        all.drain(..all.len().saturating_sub(MAX_SHOWN));
        all
    }

    fn seen_path(&self, sid: &str) -> PathBuf {
        self.dir.join(format!("{sid}.seen"))
    }

    fn seen(&self, sid: &str) -> u64 {
        fs::read_to_string(self.seen_path(sid)).ok().and_then(|s| s.trim().parse().ok()).unwrap_or(0)
    }

    /// Attacks written since the user last looked.
    pub fn alerts(&self, sid: &str) -> u32 {
        let seen = self.seen(sid);
        let (attacks, events) = (self.file(ATTACKS), self.file(EVENTS));
        attacks
            .iter()
            .chain(events.iter())
            .filter(|r| (r.sid.is_empty() || r.sid == sid) && r.logged > seen && r.event.level() == Level::Attack)
            .map(|r| r.count)
            .sum()
    }

    /// The user has seen everything logged up to `upto`.
    pub fn mark_seen(&self, sid: &str, upto: u64) {
        let upto = upto.min(now_ms()).max(self.seen(sid));
        let _ = fs::write(self.seen_path(sid), upto.to_string());
    }
}

/// Folds runs of the same event close together in time into one record, for
/// display. Input and output are oldest first.
pub fn fold(records: &[Record], within_ms: u64) -> Vec<Record> {
    let mut out: Vec<Record> = Vec::new();
    for r in records {
        match out.last_mut() {
            Some(last) if last.event == r.event && r.time.saturating_sub(last.time) <= within_ms => {
                last.count += r.count;
                last.time = r.time;
                last.logged = last.logged.max(r.logged);
            }
            _ => out.push(r.clone()),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dir(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("fyber-journal-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        d
    }

    fn attack(time: u64, program: &str) -> Record {
        Record {
            time,
            logged: time + 5,
            count: 1,
            sid: String::new(),
            event: Event::ProcessDenied {
                program: program.into(),
                user: "an".into(),
                target: "fyberpass-service.exe".into(),
                mask: 0x10,
            },
        }
    }

    #[test]
    fn descriptions_name_the_program_and_what_it_wanted() {
        let e = Event::FileDenied {
            program: r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe".into(),
            user: "an".into(),
            path: r"C:\ProgramData\FyberPass\S-1-5-21-1-2-3-1001.fybr".into(),
            mask: 0x120089,
        };
        assert_eq!(e.describe(), "powershell.exe (an) định đọc file két. Windows đã chặn.");
        let e = Event::FileDenied { program: "x.exe".into(), user: "-".into(), path: r"C:\ProgramData\FyberPass".into(), mask: 0x100001 };
        assert_eq!(e.describe(), "x.exe định liệt kê thư mục két. Windows đã chặn.");
        let e = Event::ProcessDenied {
            program: r"C:\evil\dump.exe".into(),
            user: "an".into(),
            target: "fyberpass-ui.exe".into(),
            mask: 0x1410,
        };
        assert_eq!(e.describe(), "dump.exe (an) định đọc bộ nhớ cửa sổ FyberPass. Windows đã chặn.");
        let e = Event::ProcessDenied { program: String::new(), user: String::new(), target: "fyberpass-service.exe".into(), mask: 0x2a };
        assert_eq!(e.describe(), "Một chương trình không rõ định ghi vào bộ nhớ, chèn mã vào dịch vụ két FyberPass. Windows đã chặn.");
        assert_eq!(Event::WrongPassword { vault: "Test1".into() }.describe(), "Sai mật khẩu chính của két “Test1”.");
    }

    #[test]
    fn alerts_count_attacks_for_this_user_until_seen() {
        let d = dir("alerts");
        append(&d.join(ATTACKS), &[attack(1000, "a.exe"), attack(2000, "b.exe")]).unwrap();
        let j = Journal::new(d.clone());
        j.record("S-1-5-21-1", Event::Throttled { vault: "A".into(), secs: 2 });
        j.record("S-1-5-21-1", Event::WrongPassword { vault: "A".into() });
        j.record("S-1-5-21-2", Event::Throttled { vault: "B".into(), secs: 2 });
        assert_eq!(j.alerts("S-1-5-21-1"), 3, "two refusals and one lockout; a wrong password is no alert");
        assert_eq!(j.for_user("S-1-5-21-1").len(), 4);
        assert!(j.for_user("S-1-5-21-1").iter().all(|r| r.sid != "S-1-5-21-2"));

        let upto = j.for_user("S-1-5-21-1").iter().map(|r| r.logged).max().unwrap();
        j.mark_seen("S-1-5-21-1", upto);
        assert_eq!(j.alerts("S-1-5-21-1"), 0);
        assert_eq!(j.alerts("S-1-5-21-2"), 3);
        // Seen never goes back, nor beyond now.
        j.mark_seen("S-1-5-21-1", 0);
        assert_eq!(j.alerts("S-1-5-21-1"), 0);
        std::thread::sleep(std::time::Duration::from_millis(5));
        let mut late = attack(500, "late.exe");
        late.logged = now_ms();
        append(&d.join(ATTACKS), &[late]).unwrap();
        assert_eq!(j.alerts("S-1-5-21-1"), 1, "an old event logged after looking still counts");
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn a_full_file_keeps_its_newer_half_and_bad_lines_are_skipped() {
        let d = dir("rotate");
        let p = d.join(ATTACKS);
        let batch: Vec<Record> = (0..2000).map(|i| attack(i, &"x".repeat(200))).collect();
        for _ in 0..5 {
            append(&p, &batch).unwrap();
        }
        assert!(fs::metadata(&p).unwrap().len() < 2 * MAX_BYTES);
        let mut f = OpenOptions::new().append(true).open(&p).unwrap();
        f.write_all(b"{\"time\":1,\"torn").unwrap();
        drop(f);
        let rs = read(&p);
        assert!(!rs.is_empty());
        assert_eq!(rs.last().unwrap().time, 1999);
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn fold_joins_repeats_close_in_time() {
        let rs = [attack(0, "a"), attack(1000, "a"), attack(2000, "b"), attack(700_000, "b")];
        let f = fold(&rs, 600_000);
        assert_eq!(f.iter().map(|r| r.count).collect::<Vec<_>>(), [2, 1, 1]);
        assert_eq!(f[0].time, 1000);
    }

    #[test]
    fn only_refusals_about_fyberpass_are_kept() {
        let ps = r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe";
        let file = |p: &str| from_refusal("File", p, 1, ps, "an");
        assert!(file(r"C:\ProgramData\FyberPass").is_some());
        assert!(file(r"C:\ProgramData\FyberPass\S-1-5-21-1.fybr").is_some());
        assert!(file(r"\Device\HarddiskVolume3\ProgramData\FyberPass\x.bak").is_some());
        assert!(file(r"C:\ProgramData\FyberPassOther\x").is_none());
        assert!(file(r"C:\Users\an\Documents\FyberPass\x").is_none());
        let planted = from_refusal("File", r"C:\Program Files\FyberPass", 0x2, ps, "an").unwrap();
        assert_eq!(planted.describe(), "powershell.exe (an) định tạo file trong thư mục chương trình FyberPass. Windows đã chặn.");
        let replaced = from_refusal("File", r"C:\Program Files\FyberPass\fyberpass-ui.exe", 0x40000, ps, "an");
        assert_eq!(
            replaced.unwrap().describe(),
            "powershell.exe (an) định đổi quyền truy cập file chương trình FyberPass. Windows đã chặn."
        );
        let process = |p: &str| from_refusal("Process", p, 0x10, ps, "an");
        assert_eq!(
            process(r"\Device\HarddiskVolume3\Program Files\FyberPass\fyberpass-ui.exe"),
            Some(Event::ProcessDenied { program: ps.into(), user: "an".into(), target: "fyberpass-ui.exe".into(), mask: 0x10 })
        );
        assert!(process(r"\Device\HarddiskVolume3\Windows\System32\lsass.exe").is_none());
        assert!(process(r"C:\Temp\fyberpass-ui.exe").is_none());
        assert!(from_refusal("Key", r"C:\ProgramData\FyberPass", 1, ps, "an").is_none());
    }

    #[test]
    fn untrusted_text_is_clipped() {
        assert_eq!(clip("a\u{0}b\nc"), "abc");
        assert_eq!(clip(&"x".repeat(1000)).len(), MAX_TEXT);
    }
}
