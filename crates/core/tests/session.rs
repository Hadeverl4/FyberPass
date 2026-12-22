//! Drives the real server loop over a real byte stream, as the UI does.

use fyber_core::journal::Event;
use fyber_core::model::{Entry, Secret};
use fyber_core::proto::{recv, send, Failure, Report, Request, Response};
use fyber_core::server::Server;
use fyber_core::vault::KdfParams;
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::sync::Arc;
use std::thread::sleep;
use std::time::Duration;

const FAST: KdfParams = KdfParams { m_kib: 19 * 1024, t: 1, p: 1 };
const SID: &str = "S-1-5-21-1-2-3-1001";
const PW: &str = "correct horse battery";

struct Dir(PathBuf);
impl Dir {
    fn new(name: &str) -> Self {
        let d = std::env::temp_dir().join(format!("fyber-test-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        Self(d)
    }
    fn file(&self, ext: &str) -> PathBuf {
        self.0.join(format!("{SID}.{ext}"))
    }
}
impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn server(d: &Dir, idle_ms: u64) -> Arc<Server> {
    Server::new(d.0.clone(), FAST, Duration::from_millis(idle_ms))
}

fn connect(s: &Arc<Server>, sid: &'static str) -> TcpStream {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let c = TcpStream::connect(l.local_addr().unwrap()).unwrap();
    let (mut peer, _) = l.accept().unwrap();
    let s = s.clone();
    std::thread::spawn(move || s.serve(&mut peer, sid));
    c
}

fn ask(c: &mut TcpStream, r: Request) -> Response {
    send(c, &r).unwrap();
    recv(c).unwrap()
}

fn fails(r: Response) -> Failure {
    match r {
        Response::Err(f) => f,
        _ => panic!("expected a failure"),
    }
}

fn pw(s: &str) -> Secret {
    Secret(s.into())
}

fn create(c: &mut TcpStream) {
    let r = ask(c, Request::Create { name: "Đầu".into(), password: pw(PW), phrase: "mèo xanh".into() });
    assert!(matches!(r, Response::Ok));
}

fn unlock(c: &mut TcpStream, p: &str) -> Response {
    ask(c, Request::Unlock { password: pw(p) })
}

fn entry(title: &str, password: &str) -> Entry {
    let mut e = Entry::default();
    e.title = title.into();
    e.password = password.into();
    e
}

fn save(c: &mut TcpStream, e: Entry) -> String {
    match ask(c, Request::Save { entry: e }) {
        Response::Saved { id } => id,
        _ => panic!("save failed"),
    }
}

fn unlocked(c: &mut TcpStream) -> bool {
    match ask(c, Request::Status) {
        Response::Status { unlocked, .. } => unlocked,
        _ => panic!("status failed"),
    }
}

fn count(c: &mut TcpStream) -> usize {
    match ask(c, Request::List) {
        Response::List(l) => l.len(),
        _ => panic!("list failed"),
    }
}

#[test]
fn full_lifecycle() {
    let d = Dir::new("life");
    let s = server(&d, 60_000);
    let mut c = connect(&s, SID);
    assert_eq!(fails(ask(&mut c, Request::List)), Failure::Locked);
    create(&mut c);
    let id = save(&mut c, entry("Mail", "s3cret"));
    save(&mut c, entry("Bank", "other"));
    drop(c);
    sleep(Duration::from_millis(200));

    // A new connection starts locked, whatever the last one did.
    let mut c = connect(&s, SID);
    assert!(!unlocked(&mut c));
    for r in [
        Request::List,
        Request::Get { id: id.clone() },
        Request::Export,
        Request::Delete { id: id.clone() },
        Request::Save { entry: entry("x", "y") },
    ] {
        assert_eq!(fails(ask(&mut c, r)), Failure::Locked);
    }
    assert!(matches!(unlock(&mut c, PW), Response::Ok));
    match ask(&mut c, Request::Get { id: id.clone() }) {
        Response::Entry(e) => assert_eq!(e.password, "s3cret"),
        _ => panic!(),
    }
    assert!(matches!(ask(&mut c, Request::Delete { id }), Response::Ok));
    assert_eq!(count(&mut c), 1);
}

#[test]
fn adding_many_skips_exact_duplicates_and_survives_a_relock() {
    let d = Dir::new("many");
    let s = server(&d, 60_000);
    let mut c = connect(&s, SID);
    let batch = || Request::AddAll { entries: vec![entry("a", "1"), entry("a", "2"), entry("a", "1")] };
    create(&mut c);
    save(&mut c, entry("old", "x"));
    assert!(matches!(ask(&mut c, batch()), Response::Added { added: 2, skipped: 1 }));
    assert!(matches!(ask(&mut c, batch()), Response::Added { added: 0, skipped: 3 }));
    ask(&mut c, Request::Lock);
    assert_eq!(fails(ask(&mut c, batch())), Failure::Locked);
    unlock(&mut c, PW);
    assert_eq!(count(&mut c), 3);
}

fn status(c: &mut TcpStream) -> (Vec<(String, String)>, String, String) {
    match ask(c, Request::Status) {
        Response::Status { vaults, vault, phrase, .. } => {
            (vaults.into_iter().map(|v| (v.id, v.name)).collect(), vault, phrase)
        }
        _ => panic!("status failed"),
    }
}

fn create_named(c: &mut TcpStream, name: &str, password: &str) -> String {
    let r = ask(c, Request::Create { name: name.into(), password: pw(password), phrase: format!("phrase {name}") });
    assert!(matches!(r, Response::Ok));
    status(c).1
}

#[test]
fn a_forgotten_vault_does_not_stand_in_the_way() {
    let d = Dir::new("several");
    let s = server(&d, 60_000);
    let mut c = connect(&s, SID);
    create(&mut c);
    save(&mut c, entry("old", "x"));
    ask(&mut c, Request::Lock);
    let old_file = std::fs::read(d.file("fybr")).unwrap();
    for _ in 0..3 {
        fails(unlock(&mut c, "wrong wrong wrong"));
    }

    // Making and using a second one needs nothing from the first, not even
    // waiting out its throttle, and leaves its file alone.
    let second = create_named(&mut c, "Mới", "another password");
    assert!(!second.is_empty());
    assert_eq!(count(&mut c), 0);
    save(&mut c, entry("new", "y"));
    ask(&mut c, Request::Lock);
    assert_eq!(fails(unlock(&mut c, PW)), Failure::WrongPassword);
    assert!(matches!(unlock(&mut c, "another password"), Response::Ok));
    assert_eq!(std::fs::read(d.file("fybr")).unwrap(), old_file);

    // Switching locks, and the choice is remembered.
    assert!(matches!(ask(&mut c, Request::Select { vault: String::new() }), Response::Ok));
    assert!(!unlocked(&mut c));
    assert!(matches!(fails(unlock(&mut c, PW)), Failure::Throttled(_)));
    ask(&mut c, Request::Select { vault: second.clone() });
    drop(c);
    sleep(Duration::from_millis(200));
    let mut c = connect(&s, SID);
    let (vaults, current, phrase) = status(&mut c);
    assert_eq!(vaults, [(String::new(), "Đầu".into()), (second.clone(), "Mới".into())]);
    assert_eq!((current, phrase), (second, "phrase Mới".into()));
    sleep(Duration::from_millis(2100));
    ask(&mut c, Request::Select { vault: String::new() });
    assert!(matches!(unlock(&mut c, PW), Response::Ok));
    assert_eq!(count(&mut c), 1);
}

fn journal(c: &mut TcpStream) -> Vec<Event> {
    match ask(c, Request::Journal) {
        Response::Journal(rs) => rs.into_iter().map(|r| r.event).collect(),
        _ => panic!("journal failed"),
    }
}

fn alerts(c: &mut TcpStream) -> u32 {
    match ask(c, Request::Status) {
        Response::Status { alerts, .. } => alerts,
        _ => panic!(),
    }
}

#[test]
fn the_journal_records_guessing_and_use_but_never_secrets() {
    let d = Dir::new("journal");
    let s = server(&d, 60_000);
    let mut c = connect(&s, SID);
    create(&mut c);
    save(&mut c, entry("GitHub", "hunter2-secret"));
    ask(&mut c, Request::Export);
    ask(&mut c, Request::Lock);
    for _ in 0..3 {
        fails(unlock(&mut c, "guess guess guess"));
    }
    assert_eq!(alerts(&mut c), 1, "the lockout is an alert");
    ask(&mut c, Request::Report(Report::StrayFill { program: "C:\\evil\\x.exe\n".into() }));
    assert_eq!(alerts(&mut c), 2);
    sleep(Duration::from_millis(2100));
    assert!(matches!(unlock(&mut c, PW), Response::Ok));
    let mut other = connect(&s, "S-1-5-21-1-2-3-1002");
    assert!(journal(&mut other).is_empty(), "another user's journal is not shown");

    let name = || "Đầu".to_string();
    assert_eq!(
        journal(&mut c),
        [
            Event::Created { vault: name() },
            Event::Exported { vault: name() },
            Event::WrongPassword { vault: name() },
            Event::WrongPassword { vault: name() },
            Event::WrongPassword { vault: name() },
            Event::Throttled { vault: name(), secs: 2 },
            Event::StrayFill { program: "C:\\evil\\x.exe".into() },
            Event::Unlocked { vault: name() },
        ]
    );
    let text = std::fs::read_to_string(d.0.join("events.jsonl")).unwrap();
    for secret in ["hunter2", PW, "guess", "mèo xanh"] {
        assert!(!text.contains(secret), "{secret} reached the journal");
    }
    let upto = match ask(&mut c, Request::Journal) {
        Response::Journal(rs) => rs.iter().map(|r| r.logged).max().unwrap(),
        _ => panic!(),
    };
    ask(&mut c, Request::JournalSeen { upto });
    assert_eq!(alerts(&mut c), 0);
}

#[test]
fn a_vault_from_the_single_vault_version_is_found() {
    let d = Dir::new("legacy");
    let s = server(&d, 60_000);
    let mut c = connect(&s, SID);
    create(&mut c);
    drop(c);
    sleep(Duration::from_millis(200));
    // That version wrote no index.
    std::fs::remove_file(d.file("vaults")).unwrap();
    let mut c = connect(&s, SID);
    assert_eq!(status(&mut c), (vec![(String::new(), "Két 1".into())], String::new(), "mèo xanh".into()));
    assert!(matches!(unlock(&mut c, PW), Response::Ok));
}

#[test]
fn deleting_needs_the_name_and_removes_only_that_vault() {
    let d = Dir::new("delete");
    let s = server(&d, 60_000);
    let mut c = connect(&s, SID);
    create(&mut c);
    let second = create_named(&mut c, "Đầu", "another password");
    save(&mut c, entry("new", "y"));
    assert_eq!(status(&mut c).0[1].1, "Đầu (2)", "names stay distinct");
    let delete = |id: &str, name: &str| Request::DeleteVault { vault: id.into(), name: name.into() };
    for (id, name) in [(second.as_str(), "Đầu"), ("", "Đầu (2)"), ("../x", "Đầu"), ("", "")] {
        assert_eq!(fails(ask(&mut c, delete(id, name))), Failure::NotFound);
    }
    // Deleting the locked one needs no password and leaves the open one open.
    assert!(matches!(ask(&mut c, delete("", "Đầu")), Response::Ok));
    assert!(!d.file("fybr").exists());
    assert_eq!(count(&mut c), 1);
    assert!(matches!(ask(&mut c, delete(&second, "Đầu (2)")), Response::Ok));
    assert_eq!(fails(ask(&mut c, Request::List)), Failure::Locked);
    assert!(status(&mut c).0.is_empty());
    let kept = [format!("{SID}.vaults"), "events.jsonl".into()];
    let left = std::fs::read_dir(&d.0).unwrap().flatten().filter(|f| !kept.iter().any(|k| f.path().ends_with(k)));
    assert_eq!(left.count(), 0, "copies of a deleted vault remain");
}

#[test]
fn unknown_vaults_cannot_be_selected_or_listed() {
    let d = Dir::new("unknown");
    let s = server(&d, 60_000);
    std::fs::write(d.0.join(format!("{SID}.nonsense.fybr")), b"x").unwrap();
    std::fs::write(d.0.join(format!("{SID}..fybr")), b"x").unwrap();
    std::fs::write(d.0.join(format!("{SID}1.fybr")), b"x").unwrap();
    let mut c = connect(&s, SID);
    assert!(status(&mut c).0.is_empty());
    for id in ["", "nonsense", "..\\x", "0123456789abcdef"] {
        assert_eq!(fails(ask(&mut c, Request::Select { vault: id.into() })), Failure::NotFound);
    }
}

#[test]
fn a_damaged_vault_is_reported_and_the_others_still_work() {
    let d = Dir::new("damaged");
    let s = server(&d, 60_000);
    let mut c = connect(&s, SID);
    create(&mut c);
    std::fs::write(d.file("fybr"), b"garbage").unwrap();
    assert!(matches!(ask(&mut c, Request::Status), Response::Status { damaged: true, .. }));
    create_named(&mut c, "Mới", "another password");
    assert!(matches!(ask(&mut c, Request::Status), Response::Status { damaged: false, .. }));
}

#[test]
fn weak_master_is_refused() {
    let d = Dir::new("weak");
    let s = server(&d, 60_000);
    let mut c = connect(&s, SID);
    let r = ask(&mut c, Request::Create { name: String::new(), password: pw("ngắn"), phrase: String::new() });
    assert_eq!(fails(r), Failure::WeakPassword);
    assert!(!d.file("fybr").exists());
}

#[test]
fn throttle_survives_reconnect_and_blocks_the_right_password() {
    let d = Dir::new("throttle");
    let s = server(&d, 60_000);
    let mut c = connect(&s, SID);
    create(&mut c);
    ask(&mut c, Request::Lock);
    for _ in 0..3 {
        assert_eq!(fails(unlock(&mut c, "wrong wrong wrong")), Failure::WrongPassword);
    }
    drop(c);
    sleep(Duration::from_millis(200));
    let mut c = connect(&s, SID);
    assert!(matches!(fails(unlock(&mut c, PW)), Failure::Throttled(_)));
    sleep(Duration::from_millis(2100));
    assert!(matches!(unlock(&mut c, PW), Response::Ok));
}

#[test]
fn idle_lock_is_not_postponed_by_status_polling() {
    let d = Dir::new("idle");
    let s = server(&d, 1500);
    let mut c = connect(&s, SID);
    create(&mut c);
    assert!(unlocked(&mut c));
    for _ in 0..30 {
        sleep(Duration::from_millis(100));
        unlocked(&mut c);
    }
    assert!(!unlocked(&mut c));
    assert_eq!(fails(ask(&mut c, Request::List)), Failure::Locked);
}

#[test]
fn touch_postpones_the_idle_lock() {
    let d = Dir::new("touch");
    let s = server(&d, 1500);
    let mut c = connect(&s, SID);
    create(&mut c);
    for _ in 0..6 {
        sleep(Duration::from_millis(500));
        ask(&mut c, Request::Touch);
    }
    assert!(unlocked(&mut c));
}

#[test]
fn capture_choice_needs_no_vault_and_is_remembered() {
    let d = Dir::new("capture");
    let s = server(&d, 60_000);
    let allowed = |c: &mut TcpStream| match ask(c, Request::Status) {
        Response::Status { allow_capture, .. } => allow_capture,
        _ => panic!(),
    };
    let mut c = connect(&s, SID);
    assert!(!allowed(&mut c));
    assert!(matches!(ask(&mut c, Request::AllowCapture(false)), Response::Ok));
    assert!(matches!(ask(&mut c, Request::AllowCapture(true)), Response::Ok));
    drop(c);
    sleep(Duration::from_millis(200));
    let mut c = connect(&s, SID);
    assert!(allowed(&mut c));
    let mut other = connect(&s, "S-1-5-21-1-2-3-1002");
    assert!(!allowed(&mut other));
    ask(&mut c, Request::AllowCapture(false));
    assert!(!allowed(&mut c));
}

#[test]
fn lock_all_locks_live_sessions() {
    let d = Dir::new("all");
    let s = server(&d, 60_000);
    let mut c = connect(&s, SID);
    create(&mut c);
    s.lock_all();
    assert!(!unlocked(&mut c));
}

#[test]
fn second_connection_for_the_same_user_is_dropped() {
    let d = Dir::new("second");
    let s = server(&d, 60_000);
    let mut a = connect(&s, SID);
    create(&mut a);
    let mut b = connect(&s, SID);
    let refused = send(&mut b, &Request::Status).is_err() || recv::<Response>(&mut b).is_err();
    assert!(refused);
    assert!(unlocked(&mut a));
}

#[test]
fn users_are_separate_and_sids_cannot_escape_the_directory() {
    let d = Dir::new("users");
    let s = server(&d, 60_000);
    let mut a = connect(&s, SID);
    create(&mut a);
    let mut b = connect(&s, "S-1-5-21-1-2-3-1002");
    assert!(matches!(ask(&mut b, Request::Status), Response::Status { vaults, .. } if vaults.is_empty()));
    for bad in ["S-1-5\\..\\..\\x", "S-1-../x", "", "x"] {
        assert!(s.serve(&mut std::io::Cursor::new(Vec::new()), bad).is_err());
    }
}

#[test]
fn changing_the_password_retires_the_old_one_everywhere() {
    let d = Dir::new("change");
    let s = server(&d, 60_000);
    let mut c = connect(&s, SID);
    create(&mut c);
    save(&mut c, entry("Mail", "s3cret"));
    let change = |old: &str| Request::ChangePassword {
        old: pw(old),
        new: pw("brand new password"),
        phrase: "chó đỏ".into(),
    };
    assert_eq!(fails(ask(&mut c, change("not the old one"))), Failure::WrongPassword);
    assert!(matches!(ask(&mut c, change(PW)), Response::Ok));
    assert!(!d.file("bak").exists());
    // Writes after the change must use the new keys.
    save(&mut c, entry("Bank", "x"));
    ask(&mut c, Request::Lock);
    assert_eq!(fails(unlock(&mut c, PW)), Failure::WrongPassword);
    assert!(matches!(unlock(&mut c, "brand new password"), Response::Ok));
    assert_eq!(count(&mut c), 2);
}

#[test]
fn backup_restores_on_a_fresh_install_and_merges_on_an_existing_one() {
    let d = Dir::new("backup");
    let s = server(&d, 60_000);
    let mut c = connect(&s, SID);
    create(&mut c);
    save(&mut c, entry("Mail", "s3cret"));
    let Response::Backup { file_hex } = ask(&mut c, Request::Export) else { panic!() };

    let d2 = Dir::new("backup2");
    let s2 = server(&d2, 60_000);
    let mut c2 = connect(&s2, SID);
    let import = |p: &str| Request::Import { name: "Bản sao".into(), file_hex: file_hex.clone(), password: pw(p) };
    assert_eq!(fails(ask(&mut c2, import("wrong wrong wrong"))), Failure::WrongPassword);
    assert!(!d2.file("fybr").exists());
    assert!(matches!(ask(&mut c2, import(PW)), Response::Imported { count: 1 }));
    assert_eq!(count(&mut c2), 1);

    // Merging the same backup twice must not duplicate entries.
    save(&mut c, entry("Bank", "x"));
    assert!(matches!(ask(&mut c, import(PW)), Response::Imported { count: 1 }));
    assert_eq!(count(&mut c), 2);

    // While locked, a backup becomes a vault of its own.
    ask(&mut c, Request::Lock);
    let before = std::fs::read(d.file("fybr")).unwrap();
    assert!(matches!(ask(&mut c, import(PW)), Response::Imported { count: 1 }));
    assert_eq!(status(&mut c).0.len(), 2);
    assert_eq!(std::fs::read(d.file("fybr")).unwrap(), before);
}
