//! Drives the real app against a real in-process vault, without a window.
//! Set FYBER_SHOTS to a folder to also save a picture of every step.

use super::*;
use crate::client::in_process;
use eframe::egui::accesskit::Role;
use egui_kittest::{kittest::Queryable, Harness};

thread_local!(static PROTECTED: std::cell::Cell<bool> = const { std::cell::Cell::new(true) });

struct Ui(Harness<'static, App>, &'static str);

impl Ui {
    fn new(dir: &std::path::Path, theme: Theme, name: &'static str) -> Self {
        let stream = in_process(dir.to_owned());
        let h = Harness::builder().with_size([940.0, 620.0]).with_theme(theme).build_eframe(|cc| {
            style(&cc.egui_ctx);
            App::new(Client::start(Box::new(stream), cc.egui_ctx.clone()), Box::new(|on| PROTECTED.set(on)))
        });
        Self(h, name)
    }
    fn until(&mut self, what: &str, f: impl Fn(&App) -> bool) {
        for _ in 0..600 {
            self.0.run_steps(1);
            if f(self.0.state()) {
                self.0.run_steps(3);
                return;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        panic!("timed out waiting for: {what}");
    }
    fn screen(&mut self, s: Screen) {
        self.until("screen", move |a| a.screen == s && !a.busy);
    }
    fn input<'a>(&'a self, label: &'a str) -> egui_kittest::Node<'a> {
        self.0
            .query_by_role_and_label(Role::PasswordInput, label)
            .unwrap_or_else(|| self.0.get_by_role_and_label(Role::TextInput, label))
    }
    fn fill(&mut self, label: &str, text: &str) {
        self.input(label).focus();
        self.0.run_steps(2);
        self.0.key_press_modifiers(egui::Modifiers::COMMAND, Key::A);
        self.input(label).type_text(text);
        self.0.run_steps(2);
    }
    fn click(&mut self, label: &str) {
        self.0.get_by_role_and_label(Role::Button, label).click();
        self.0.run_steps(3);
    }
    fn shot(&mut self, step: &str) {
        static GPU: std::sync::Mutex<()> = std::sync::Mutex::new(());
        if let Ok(dir) = std::env::var("FYBER_SHOTS") {
            let _one = GPU.lock().unwrap_or_else(|e| e.into_inner());
            let img = self.0.render().expect("render");
            img.save(format!("{dir}/{}-{step}.png", self.1)).expect("save");
        }
    }
}

const PW: &str = "correct horse battery";

fn walk_through(theme: Theme, name: &'static str) {
    let dir = std::env::temp_dir().join(format!("fyber-ui-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let mut ui = Ui::new(&dir, theme, name);

    ui.screen(Screen::Create);
    ui.fill("Mật khẩu chính", "ngắn");
    ui.fill("Nhập lại", "ngắn");
    ui.fill("Cụm từ nhận diện", "mèo xanh ăn phở");
    ui.click("Tạo két");
    assert!(!ui.0.state().busy, "a short password must not be submitted");
    ui.fill("Mật khẩu chính", PW);
    ui.fill("Nhập lại", PW);
    ui.shot("1-create");
    ui.click("Tạo két");
    ui.screen(Screen::Main);

    for (title, user, url) in [
        ("Gmail", "an.nguyen@example.com", "https://mail.google.com"),
        ("Ngân hàng", "0912345678", "https://bank.example"),
        ("GitHub", "annguyen", ""),
    ] {
        ui.click("Thêm mật khẩu");
        ui.fill("Tên", title);
        ui.fill("Tài khoản", user);
        ui.fill("Trang web", url);
        ui.click("Tạo ngẫu nhiên");
        ui.shot("2-editor");
        ui.click("Lưu");
        ui.until("saved", |a| a.view.is_some() && a.edit.is_none());
    }
    ui.until("list", |a| a.list.len() == 3);
    ui.click("Hiện");
    assert!(ui.0.state().reveal);
    ui.shot("3-viewer");

    // Leaving an edited entry asks first, and keeps the edit when told to.
    ui.click("Sửa");
    ui.fill("Tài khoản", "đã sửa");
    ui.0.get_by_label("Gmail").click();
    ui.0.run_steps(3);
    assert!(matches!(ui.0.state().dialog, Some(Dialog::Discard(_))));
    ui.shot("4-discard");
    ui.click("Tiếp tục sửa");
    assert_eq!(ui.0.state().edit.as_ref().unwrap().entry.username, "đã sửa");
    ui.click("Hủy");
    assert_ne!(ui.0.state().view.as_ref().unwrap().username, "đã sửa");

    ui.click("Đổi mật khẩu chính…");
    ui.shot("5-change");
    ui.click("Hủy");

    // Importing a spreadsheet, then the same one again.
    let mut book = rust_xlsxwriter::Workbook::new();
    let s = book.add_worksheet();
    for (r, row) in [
        ["Dịch vụ", "Tài khoản", "Mật khẩu", "Website", "SĐT"],
        ["Facebook", "an.nguyen", "pw-fb", "https://facebook.com", "0912345678"],
        ["Shopee", "an@example.com", "pw-shopee", "https://shopee.vn/mot-duong-dan-rat-dai/de-thu-cat-chu", ""],
    ]
    .iter()
    .enumerate()
    {
        s.write_row(r as u32, 0, *row).unwrap();
    }
    s.write_row(3, 0, ["Wifi"]).unwrap();
    s.write(3, 2, 88888888).unwrap();
    let xlsx = dir.join("mật khẩu.xlsx");
    book.save(&xlsx).unwrap();
    for (pass, want) in [(1, 6), (2, 6)] {
        ui.click("Nhập Excel…");
        ui.fill("Hoặc dán đường dẫn file", "C:\\không có.xlsx");
        ui.click("Mở file");
        ui.shot("6b-pick");
        assert!(ui.0.state().error.is_some());
        ui.fill("Hoặc dán đường dẫn file", &format!("\"{}\"", xlsx.display()));
        ui.click("Mở file");
        assert!(matches!(&ui.0.state().dialog, Some(Dialog::Sheet(s)) if s.entries.len() == 3));
        ui.0.run_steps(3);
        if pass == 1 {
            ui.shot("7-sheet");
        }
        ui.click("Nhập 3 mục");
        ui.until("imported", |a| matches!(a.dialog, Some(Dialog::SheetDone { .. })) && a.list.len() == want);
        if pass == 1 {
            ui.shot("8-sheet-done");
        } else {
            assert!(matches!(ui.0.state().dialog, Some(Dialog::SheetDone { added: 0, skipped: 3, .. })));
        }
        ui.click("Đã hiểu");
    }

    // Locking leaves no entry data in the UI.
    ui.click("Khóa ngay");
    ui.screen(Screen::Unlock);
    let a = ui.0.state();
    assert!(a.view.is_none() && a.edit.is_none() && a.list.is_empty() && a.selected.is_none());
    assert_eq!(a.phrase, "mèo xanh ăn phở");
    ui.fill("Mật khẩu chính", "wrong wrong wrong");
    ui.click("Mở khóa");
    ui.until("error", |a| a.error.is_some());
    ui.shot("6-wrong");
    ui.fill("Mật khẩu chính", PW);
    ui.0.key_press(Key::Enter);
    ui.screen(Screen::Main);
    ui.until("list", |a| a.list.len() == 6);

    ui.0.get_by_label("Gmail").click();
    ui.until("entry", |a| a.view.as_ref().is_some_and(|e| e.title == "Gmail" && e.password.len() == 20));
    assert!(!ui.0.state().reveal);
    ui.click("Xóa…");
    ui.click("Xóa");
    ui.until("deleted", |a| a.list.len() == 5);
    drop(ui);
    let _ = std::fs::remove_dir_all(&dir);
}

// One test, not two, and a lock in `shot`: rendering on two GPU devices at once
// crashes some drivers.
#[test]
fn both_themes() {
    walk_through(Theme::Dark, "dark");
    walk_through(Theme::Light, "light");
}

#[test]
fn a_new_vault_after_forgetting_the_first() {
    let (mut ui, _tx, dir) = with_entries("several", &["https://github.com"]);
    ui.click("Khóa ngay");
    ui.screen(Screen::Unlock);
    ui.shot("11-unlock-one");

    ui.click("Tạo két mới…");
    ui.screen(Screen::Create);
    ui.click("Quay lại");
    ui.screen(Screen::Unlock);
    ui.click("Tạo két mới…");
    ui.fill("Tên két", "Công việc");
    ui.fill("Mật khẩu chính", "another password");
    ui.fill("Nhập lại", "another password");
    ui.fill("Cụm từ nhận diện", "cá vàng");
    ui.shot("11-create-second");
    ui.click("Tạo két");
    ui.screen(Screen::Main);
    ui.until("status", |a| a.vaults.len() == 2 && a.vault_name() == "Công việc");
    assert!(ui.0.state().list.is_empty());
    ui.shot("11-main-second");

    // Switching back shows the other vault's phrase and takes its password.
    ui.click("Khóa ngay");
    ui.screen(Screen::Unlock);
    assert_eq!(ui.0.state().phrase, "cá vàng");
    ui.shot("11-unlock-two");
    ui.0.get_by_role(Role::ComboBox).click();
    ui.0.run_steps(3);
    ui.0.get_by_label("Két 1").click();
    ui.until("switched", |a| !a.busy && a.phrase == "x");
    ui.fill("Mật khẩu chính", PW);
    ui.click("Mở khóa");
    ui.screen(Screen::Main);
    ui.until("list", |a| a.list.len() == 1);

    // Deleting the forgotten one needs its name.
    ui.click("Khóa ngay");
    ui.screen(Screen::Unlock);
    ui.click("Xóa két này…");
    ui.fill("Gõ “Két 1” để xác nhận", "Két");
    ui.click("Xóa két");
    assert!(!ui.0.state().busy);
    ui.fill("Gõ “Két 1” để xác nhận", "két 1 ");
    ui.shot("11-delete");
    ui.click("Xóa két");
    ui.until("deleted", |a| a.vaults.len() == 1 && a.screen == Screen::Unlock);
    assert_eq!(ui.0.state().phrase, "cá vàng");
    drop(ui);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn attacks_raise_an_alert_until_the_journal_is_read() {
    use fyber_core::journal::{append, now_ms, Event, ATTACKS};
    let (mut ui, _tx, dir) = with_entries("journal", &[]);
    let t = now_ms();
    let refusal = |ago: u64, event: Event| Record { time: t - ago, logged: t, count: 1, sid: String::new(), event };
    // As the launcher writes them.
    append(
        &dir.join(ATTACKS),
        &[
            refusal(
                90_000,
                Event::FileDenied {
                    program: r"C:\Users\an\Downloads\stealer.exe".into(),
                    user: "an".into(),
                    path: r"C:\ProgramData\FyberPass\S-1-5-21-1-2-3-1001.fybr".into(),
                    mask: 0x120089,
                },
            ),
            refusal(
                60_000,
                Event::ProcessDenied {
                    program: r"C:\Users\an\Downloads\stealer.exe".into(),
                    user: "an".into(),
                    target: "fyberpass-service.exe".into(),
                    mask: 0x1410,
                },
            ),
            refusal(60_000, Event::ProcessDenied {
                program: r"C:\Users\an\Downloads\stealer.exe".into(),
                user: "an".into(),
                target: "fyberpass-service.exe".into(),
                mask: 0x1410,
            }),
        ],
    )
    .unwrap();
    ui.until("alert on the main screen", |a| a.alerts == 3);
    ui.click("Khóa ngay");
    ui.screen(Screen::Unlock);
    for _ in 0..3 {
        ui.fill("Mật khẩu chính", "not the password");
        ui.click("Mở khóa");
        ui.until("refused", |a| !a.busy && a.error.is_some());
    }
    ui.until("lockout counted", |a| a.alerts == 4);
    ui.shot("12-unlock-alert");

    ui.click("Xem nhật ký");
    ui.until("journal", |a| matches!(a.dialog, Some(Dialog::Journal { .. })));
    assert_eq!(ui.0.state().alerts, 0);
    ui.0.get_by_label_contains("stealer.exe (an) định đọc file két");
    ui.0.get_by_label_contains("định đọc bộ nhớ dịch vụ két FyberPass. Windows đã chặn. (2 lần)");
    ui.0.get_by_label_contains("Sai mật khẩu quá nhiều lần");
    ui.shot("12-journal");
    ui.0.get_by_label("Chỉ hiện dấu hiệu tấn công").click();
    ui.0.run_steps(2);
    assert!(ui.0.query_by_label_contains("Sai mật khẩu chính của két").is_none());
    assert!(ui.0.query_by_label_contains("Tạo két “").is_none());
    ui.click("Đóng");
    ui.0.run_steps(2);
    // Seen stays seen after a restart.
    drop(ui);
    std::thread::sleep(Duration::from_millis(300));
    let mut ui = Ui::new(&dir, Theme::Dark, "journal");
    ui.screen(Screen::Unlock);
    ui.0.run_steps(2);
    assert_eq!(ui.0.state().alerts, 0);
    assert!(ui.0.query_by_label_contains("dấu hiệu tấn công mới").is_none());
    drop(ui);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn f8_switches_screenshot_protection_on_every_screen() {
    let (mut ui, _tx, dir) = with_entries("f8", &[]);
    for lock in [false, true] {
        if lock {
            ui.click("Khóa ngay");
            ui.screen(Screen::Unlock);
        }
        assert!(PROTECTED.get());
        ui.0.key_press(Key::F8);
        ui.until("off", |a| a.allow_capture);
        assert!(!PROTECTED.get());
        ui.0.key_press(Key::F8);
        ui.until("on", |a| !a.allow_capture);
    }
    // The choice is there again after a restart.
    ui.0.key_press(Key::F8);
    ui.until("off", |a| a.allow_capture);
    drop(ui);
    std::thread::sleep(Duration::from_millis(300));
    let mut ui = Ui::new(&dir, Theme::Light, "f8");
    PROTECTED.set(true);
    ui.screen(Screen::Unlock);
    assert!(!PROTECTED.get());
    ui.shot("10-unlock");
    drop(ui);
    let _ = std::fs::remove_dir_all(&dir);
}

/// A vault with one entry per address, and a way to play the browser.
fn with_entries(name: &'static str, urls: &[&str]) -> (Ui, std::sync::mpsc::Sender<Ask>, std::path::PathBuf) {
    let dir = std::env::temp_dir().join(format!("fyber-ui-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let mut ui = Ui::new(&dir, Theme::Light, name);
    let (tx, rx) = std::sync::mpsc::channel();
    ui.0.state_mut().fills = Some(rx);
    ui.screen(Screen::Create);
    ui.fill("Mật khẩu chính", PW);
    ui.fill("Nhập lại", PW);
    ui.fill("Cụm từ nhận diện", "x");
    ui.click("Tạo két");
    ui.screen(Screen::Main);
    let mut entries = Vec::new();
    for (i, url) in urls.iter().enumerate() {
        let mut e = Entry::default();
        e.title = format!("Mục {i}");
        e.username = format!("user{i}");
        e.password = format!("pw{i}");
        e.url = url.to_string();
        entries.push(e);
    }
    ui.0.state_mut().run(Tag::AddAll, Request::AddAll { entries });
    let n = urls.len();
    ui.until("entries", |a| a.list.len() == n);
    (ui, tx, dir)
}

fn login(r: FillReply) -> Option<(String, String)> {
    match r {
        FillReply::Login { username, password } => Some((username.0.clone(), password.0.clone())),
        FillReply::Refused => None,
    }
}

#[test]
fn browser_gets_only_what_is_approved() {
    let (mut ui, tx, dir) = with_entries("fill", &["https://github.com", "https://evil.com", ""]);
    let title = |ui: &Ui, i: usize| ui.0.query_by_label(&format!("Mục {i}")).is_some();

    // The right entry is offered, others are not; an immediate click is ignored.
    let (ask, rx) = Ask::for_test("https://github.com");
    tx.send(ask).unwrap();
    ui.until("prompt", |a| a.ask.is_some());
    let offered = |ui: &Ui, i: usize| ui.0.query_all_by_label(&format!("Mục {i}")).count() == 2;
    assert!(offered(&ui, 0) && !offered(&ui, 1) && !offered(&ui, 2));
    let pick = |ui: &mut Ui, i: usize| {
        ui.0.query_all_by_label(&format!("Mục {i}")).last().unwrap().click();
        ui.0.run_steps(3);
    };
    pick(&mut ui, 0);
    assert!(ui.0.state().ask.as_ref().unwrap().approved.is_none(), "clicked before it settled");
    std::thread::sleep(SETTLE);
    ui.0.run_steps(2);
    ui.shot("9-fill");
    pick(&mut ui, 0);
    ui.until("filled", |a| a.ask.is_none());
    assert_eq!(login(rx.recv().unwrap()), Some(("user0".into(), "pw0".into())));

    // Refusing sends nothing.
    let (ask, rx) = Ask::for_test("https://github.com");
    tx.send(ask).unwrap();
    ui.until("prompt", |a| a.ask.is_some());
    ui.click("Không điền");
    assert!(login(rx.recv().unwrap()).is_none());

    // An unknown site is offered only the entry without an address, which then
    // belongs to that site.
    let (ask, rx) = Ask::for_test("https://shop.vn");
    tx.send(ask).unwrap();
    ui.until("prompt", |a| a.ask.is_some());
    assert!(!offered(&ui, 0) && !offered(&ui, 1) && offered(&ui, 2));
    std::thread::sleep(SETTLE);
    ui.0.run_steps(2);
    ui.shot("9-fill-unknown");
    pick(&mut ui, 2);
    ui.until("filled", |a| a.ask.is_none());
    assert_eq!(login(rx.recv().unwrap()), Some(("user2".into(), "pw2".into())));
    ui.until("remembered", |a| a.list.iter().any(|e| e.url == "shop.vn"));

    // Locked: the prompt waits for the master password and lists nothing.
    ui.click("Khóa ngay");
    ui.screen(Screen::Unlock);
    let (ask, rx) = Ask::for_test("https://github.com");
    tx.send(ask).unwrap();
    ui.until("pending", |a| a.ask.is_some());
    assert!(!title(&ui, 0) && rx.try_recv().is_err());
    ui.shot("9-fill-locked");
    ui.fill("Mật khẩu chính", PW);
    ui.click("Mở khóa");
    ui.screen(Screen::Main);
    ui.until("list", |a| a.list.len() == 3);
    assert!(ui.0.state().ask.is_some() && rx.try_recv().is_err());
    drop(ui);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn approval_does_not_carry_over_to_another_request() {
    let (mut ui, tx, dir) = with_entries("carry", &["https://github.com"]);
    let id = ui.0.state().list[0].id.clone();
    let (mut first, _rx) = Ask::for_test("https://github.com");
    first.approved = Some((id.clone(), false));
    ui.0.state_mut().ask = Some(first);
    ui.0.state_mut().run(Tag::Fill, Request::Get { id });
    // The second request replaces the first while the entry is on its way.
    let (second, rx) = Ask::for_test("https://evil.com");
    ui.0.state_mut().ask = Some(second);
    drop(tx);
    ui.until("reply", |a| !a.busy);
    assert!(rx.try_recv().is_err());
    assert!(ui.0.state().ask.is_some());
    drop(ui);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn fill_pipe_end_to_end() {
    use fyber_core::proto::{recv, send, FillRequest};
    let name = format!(r"\\.\pipe\FyberPass.FillTest.{}", std::process::id());
    let pipe = fyber_win::SinglePipe::bind(&name).unwrap();
    assert!(fyber_win::SinglePipe::bind(&name).is_err(), "the name can be taken twice");
    let me = std::env::current_exe().unwrap();
    let (strays, stray) = std::sync::mpsc::channel();
    let rx = crate::fill::start(pipe, me, egui::Context::default(), strays);
    let request = |origin: &str| {
        let mut c = fyber_win::connect_pipe(&name).unwrap();
        send(&mut c, &FillRequest { origin: origin.into(), password: true }).unwrap();
        c
    };
    let wait = Duration::from_secs(5);

    let mut c = request("https://a.vn");
    let ask = rx.recv_timeout(wait).unwrap();
    assert_eq!(ask.site.host, "a.vn");
    ask.answer(FillReply::Login { username: Secret("u".into()), password: Secret("p".into()) });
    assert_eq!(login(recv(&mut c).unwrap()), Some(("u".into(), "p".into())));
    drop(c);

    // A bad origin never reaches the user.
    assert!(login(recv(&mut request("https://a.vn/path")).unwrap()).is_none());
    assert!(rx.try_recv().is_err());

    // A browser that goes away withdraws its request.
    drop(request("https://b.vn"));
    if let Ok(ask) = rx.recv_timeout(wait) {
        std::thread::sleep(Duration::from_millis(600));
        assert!(ask.gone());
    }

    // A client that says nothing blocks the next one only briefly.
    let silent = fyber_win::connect_pipe(&name).unwrap();
    std::thread::sleep(Duration::from_millis(2500));
    drop(silent);
    let _c = request("https://c.vn");
    assert_eq!(rx.recv_timeout(wait).unwrap().site.host, "c.vn");
    assert!(stray.try_recv().is_err(), "the bridge itself was reported");
}

#[test]
fn fill_pipe_ignores_other_programs() {
    use fyber_core::proto::{recv, send, FillRequest};
    let name = format!(r"\\.\pipe\FyberPass.FillTest2.{}", std::process::id());
    let pipe = fyber_win::SinglePipe::bind(&name).unwrap();
    let (strays, stray) = std::sync::mpsc::channel();
    let rx = crate::fill::start(pipe, "C:/other.exe".into(), egui::Context::default(), strays);
    let mut c = fyber_win::connect_pipe(&name).unwrap();
    let sent = send(&mut c, &FillRequest { origin: "https://a.vn".into(), password: true });
    assert!(sent.is_err() || recv::<FillReply>(&mut c).is_err());
    assert!(rx.try_recv().is_err());
    // It is named, to be written to the journal.
    let who = stray.recv_timeout(Duration::from_secs(5)).unwrap();
    let me = std::env::current_exe().unwrap();
    assert!(who.eq_ignore_ascii_case(&me.display().to_string()), "{who}");
}
