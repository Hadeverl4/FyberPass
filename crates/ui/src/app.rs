use crate::client::{Client, Tag};
use crate::fill::Ask;
use crate::sheet::{self, Plan, Table, FIELDS};
use crate::sys;
use eframe::egui::{
    self, Align, Button, CentralPanel, Color32, CornerRadius, FontData, FontDefinitions, FontFamily, FontId,
    Frame, Key, Layout, Margin, Modal, Panel, RichText, ScrollArea, Sense, Stroke, TextEdit, TextStyle, Theme,
    Ui, Vec2,
};
use fyber_core::gen::{self, GenOptions};
use fyber_core::journal::{fold, Level, Record};
use fyber_core::model::{Entry, EntryMeta, Secret, VaultInfo};
use fyber_core::proto::{from_hex, to_hex, Failure, FillReply, Report, Request, Response};
use fyber_core::{MAX_PHRASE_LEN, MIN_MASTER_LEN};
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::mpsc::Receiver;
use std::time::{Duration, Instant};
use zeroize::Zeroize;

const POLL: Duration = Duration::from_secs(2);
/// A fill prompt ignores clicks at first, so that one popping up under a moving
/// mouse is not approved by accident or by design.
const SETTLE: Duration = Duration::from_millis(700);
/// Repeats of an event closer than this show as one line.
const FOLD: u64 = 10 * 60 * 1000;
const DOTS: &str = "••••••••••••";

fn accent(ui: &Ui) -> Color32 {
    if ui.visuals().dark_mode {
        Color32::from_rgb(94, 196, 160)
    } else {
        Color32::from_rgb(13, 110, 82)
    }
}

fn danger(ui: &Ui) -> Color32 {
    if ui.visuals().dark_mode {
        Color32::from_rgb(240, 128, 118)
    } else {
        Color32::from_rgb(176, 42, 34)
    }
}

pub fn style(ctx: &egui::Context) {
    // Segoe UI and Consolas cover Vietnamese; egui's own fonts do not fully.
    let mut fonts = FontDefinitions::default();
    for (file, family) in [("segoeui.ttf", FontFamily::Proportional), ("consola.ttf", FontFamily::Monospace)] {
        if let Ok(bytes) = std::fs::read(format!(r"C:\Windows\Fonts\{file}")) {
            fonts.font_data.insert(file.into(), FontData::from_owned(bytes).into());
            fonts.families.entry(family).or_default().insert(0, file.into());
        }
    }
    ctx.set_fonts(fonts);

    for (theme, ink, panel, side, field, accent) in [
        (
            Theme::Dark,
            Color32::from_rgb(214, 222, 219),
            Color32::from_rgb(24, 28, 27),
            Color32::from_rgb(31, 36, 35),
            Color32::from_rgb(16, 19, 18),
            Color32::from_rgb(38, 92, 75),
        ),
        (
            Theme::Light,
            Color32::from_rgb(40, 50, 46),
            Color32::from_rgb(250, 251, 250),
            Color32::from_rgb(239, 243, 241),
            Color32::WHITE,
            Color32::from_rgb(190, 226, 212),
        ),
    ] {
        let mut v = theme.default_visuals();
        v.widgets.noninteractive.fg_stroke.color = ink;
        v.panel_fill = panel;
        v.window_fill = panel;
        v.faint_bg_color = side;
        v.extreme_bg_color = field;
        v.selection.bg_fill = accent;
        for w in [
            &mut v.widgets.noninteractive,
            &mut v.widgets.inactive,
            &mut v.widgets.hovered,
            &mut v.widgets.active,
            &mut v.widgets.open,
        ] {
            w.corner_radius = CornerRadius::same(6);
        }
        v.widgets.inactive.bg_stroke = Stroke::new(1.0, v.widgets.noninteractive.bg_stroke.color);
        ctx.set_visuals_of(theme, v);
    }
    ctx.all_styles_mut(|s| {
        s.spacing.item_spacing = Vec2::new(8.0, 8.0);
        s.spacing.button_padding = Vec2::new(12.0, 6.0);
        s.spacing.interact_size.y = 30.0;
        for (style, size, family) in [
            (TextStyle::Body, 15.0, FontFamily::Proportional),
            (TextStyle::Button, 15.0, FontFamily::Proportional),
            (TextStyle::Small, 12.5, FontFamily::Proportional),
            (TextStyle::Heading, 24.0, FontFamily::Proportional),
            (TextStyle::Monospace, 15.0, FontFamily::Monospace),
        ] {
            s.text_styles.insert(style, FontId::new(size, family));
        }
    });
}

#[derive(PartialEq, Eq)]
enum Screen {
    Loading,
    Create,
    Unlock,
    Main,
    /// The connection is gone; only reopening the app helps.
    Dead,
}

enum Dialog {
    Delete { id: String, title: String },
    DeleteVault(VaultInfo),
    ChangePassword,
    Restore,
    /// Choosing the spreadsheet; holds recent ones to pick from.
    PickSheet(Vec<PathBuf>),
    Sheet(Box<SheetImport>),
    SheetDone { added: usize, skipped: usize, path: PathBuf },
    Discard(Next),
    Journal { records: Vec<Record>, alarms_only: bool },
}

struct SheetImport {
    path: PathBuf,
    tables: Vec<Table>,
    table: usize,
    plan: Plan,
    /// What the current plan yields; rebuilt whenever it changes.
    entries: Vec<Entry>,
}

impl SheetImport {
    fn new(path: PathBuf, tables: Vec<Table>) -> Self {
        // Start on the first sheet that looks like a list of passwords.
        let table = tables.iter().position(|t| Plan::guess(t).header.is_some()).unwrap_or(0);
        let plan = Plan::guess(&tables[table]);
        let entries = plan.entries(&tables[table]);
        Self { path, tables, table, plan, entries }
    }

    fn options(&mut self, ui: &mut Ui) {
        let mut changed = false;
        if self.tables.len() > 1 {
            let before = self.table;
            egui::ComboBox::from_label("Trang tính").selected_text(&self.tables[self.table].name).show_ui(ui, |ui| {
                for (i, t) in self.tables.iter().enumerate() {
                    ui.selectable_value(&mut self.table, i, &t.name);
                }
            });
            if self.table != before {
                self.plan = Plan::guess(&self.tables[self.table]);
                changed = true;
            }
        }
        let t = &self.tables[self.table];
        let width = t.rows.iter().map(Vec::len).max().unwrap_or(0);
        let mut header = self.plan.header.is_some();
        let label = format!("Hàng {} là tiêu đề cột", self.plan.header.unwrap_or(0) + 1);
        if ui.checkbox(&mut header, label).changed() {
            self.plan.header = header.then_some(0);
            changed = true;
        }
        egui::Grid::new("columns").num_columns(2).spacing([16.0, 6.0]).show(ui, |ui| {
            for (f, name) in FIELDS.iter().enumerate() {
                ui.label(*name);
                let shown = self.plan.columns[f].map_or("(không có)".to_owned(), |c| self.plan.heading(t, c));
                let names: Vec<String> = (0..width).map(|c| self.plan.heading(t, c)).collect();
                let col = &mut self.plan.columns[f];
                egui::ComboBox::from_id_salt(name).width(260.0).selected_text(shown).show_ui(ui, |ui| {
                    changed |= ui.selectable_value(col, None, "(không có)").changed();
                    for (c, n) in names.iter().enumerate() {
                        changed |= ui.selectable_value(col, Some(c), n).changed();
                    }
                });
                ui.end_row();
            }
        });
        changed |= ui.checkbox(&mut self.plan.keep_rest, "Đưa các cột còn lại vào ghi chú").changed();
        if changed {
            self.entries = self.plan.entries(t);
        }

        let has_password = self.plan.columns[2].is_some();
        if has_password {
            ui.separator();
            egui::Grid::new("preview").num_columns(4).spacing([16.0, 4.0]).show(ui, |ui| {
                for h in &FIELDS[..4] {
                    ui.small(*h);
                }
                ui.end_row();
                for e in self.entries.iter().take(4) {
                    let hidden = if e.password.is_empty() { "(trống)" } else { "••••••" };
                    for text in [e.title.as_str(), &e.username, hidden, &e.url] {
                        ui.scope(|ui| {
                            ui.set_max_width(130.0);
                            ui.add(egui::Label::new(text).truncate());
                        });
                    }
                    ui.end_row();
                }
            });
        } else {
            ui.label("Hãy chọn cột chứa mật khẩu.");
        }
    }
}

/// Where to go once unsaved edits are dropped.
#[derive(Clone)]
enum Next {
    Select(String),
    New,
    Close,
}

struct Notice {
    text: String,
    bad: bool,
    until: Instant,
}

/// Everything the user types into forms other than the entry editor.
#[derive(Default)]
struct Form {
    name: String,
    old: Secret,
    new: Secret,
    again: Secret,
    phrase: String,
    path: String,
    show: bool,
    focus: bool,
}

struct Edit {
    entry: Entry,
    original: Entry,
    show: bool,
}

pub struct App {
    client: Client,
    screen: Screen,
    vaults: Vec<VaultInfo>,
    /// The selected one of `vaults`, with its phrase.
    vault: String,
    phrase: String,
    damaged: bool,
    form: Form,
    /// A slow or state-changing request is running; buttons are disabled.
    busy: bool,
    error: Option<String>,
    notice: Option<Notice>,
    list: Vec<EntryMeta>,
    search: String,
    selected: Option<String>,
    view: Option<Entry>,
    reveal: bool,
    edit: Option<Edit>,
    gen: GenOptions,
    dialog: Option<Dialog>,
    last_poll: Instant,
    active: bool,
    quitting: bool,
    fills: Option<Receiver<Ask>>,
    ask: Option<Ask>,
    ask_search: String,
    allow_capture: bool,
    /// Turns the window's protection against screenshots on or off.
    protect: Box<dyn Fn(bool)>,
    /// Attacks logged since the user last opened the journal.
    alerts: u32,
    /// Programs that connected to the fill pipe without being the bridge.
    strays: Option<Receiver<String>>,
    reported: HashMap<String, Instant>,
}

fn explain(f: Failure) -> String {
    match f {
        Failure::Locked => "Két đang khóa. Hãy mở khóa trước.".into(),
        Failure::WrongPassword => "Mật khẩu chính không đúng.".into(),
        Failure::Throttled(s) => format!("Nhập sai nhiều lần. Thử lại sau {s} giây."),
        Failure::WeakPassword => format!("Mật khẩu chính cần ít nhất {MIN_MASTER_LEN} ký tự."),
        Failure::PhraseTooLong => format!("Cụm từ nhận diện dài quá {MAX_PHRASE_LEN} byte."),
        Failure::NoVault => "Chưa có két nào.".into(),
        Failure::NotFound => "Không còn tìm thấy mục hoặc két này.".into(),
        Failure::BadFile => "File bị hỏng hoặc không phải file của FyberPass.".into(),
        Failure::Storage => "Không ghi được xuống ổ đĩa. Dữ liệu cũ vẫn còn nguyên.".into(),
    }
}

fn secret_field(ui: &mut Ui, label: &str, value: &mut Secret, show: bool) -> egui::Response {
    let label = ui.label(label);
    ui.add(
        TextEdit::singleline(&mut value.0)
            .password(!show)
            .font(TextStyle::Monospace)
            .desired_width(f32::INFINITY)
            .margin(Margin::symmetric(10, 8)),
    )
    .labelled_by(label.id)
}

fn text_field(ui: &mut Ui, label: &str, value: &mut String) -> egui::Response {
    let label = ui.label(label);
    ui.add(TextEdit::singleline(value).desired_width(f32::INFINITY).margin(Margin::symmetric(10, 8)))
        .labelled_by(label.id)
}

fn journal_row(ui: &mut Ui, r: &Record) {
    let color = match r.event.level() {
        Level::Attack => danger(ui),
        Level::Warning => Color32::from_rgb(0xd0, 0x8c, 0x10),
        Level::Info => ui.visuals().weak_text_color(),
    };
    ui.horizontal_top(|ui| {
        let (rect, _) = ui.allocate_exact_size(Vec2::new(10.0, 18.0), Sense::hover());
        ui.painter().circle_filled(rect.center(), 4.0, color);
        let when = ui.add_sized([118.0, 18.0], egui::Label::new(RichText::new(sys::local_time(r.time)).weak()));
        when.on_hover_text(format!("Ghi lúc {}", sys::local_time(r.logged)));
        let mut text = r.event.describe();
        if r.count > 1 {
            text.push_str(&format!(" ({} lần)", r.count));
        }
        let text = if r.event.level() == Level::Attack { RichText::new(text).color(color) } else { RichText::new(text) };
        let resp = ui.add(egui::Label::new(text).wrap());
        if let Some(p) = r.event.program().filter(|p| !p.is_empty()) {
            resp.on_hover_text(p);
        }
    });
    ui.add_space(2.0);
}

fn name_field(ui: &mut Ui, value: &mut String, hint: &str) {
    let label = ui.label("Tên két");
    ui.add(
        TextEdit::singleline(value)
            .hint_text(hint.to_owned())
            .char_limit(40)
            .desired_width(f32::INFINITY)
            .margin(Margin::symmetric(10, 8)),
    )
    .labelled_by(label.id);
}

/// Typing a name back should not fail over capitals or spaces, nor over how the
/// keyboard composes Vietnamese letters.
fn same_name(a: &str, b: &str) -> bool {
    use unicode_normalization::UnicodeNormalization;
    let plain = |s: &str| s.trim().to_lowercase().nfc().collect::<String>();
    plain(a) == plain(b)
}

fn primary(ui: &mut Ui, enabled: bool, text: &str) -> bool {
    let (fill, ink) = if ui.visuals().dark_mode {
        (accent(ui), Color32::from_rgb(10, 28, 22))
    } else {
        (accent(ui), Color32::WHITE)
    };
    ui.add_enabled(enabled, Button::new(RichText::new(text).color(ink)).fill(fill)).clicked()
}

fn enter(ui: &Ui, r: &egui::Response) -> bool {
    r.lost_focus() && ui.input(|i| i.key_pressed(Key::Enter))
}

impl App {
    pub fn new(client: Client, protect: Box<dyn Fn(bool)>) -> Self {
        client.ask(Tag::Status, Request::Status);
        Self {
            client,
            screen: Screen::Loading,
            vaults: Vec::new(),
            vault: String::new(),
            phrase: String::new(),
            damaged: false,
            form: Form::default(),
            busy: false,
            error: None,
            notice: None,
            list: Vec::new(),
            search: String::new(),
            selected: None,
            view: None,
            reveal: false,
            edit: None,
            gen: GenOptions::default(),
            dialog: None,
            last_poll: Instant::now(),
            active: false,
            quitting: false,
            fills: None,
            ask: None,
            ask_search: String::new(),
            allow_capture: false,
            protect,
            alerts: 0,
            strays: None,
            reported: HashMap::new(),
        }
    }

    #[cfg_attr(feature = "dev", allow(dead_code))]
    #[cfg_attr(feature = "dev", allow(dead_code))]
    pub fn with_strays(mut self, rx: Receiver<String>) -> Self {
        self.strays = Some(rx);
        self
    }

    fn open_journal(&mut self) {
        self.client.ask(Tag::Journal, Request::Journal);
    }

    pub fn with_fills(mut self, fills: std::io::Result<Receiver<Ask>>) -> Self {
        match fills {
            Ok(rx) => self.fills = Some(rx),
            Err(e) => self.say(format!("Không nhận được yêu cầu từ trình duyệt: {e}"), true),
        }
        self
    }

    fn say(&mut self, text: impl Into<String>, bad: bool) {
        let until = Instant::now() + Duration::from_secs(if bad { 8 } else { 5 });
        self.notice = Some(Notice { text: text.into(), bad, until });
    }

    fn run(&mut self, tag: Tag, req: Request) {
        self.busy = true;
        self.error = None;
        self.client.ask(tag, req);
    }

    /// Drops every secret the UI holds and shows the unlock screen.
    fn locked(&mut self, ctx: &egui::Context) {
        self.view = None;
        self.edit = None;
        self.dialog = None;
        if let Some(a) = &mut self.ask {
            a.approved = None;
        }
        self.list.clear();
        self.search.zeroize();
        self.selected = None;
        self.reveal = false;
        self.form = Form { focus: true, ..Default::default() };
        self.error = None;
        self.screen = Screen::Unlock;
        // Text fields keep their undo history here.
        ctx.data_mut(|d| d.clear());
    }

    fn copy(&mut self, what: &str, text: &str) {
        match sys::copy(text) {
            Ok(()) => self.say(
                format!("Đã chép {what}. Clipboard sẽ tự xóa sau {} giây.", sys::CLIPBOARD_SECS),
                false,
            ),
            Err(e) => self.say(format!("Không chép được: {e}"), true),
        }
    }

    fn reply(&mut self, ctx: &egui::Context, tag: Tag, res: std::io::Result<Response>) {
        if !matches!(tag, Tag::Status | Tag::Touch | Tag::Capture | Tag::Journal | Tag::JournalSeen | Tag::Report) {
            self.busy = false;
        }
        let res = match res {
            Ok(r) => r,
            Err(_) => {
                self.locked(ctx);
                self.screen = Screen::Dead;
                return;
            }
        };
        match res {
            Response::Err(Failure::Locked) if tag != Tag::Import => {
                if self.screen == Screen::Main {
                    self.locked(ctx);
                }
            }
            Response::Err(f) => match tag {
                Tag::Open | Tag::ChangePassword | Tag::Import | Tag::AddAll | Tag::Select | Tag::DeleteVault => {
                    self.error = Some(explain(f));
                    self.form.old.0.zeroize();
                    self.form.focus = true;
                    // A lockout is an alert.
                    self.client.ask(Tag::Status, Request::Status);
                }
                Tag::Report | Tag::JournalSeen => {}
                _ => self.say(explain(f), true),
            },
            Response::Status { vaults, vault, unlocked, phrase, damaged, allow_capture, alerts } => {
                if alerts > self.alerts && self.screen == Screen::Main {
                    self.say("Có dấu hiệu tấn công mới. Bấm Nhật ký để xem.", true);
                }
                self.alerts = alerts;
                if allow_capture != self.allow_capture {
                    self.allow_capture = allow_capture;
                    (self.protect)(!allow_capture);
                }
                (self.vaults, self.vault, self.phrase, self.damaged) = (vaults, vault, phrase, damaged);
                match (!self.vaults.is_empty(), unlocked) {
                    (_, true) => {
                        if self.screen != Screen::Main {
                            self.screen = Screen::Main;
                            self.client.ask(Tag::List, Request::List);
                        }
                    }
                    (true, false) if self.screen == Screen::Main => self.locked(ctx),
                    (true, false) if self.screen == Screen::Loading => {
                        self.form.focus = true;
                        self.screen = Screen::Unlock;
                    }
                    (false, false) if self.screen == Screen::Loading => {
                        self.form.focus = true;
                        self.screen = Screen::Create;
                    }
                    _ => {}
                }
            }
            Response::List(mut l) => {
                l.sort_by_cached_key(|e| e.title.to_lowercase());
                self.list = l;
            }
            Response::Entry(mut e) if tag == Tag::Fill => {
                let approved = |a: &mut Ask| a.approved.as_ref().is_some_and(|(id, _)| *id == e.id);
                let Some(ask) = self.ask.take_if(approved) else { return };
                let password = if ask.password { e.password.clone() } else { String::new() };
                ask.answer(FillReply::Login { username: Secret(e.username.clone()), password: Secret(password) });
                self.say(format!("Đã điền “{}” vào {}.", e.title, ask.site.host), false);
                if matches!(ask.approved, Some((_, true))) {
                    e.url = ask.site.host.clone();
                    self.client.ask(Tag::Bind, Request::Save { entry: e });
                }
            }
            Response::Entry(e) => {
                if self.selected.as_ref() == Some(&e.id) {
                    self.view = Some(e);
                }
            }
            Response::Saved { .. } if tag == Tag::Bind => self.client.ask(Tag::List, Request::List),
            Response::Saved { id } => {
                self.edit = None;
                self.say("Đã lưu.", false);
                self.client.ask(Tag::List, Request::List);
                self.select(id);
            }
            Response::Added { added, skipped } => {
                if let Some(Dialog::Sheet(s)) = &self.dialog {
                    self.dialog = Some(Dialog::SheetDone { added, skipped, path: s.path.clone() });
                }
                self.client.ask(Tag::List, Request::List);
            }
            Response::Backup { file_hex } => {
                match from_hex(&file_hex).ok_or(std::io::ErrorKind::InvalidData.into()).and_then(|b| sys::write_backup(&b)) {
                    Ok(p) => self.say(format!("Đã lưu bản sao đã mã hóa: {}", p.display()), false),
                    Err(e) => self.say(format!("Không lưu được bản sao: {e}"), true),
                }
            }
            Response::Imported { count } => {
                self.form = Form::default();
                self.dialog = None;
                self.screen = Screen::Main;
                self.say(format!("Đã khôi phục {count} mục từ bản sao."), false);
                self.client.ask(Tag::List, Request::List);
                self.client.ask(Tag::Status, Request::Status);
            }
            Response::Journal(records) => {
                let upto = records.iter().map(|r| r.logged).max().unwrap_or(0);
                if upto > 0 {
                    self.client.ask(Tag::JournalSeen, Request::JournalSeen { upto });
                }
                self.alerts = 0;
                self.dialog = Some(Dialog::Journal { records: fold(&records, FOLD), alarms_only: false });
            }
            Response::Ok => match tag {
                Tag::Capture => self.client.ask(Tag::Status, Request::Status),
                Tag::Select => {
                    self.form = Form { focus: true, ..Default::default() };
                    self.client.ask(Tag::Status, Request::Status);
                }
                Tag::DeleteVault => {
                    self.dialog = None;
                    self.form = Form::default();
                    self.screen = Screen::Loading;
                    self.client.ask(Tag::Status, Request::Status);
                }
                Tag::Open => {
                    self.form = Form::default();
                    self.screen = Screen::Main;
                    self.client.ask(Tag::List, Request::List);
                    self.client.ask(Tag::Status, Request::Status);
                }
                Tag::Lock => self.locked(ctx),
                Tag::Delete => {
                    self.selected = None;
                    self.view = None;
                    self.say("Đã xóa.", false);
                    self.client.ask(Tag::List, Request::List);
                }
                Tag::ChangePassword => {
                    self.form = Form::default();
                    self.dialog = None;
                    self.say("Đã đổi mật khẩu chính.", false);
                    self.client.ask(Tag::Status, Request::Status);
                }
                _ => {}
            },
        }
    }

    fn select(&mut self, id: String) {
        self.reveal = false;
        self.view = None;
        self.edit = None;
        self.client.ask(Tag::Get, Request::Get { id: id.clone() });
        self.selected = Some(id);
    }

    fn dirty(&self) -> bool {
        self.edit.as_ref().is_some_and(|e| e.entry != e.original)
    }

    fn go(&mut self, ctx: &egui::Context, next: Next) {
        self.edit = None;
        match next {
            Next::Select(id) => self.select(id),
            Next::New => {
                self.selected = None;
                self.view = None;
                self.edit = Some(Edit { entry: Entry::default(), original: Entry::default(), show: false });
            }
            Next::Close => {
                self.quitting = true;
                ctx.send_viewport_cmd(egui::ViewportCommand::Close);
            }
        }
    }

    fn try_go(&mut self, ctx: &egui::Context, next: Next) {
        if self.dirty() {
            self.dialog = Some(Dialog::Discard(next));
        } else {
            self.go(ctx, next);
        }
    }

    /// Some display setups show a protected window as black, so F8 has to work
    /// blind. Other programs cannot send keys to this window.
    fn capture_switch(&mut self, ui: &mut Ui) {
        let mut on = !self.allow_capture;
        let r = ui.checkbox(&mut on, "Chặn chụp màn hình (F8)");
        if r.on_hover_text("Tắt nếu cửa sổ bị đen. Khi tắt, app khác chụp được những gì đang hiện ở đây.").changed() {
            self.client.ask(Tag::Capture, Request::AllowCapture(!on));
        }
    }

    fn vault_name(&self) -> &str {
        self.vaults.iter().find(|v| v.id == self.vault).map_or("FyberPass", |v| &v.name)
    }

    /// Left empty, the name becomes this.
    fn next_name(&self) -> String {
        format!("Két {}", self.vaults.len() + 1)
    }

    fn alert_banner(&mut self, ui: &mut Ui) {
        if self.alerts == 0 {
            return;
        }
        let red = danger(ui);
        let mut open = false;
        Frame::new()
            .fill(red.gamma_multiply(0.12))
            .stroke(Stroke::new(1.0, red))
            .corner_radius(8)
            .inner_margin(Margin::symmetric(14, 10))
            .show(ui, |ui| {
                ui.set_width(ui.available_width());
                let text = format!("{} dấu hiệu tấn công mới kể từ lần bạn xem nhật ký.", self.alerts);
                ui.label(RichText::new(text).color(red).strong());
                open = ui.button("Xem nhật ký").clicked();
            });
        if open {
            self.open_journal();
        }
        ui.add_space(4.0);
    }

    // ---- Screens -----------------------------------------------------------

    fn error_line(&self, ui: &mut Ui) {
        if let Some(e) = &self.error {
            ui.label(RichText::new(e).color(danger(ui)));
        }
    }

    /// A narrow column in the middle of the window.
    fn column(ui: &mut Ui, top: f32, add: impl FnOnce(&mut Ui)) {
        ScrollArea::vertical().auto_shrink(false).show(ui, |ui| {
            ui.add_space((ui.available_height() * top).max(16.0));
            let side = ((ui.available_width() - 400.0) / 2.0).max(16.0);
            ui.horizontal(|ui| {
                ui.add_space(side);
                ui.allocate_ui_with_layout(Vec2::new(400.0, 0.0), Layout::top_down(Align::Min), add);
            });
            ui.add_space(16.0);
        });
    }

    fn create_screen(&mut self, ui: &mut Ui) {
        Self::column(ui, 0.02, |ui| {
            ui.heading(if self.vaults.is_empty() { "Tạo két mật khẩu" } else { "Tạo két mới" });
            ui.label("Mật khẩu chính mã hóa toàn bộ két. Nếu quên, không ai khôi phục được, kể cả FyberPass.");
            ui.add_space(8.0);
            let hint = self.next_name();
            name_field(ui, &mut self.form.name, &hint);
            let show = self.form.show;
            let r = secret_field(ui, "Mật khẩu chính", &mut self.form.new, show);
            if std::mem::take(&mut self.form.focus) {
                r.request_focus();
            }
            let n = self.form.new.0.chars().count();
            if n < MIN_MASTER_LEN {
                ui.small(format!("Ít nhất {MIN_MASTER_LEN} ký tự ({n}/{MIN_MASTER_LEN}). Nên ghép 4–5 từ ngẫu nhiên."));
            }
            secret_field(ui, "Nhập lại", &mut self.form.again, show);
            if !self.form.again.0.is_empty() && self.form.again.0 != self.form.new.0 {
                ui.small(RichText::new("Hai lần nhập chưa khớp.").color(danger(ui)));
            }
            ui.checkbox(&mut self.form.show, "Hiện mật khẩu");
            ui.add_space(8.0);
            text_field(ui, "Cụm từ nhận diện", &mut self.form.phrase);
            ui.small(
                "FyberPass hiện cụm từ này mỗi lần hỏi mật khẩu. Nếu không thấy nó, \
                 bạn đang nhìn một cửa sổ giả mạo: đừng nhập gì.",
            );
            ui.add_space(8.0);
            let ok = !self.busy
                && n >= MIN_MASTER_LEN
                && self.form.again.0 == self.form.new.0
                && !self.form.phrase.trim().is_empty();
            let label = if self.busy { "Đang tạo…" } else { "Tạo két" };
            ui.horizontal(|ui| {
                if primary(ui, ok, label) {
                    let (password, phrase) = (self.form.new.clone(), self.form.phrase.trim().to_owned());
                    self.run(Tag::Open, Request::Create { name: self.form.name.clone(), password, phrase });
                }
                if !self.vaults.is_empty() && ui.add_enabled(!self.busy, Button::new("Quay lại")).clicked() {
                    self.form = Form { focus: true, ..Default::default() };
                    self.error = None;
                    self.screen = Screen::Unlock;
                }
            });
            self.error_line(ui);
            ui.add_space(8.0);
            if ui.add_enabled(!self.busy, Button::new("Khôi phục từ bản sao lưu…")).clicked() {
                self.open_restore();
            }
            self.capture_switch(ui);
        });
    }

    fn unlock_screen(&mut self, ui: &mut Ui) {
        Self::column(ui, 0.12, |ui| {
            ui.heading(format!("Mở khóa {}", self.vault_name()));
            self.alert_banner(ui);
            if let Some(ask) = &self.ask {
                let mut cancel = false;
                ui.horizontal_wrapped(|ui| {
                    ui.label(format!("Trình duyệt đang chờ điền đăng nhập cho {}.", ask.site.host));
                    cancel = ui.button("Bỏ qua").clicked();
                });
                if cancel {
                    ask.answer(FillReply::Refused);
                    self.ask = None;
                }
            }
            if self.vaults.len() > 1 {
                let before = self.vault.clone();
                let mut chosen = before.clone();
                let combo = egui::ComboBox::from_label("Chọn két").width(260.0).truncate();
                ui.add_enabled_ui(!self.busy, |ui| {
                    combo.selected_text(self.vault_name()).show_ui(ui, |ui| {
                        for v in &self.vaults {
                            ui.selectable_value(&mut chosen, v.id.clone(), &v.name);
                        }
                    });
                });
                if chosen != before {
                    // Another vault's phrase must not stand next to this field.
                    self.phrase.clear();
                    self.run(Tag::Select, Request::Select { vault: chosen });
                }
            }
            ui.add_space(4.0);
            if self.damaged {
                ui.label(RichText::new("File của két này bị hỏng nên không mở được. Hãy khôi phục từ bản sao lưu.").color(danger(ui)));
            }
            if !self.phrase.is_empty() {
                Frame::new()
                    .fill(ui.visuals().faint_bg_color)
                    .corner_radius(8)
                    .inner_margin(Margin::symmetric(14, 10))
                    .show(ui, |ui| {
                        ui.set_width(ui.available_width());
                        ui.small("Cụm từ nhận diện của bạn");
                        ui.label(RichText::new(&self.phrase).size(18.0).color(accent(ui)));
                    });
            }
            ui.add_space(4.0);
            let r = secret_field(ui, "Mật khẩu chính", &mut self.form.old, self.form.show);
            if std::mem::take(&mut self.form.focus) {
                r.request_focus();
            }
            let submit = enter(ui, &r);
            ui.checkbox(&mut self.form.show, "Hiện mật khẩu");
            let ok = !self.busy && !self.form.old.0.is_empty();
            let label = if self.busy { "Đang mở…" } else { "Mở khóa" };
            if (primary(ui, ok, label) || submit) && ok {
                let password = self.form.old.clone();
                self.run(Tag::Open, Request::Unlock { password });
            }
            self.error_line(ui);
            ui.add_space(16.0);
            ui.label("Quên mật khẩu chính thì không mở lại được két này, nhưng bạn có thể tạo két khác.");
            ui.horizontal_wrapped(|ui| {
                ui.add_enabled_ui(!self.busy, |ui| {
                    if ui.button("Tạo két mới…").clicked() {
                        self.form = Form { focus: true, ..Default::default() };
                        self.error = None;
                        self.screen = Screen::Create;
                    }
                    if ui.button("Nhật ký bảo vệ").clicked() {
                        self.open_journal();
                    }
                    if ui.button(RichText::new("Xóa két này…").color(danger(ui))).clicked() {
                        if let Some(v) = self.vaults.iter().find(|v| v.id == self.vault) {
                            self.form = Form { focus: true, ..Default::default() };
                            self.error = None;
                            self.dialog = Some(Dialog::DeleteVault(v.clone()));
                        }
                    }
                });
            });
            self.capture_switch(ui);
        });
    }

    fn main_screen(&mut self, ui: &mut Ui) {
        let ctx = ui.ctx().clone();
        let bar = Frame::new().fill(ui.visuals().faint_bg_color).inner_margin(Margin::symmetric(14, 8));
        Panel::top("bar").frame(bar).show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    let on = !self.busy;
                    if ui.add_enabled(on, Button::new("Khóa ngay")).clicked() {
                        sys::clear_clipboard();
                        self.run(Tag::Lock, Request::Lock);
                    }
                    if ui.add_enabled(on, Button::new("Đổi mật khẩu chính…")).clicked() {
                        self.error = None;
                        self.form = Form { phrase: self.phrase.clone(), focus: true, ..Default::default() };
                        self.dialog = Some(Dialog::ChangePassword);
                    }
                    if ui.add_enabled(on, Button::new("Khôi phục…")).clicked() {
                        self.open_restore();
                    }
                    if ui.add_enabled(on, Button::new("Nhập Excel…")).clicked() {
                        self.error = None;
                        self.form = Form::default();
                        self.dialog = Some(Dialog::PickSheet(recent_sheets()));
                    }
                    if ui.add_enabled(on, Button::new("Sao lưu")).clicked() {
                        self.run(Tag::Export, Request::Export);
                    }
                    let journal = if self.alerts > 0 {
                        RichText::new(format!("Nhật ký ({})", self.alerts)).color(danger(ui))
                    } else {
                        RichText::new("Nhật ký")
                    };
                    if ui.add_enabled(on, Button::new(journal)).clicked() {
                        self.open_journal();
                    }
                    ui.with_layout(Layout::left_to_right(Align::Center), |ui| {
                        let name = RichText::new(self.vault_name()).size(17.0).color(accent(ui));
                        ui.add(egui::Label::new(name).truncate());
                    });
                });
            });
        });

        let side = Frame::new().fill(ui.visuals().faint_bg_color).inner_margin(Margin::same(12));
        Panel::left("list").frame(side).default_size(280.0).size_range(220.0..=420.0).show(ui, |ui| {
            Panel::bottom("capture").frame(Frame::new()).show_separator_line(false).show(ui, |ui| self.capture_switch(ui));
            if ui.add_sized([ui.available_width(), 34.0], Button::new("Thêm mật khẩu")).clicked() {
                self.try_go(&ctx, Next::New);
            }
            ui.add(
                TextEdit::singleline(&mut self.search)
                    .hint_text("Tìm theo tên, tài khoản, trang web")
                    .desired_width(f32::INFINITY)
                    .margin(Margin::symmetric(10, 8)),
            );
            let q = self.search.trim().to_lowercase();
            let hits: Vec<&EntryMeta> = self
                .list
                .iter()
                .filter(|e| [&e.title, &e.username, &e.url].iter().any(|s| s.to_lowercase().contains(&q)))
                .collect();
            if hits.is_empty() {
                ui.add_space(8.0);
                ui.weak(if self.list.is_empty() { "Két đang trống." } else { "Không có mục nào khớp." });
            }
            let mut picked = None;
            ScrollArea::vertical().auto_shrink(false).show(ui, |ui| {
                ui.spacing_mut().item_spacing.y = 2.0;
                for e in hits {
                    if row(ui, e, self.selected.as_ref() == Some(&e.id)) {
                        picked = Some(e.id.clone());
                    }
                }
            });
            if let Some(id) = picked {
                if self.selected.as_ref() != Some(&id) || self.edit.is_some() {
                    self.try_go(&ctx, Next::Select(id));
                }
            }
        });

        if let Some(n) = &self.notice {
            let color = if n.bad { danger(ui) } else { accent(ui) };
            let text = RichText::new(&n.text).color(color);
            Panel::bottom("notice")
                .frame(Frame::new().fill(ui.visuals().panel_fill).inner_margin(Margin::symmetric(24, 10)))
                .show(ui, |ui| ui.label(text));
        }

        if self.edit.is_some() {
            Panel::bottom("actions")
                .frame(Frame::new().fill(ui.visuals().panel_fill).inner_margin(Margin::symmetric(24, 12)))
                .show(ui, |ui| self.editor_actions(ui));
        }

        let body = Frame::new().fill(ui.visuals().panel_fill).inner_margin(Margin::same(24));
        CentralPanel::default().frame(body).show(ui, |ui| {
            ScrollArea::vertical().auto_shrink(false).show(ui, |ui| {
                ui.set_max_width(560.0);
                if self.edit.is_some() {
                    self.editor(ui);
                } else if self.view.is_some() {
                    self.viewer(ui);
                } else if self.selected.is_none() {
                    ui.weak("Chọn một mục bên trái để xem, hoặc thêm mật khẩu mới.");
                }
            });
        });
    }

    fn viewer(&mut self, ui: &mut Ui) {
        let Some(e) = self.view.take() else { return };
        let mut keep = true;
        ui.heading(&e.title);
        ui.add_space(8.0);
        let mut copied = None;
        let mut reveal = self.reveal;
        let pw = if reveal { e.password.as_str() } else { DOTS };
        let mut field = |ui: &mut Ui, label: &'static str, what: &'static str, value: &str, shown: RichText| {
            if value.is_empty() {
                return;
            }
            ui.small(label);
            ui.horizontal(|ui| {
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    if ui.button("Chép").clicked() {
                        copied = Some((what, Secret(value.to_owned())));
                    }
                    if what == "mật khẩu" && ui.button(if reveal { "Ẩn" } else { "Hiện" }).clicked() {
                        reveal = !reveal;
                    }
                    ui.with_layout(Layout::left_to_right(Align::Center), |ui| {
                        ui.add(egui::Label::new(shown).truncate().show_tooltip_when_elided(false));
                    });
                });
            });
            ui.add_space(6.0);
        };
        field(ui, "Tài khoản", "tài khoản", &e.username, RichText::new(&e.username));
        field(ui, "Mật khẩu", "mật khẩu", &e.password, RichText::new(pw).monospace());
        field(ui, "Trang web", "địa chỉ", &e.url, RichText::new(&e.url));
        self.reveal = reveal;
        if !e.notes.is_empty() {
            ui.small("Ghi chú");
            ui.label(&e.notes);
            ui.add_space(6.0);
        }
        ui.add_space(12.0);
        ui.horizontal(|ui| {
            if ui.button("Sửa").clicked() {
                self.edit = Some(Edit { entry: e.clone(), original: e.clone(), show: false });
                keep = false;
            }
            if ui.button(RichText::new("Xóa…").color(danger(ui))).clicked() {
                self.dialog = Some(Dialog::Delete { id: e.id.clone(), title: e.title.clone() });
            }
        });
        if keep {
            self.view = Some(e);
        }
        if let Some((what, text)) = copied {
            self.copy(what, &text.0);
        }
    }

    fn editor(&mut self, ui: &mut Ui) {
        let Some(mut ed) = self.edit.take() else { return };
        let new = ed.entry.id.is_empty();
        ui.heading(if new { "Mật khẩu mới" } else { "Sửa" });
        ui.add_space(8.0);
        text_field(ui, "Tên", &mut ed.entry.title);
        text_field(ui, "Tài khoản", &mut ed.entry.username);
        ui.label("Mật khẩu");
        ui.add(
            TextEdit::singleline(&mut ed.entry.password)
                .password(!ed.show)
                .font(TextStyle::Monospace)
                .desired_width(f32::INFINITY)
                .margin(Margin::symmetric(10, 8)),
        );
        ui.checkbox(&mut ed.show, "Hiện mật khẩu");
        Frame::new()
            .fill(ui.visuals().faint_bg_color)
            .corner_radius(8)
            .inner_margin(Margin::same(12))
            .show(ui, |ui| {
                ui.set_width(ui.available_width());
                ui.add(egui::Slider::new(&mut self.gen.length, 8..=64).text("ký tự"));
                ui.horizontal_wrapped(|ui| {
                    ui.checkbox(&mut self.gen.upper, "Chữ hoa");
                    ui.checkbox(&mut self.gen.digits, "Số");
                    ui.checkbox(&mut self.gen.symbols, "Ký hiệu");
                    if ui.button("Tạo ngẫu nhiên").clicked() {
                        ed.entry.password.zeroize();
                        ed.entry.password = gen::password(self.gen).to_string();
                        ed.show = true;
                    }
                });
            });
        text_field(ui, "Trang web", &mut ed.entry.url);
        ui.label("Ghi chú");
        ui.add(
            TextEdit::multiline(&mut ed.entry.notes)
                .desired_rows(4)
                .desired_width(f32::INFINITY)
                .margin(Margin::symmetric(10, 8)),
        );
        self.edit = Some(ed);
    }

    /// Kept outside the scrolling area, so saving is always in reach.
    fn editor_actions(&mut self, ui: &mut Ui) {
        let Some(ed) = self.edit.take() else { return };
        let named = !ed.entry.title.trim().is_empty();
        let mut close = false;
        ui.horizontal(|ui| {
            if primary(ui, !self.busy && named, "Lưu") {
                self.run(Tag::Save, Request::Save { entry: ed.entry.clone() });
            }
            close = ui.button("Hủy").clicked();
            if !named {
                ui.small("Cần đặt tên trước khi lưu.");
            }
        });
        if !close {
            self.edit = Some(ed);
        } else if !ed.entry.id.is_empty() {
            self.view = Some(ed.original.clone());
        }
    }

    // ---- Dialogs -----------------------------------------------------------

    fn open_restore(&mut self) {
        self.error = None;
        let path = sys::newest_backup().map(|p| p.display().to_string()).unwrap_or_default();
        self.form = Form { path, ..Default::default() };
        self.dialog = Some(Dialog::Restore);
    }

    /// Asks the user about the browser's request. This click is the only way a
    /// password gets out to the browser.
    fn fill_prompt(&mut self, ctx: &egui::Context) {
        let Some(mut ask) = self.ask.take() else { return };
        let ready = ask.since.elapsed() >= SETTLE;
        if !ready {
            ctx.request_repaint_after(SETTLE);
        }
        let exact: Vec<&EntryMeta> = self.list.iter().filter(|e| ask.site.matches(&e.url)).collect();
        // Entries that name another site are never offered, not even by hand.
        let mut loose: Vec<&EntryMeta> = self.list.iter().filter(|e| e.url.trim().is_empty()).collect();
        // Likely ones first: "Face Book" for facebook.com.
        loose.sort_by_key(|e| {
            let name: String = e.title.to_lowercase().split_whitespace().collect();
            name.len() < 3 || !ask.site.host.contains(&name)
        });
        let (mut picked, mut refuse) = (None, false);
        let frame = Frame::window(&ctx.style_of(ctx.theme())).inner_margin(Margin::same(22));
        let res = Modal::new(egui::Id::unique("fill")).frame(frame).show(ctx, |ui| {
            ui.set_max_height(ctx.content_rect().height() - 60.0);
            ui.set_width(400.0);
            ui.heading("Điền vào trình duyệt?");
            ui.label(RichText::new(&ask.site.host).size(18.0).color(accent(ui)));
            if !ask.site.secure {
                ui.label(
                    RichText::new("Kết nối tới trang này không mã hóa. Người khác trong mạng có thể đọc được mật khẩu.")
                        .color(danger(ui)),
                );
            }
            ui.label("Chỉ chọn nếu chính bạn vừa bấm FyberPass trên trình duyệt ở đúng trang này.");
            let choices = if exact.is_empty() { &loose } else { &exact };
            if exact.is_empty() {
                ui.label(if loose.is_empty() {
                    "Không có mục nào dành cho trang này."
                } else {
                    "Chưa có mục nào dành cho trang này. Các mục dưới đây chưa ghi trang web; chọn một mục sẽ gắn nó với trang này."
                });
            }
            let search = &mut self.ask_search;
            if choices.len() > 4 {
                ui.add(
                    TextEdit::singleline(search)
                        .hint_text("Tìm theo tên, tài khoản")
                        .desired_width(f32::INFINITY)
                        .margin(Margin::symmetric(10, 8)),
                );
            }
            let q = search.trim().to_lowercase();
            let hit = |e: &EntryMeta| [&e.title, &e.username].iter().any(|s| s.to_lowercase().contains(&q));
            ScrollArea::vertical().max_height(200.0).show(ui, |ui| {
                ui.add_enabled_ui(ready && !self.busy, |ui| {
                    for e in choices.iter().filter(|e| hit(e)) {
                        if row(ui, e, false) {
                            picked = Some(e.id.clone());
                        }
                    }
                });
            });
            refuse = ui.button("Không điền").clicked();
        });
        if refuse || res.should_close() {
            ask.answer(FillReply::Refused);
            return;
        }
        if let Some(id) = picked {
            ask.approved = Some((id.clone(), exact.is_empty()));
            self.run(Tag::Fill, Request::Get { id });
        }
        self.ask = Some(ask);
    }

    fn dialogs(&mut self, ctx: &egui::Context) {
        let Some(mut dialog) = self.dialog.take() else { return };
        let mut keep = true;
        let mut next = None;
        let frame = Frame::window(&ctx.style_of(ctx.theme())).inner_margin(Margin::same(22));
        let res = Modal::new(egui::Id::unique("dialog")).frame(frame).show(ctx, |ui| {
            // The modal remembers the size of the previous dialog; do not inherit it.
            ui.set_max_height(ctx.content_rect().height() - 60.0);
            ui.set_width(if matches!(dialog, Dialog::Sheet(_) | Dialog::Journal { .. }) { 600.0 } else { 400.0 });
            match &mut dialog {
                Dialog::Delete { id, title } => {
                    ui.heading("Xóa mục này?");
                    ui.label(format!("“{title}” sẽ bị xóa khỏi két. Không hoàn tác được."));
                    ui.horizontal(|ui| {
                        if ui.button(RichText::new("Xóa").color(danger(ui))).clicked() {
                            self.run(Tag::Delete, Request::Delete { id: id.clone() });
                            keep = false;
                        }
                        keep &= !ui.button("Giữ lại").clicked();
                    });
                }
                Dialog::DeleteVault(v) => {
                    ui.heading(format!("Xóa “{}”?", v.name));
                    ui.label("Mọi mật khẩu trong két này sẽ mất vĩnh viễn, không hoàn tác được. Các két khác không bị ảnh hưởng.");
                    ui.label("Nếu còn có thể nhớ ra mật khẩu chính, hãy giữ két lại: nó không cản trở các két khác.");
                    let r = text_field(ui, &format!("Gõ “{}” để xác nhận", v.name), &mut self.form.name);
                    if std::mem::take(&mut self.form.focus) {
                        r.request_focus();
                    }
                    self.error_line(ui);
                    ui.horizontal(|ui| {
                        let ok = !self.busy && same_name(&self.form.name, &v.name);
                        if ui.add_enabled(ok, Button::new(RichText::new("Xóa két").color(danger(ui)))).clicked() {
                            self.run(Tag::DeleteVault, Request::DeleteVault { vault: v.id.clone(), name: v.name.clone() });
                        }
                        keep = !ui.add_enabled(!self.busy, Button::new("Giữ lại")).clicked();
                    });
                }
                Dialog::Journal { records, alarms_only } => {
                    ui.heading("Nhật ký bảo vệ");
                    ui.label(
                        "Dấu hiệu có người hay phần mềm nhắm vào FyberPass, và các việc làm với két của \
                         bạn. Chương trình có quyền admin xóa được nhật ký này.",
                    );
                    ui.checkbox(alarms_only, "Chỉ hiện dấu hiệu tấn công");
                    ui.add_space(4.0);
                    let only = *alarms_only;
                    let shown: Vec<&Record> =
                        records.iter().rev().filter(|r| !only || r.event.level() == Level::Attack).collect();
                    let height = (ctx.content_rect().height() - 280.0).max(120.0);
                    ScrollArea::vertical().max_height(height).auto_shrink([false, true]).show(ui, |ui| {
                        if shown.is_empty() {
                            ui.weak(if only { "Chưa thấy dấu hiệu tấn công nào." } else { "Nhật ký đang trống." });
                        }
                        for r in shown {
                            journal_row(ui, r);
                        }
                    });
                    ui.add_space(8.0);
                    keep = !ui.button("Đóng").clicked();
                }
                Dialog::Discard(next) => {
                    ui.heading("Bỏ thay đổi chưa lưu?");
                    ui.horizontal(|ui| {
                        if ui.button(RichText::new("Bỏ thay đổi").color(danger(ui))).clicked() {
                            self.go(ctx, next.clone());
                            keep = false;
                        }
                        keep &= !ui.button("Tiếp tục sửa").clicked();
                    });
                }
                Dialog::ChangePassword => keep = self.change_password(ui),
                Dialog::Restore => keep = self.restore(ui),
                Dialog::PickSheet(recent) => match self.pick_sheet(ui, recent) {
                    Picked::File(s) => next = Some(Dialog::Sheet(s)),
                    Picked::Nothing => {}
                    Picked::Cancel => keep = false,
                },
                Dialog::Sheet(s) => keep = self.sheet(ui, s),
                Dialog::SheetDone { added, skipped, path } => keep = sheet_done(ui, *added, *skipped, path),
            }
        });
        if next.is_some() {
            self.dialog = next;
        } else if keep && !(res.should_close() && !self.busy) {
            self.dialog = Some(dialog);
        } else if self.dialog.is_none() {
            self.form = Form::default();
            self.error = None;
        }
    }

    fn pick_sheet(&mut self, ui: &mut Ui, recent: &[PathBuf]) -> Picked {
        ui.heading("Nhập từ Excel");
        ui.label("Mỗi hàng là một mục. Đọc được .xlsx và .csv, kể cả file mật khẩu xuất từ Chrome, Edge.");
        let mut open = None;
        if !recent.is_empty() {
            ui.small("File gần đây trong Downloads, Documents và Desktop");
            for p in recent {
                let name = p.file_name().unwrap_or_default().to_string_lossy();
                let b = Button::new(name).truncate().min_size(Vec2::new(ui.available_width(), 30.0));
                if ui.add(b).on_hover_text(p.display().to_string()).clicked() {
                    open = Some(p.clone());
                }
            }
        }
        let r = text_field(ui, "Hoặc dán đường dẫn file", &mut self.form.path);
        let typed = self.form.path.trim().trim_matches('"').to_owned();
        self.error_line(ui);
        let mut cancel = false;
        let submit = enter(ui, &r);
        ui.horizontal(|ui| {
            if (primary(ui, !typed.is_empty(), "Mở file") || submit) && !typed.is_empty() {
                open = Some(PathBuf::from(&typed));
            }
            cancel = ui.button("Hủy").clicked();
        });
        if cancel {
            return Picked::Cancel;
        }
        let Some(path) = open else { return Picked::Nothing };
        match sheet::read(&path) {
            Ok(tables) => {
                self.error = None;
                Picked::File(Box::new(SheetImport::new(path, tables)))
            }
            Err(e) => {
                self.error = Some(e);
                Picked::Nothing
            }
        }
    }

    fn sheet(&mut self, ui: &mut Ui, s: &mut SheetImport) -> bool {
        ui.heading("Nhập từ Excel");
        ui.small(s.path.display().to_string());
        // The buttons stay outside the scrolling part.
        let odd = s.plan.converted_passwords(&s.tables[s.table]);
        let room = ui.available_height() - if odd > 0 { 130.0 } else { 80.0 };
        ScrollArea::vertical().max_height(room).show(ui, |ui| s.options(ui));
        let has_password = s.plan.columns[2].is_some();
        if odd > 0 {
            ui.label(
                RichText::new(format!(
                    "{odd} mật khẩu đang được Excel lưu dạng số hoặc ngày, nên số 0 ở đầu có thể đã mất. \
                     Hãy kiểm tra lại các mục này sau khi nhập."
                ))
                .color(danger(ui)),
            );
        }
        self.error_line(ui);
        let mut keep = true;
        ui.horizontal(|ui| {
            let ok = !self.busy && has_password && !s.entries.is_empty();
            let label = if self.busy { "Đang nhập…".into() } else { format!("Nhập {} mục", s.entries.len()) };
            if primary(ui, ok, &label) {
                self.run(Tag::AddAll, Request::AddAll { entries: s.entries.clone() });
            }
            keep = !ui.add_enabled(!self.busy, Button::new("Hủy")).clicked();
        });
        keep
    }

    fn change_password(&mut self, ui: &mut Ui) -> bool {
        ui.heading("Đổi mật khẩu chính");
        let show = self.form.show;
        let r = secret_field(ui, "Mật khẩu chính hiện tại", &mut self.form.old, show);
        if std::mem::take(&mut self.form.focus) {
            r.request_focus();
        }
        secret_field(ui, "Mật khẩu chính mới", &mut self.form.new, show);
        secret_field(ui, "Nhập lại mật khẩu mới", &mut self.form.again, show);
        ui.checkbox(&mut self.form.show, "Hiện mật khẩu");
        text_field(ui, "Cụm từ nhận diện", &mut self.form.phrase);
        let f = &self.form;
        let hint = if f.new.0.chars().count() < MIN_MASTER_LEN {
            Some(format!("Mật khẩu mới cần ít nhất {MIN_MASTER_LEN} ký tự."))
        } else if f.new.0 != f.again.0 {
            Some("Hai lần nhập mật khẩu mới chưa khớp.".into())
        } else if f.phrase.trim().is_empty() {
            Some("Cần có cụm từ nhận diện.".into())
        } else {
            None
        };
        ui.small(hint.as_deref().unwrap_or("Các bản sao lưu cũ vẫn mở bằng mật khẩu cũ."));
        self.error_line(ui);
        let mut keep = true;
        ui.horizontal(|ui| {
            let ok = !self.busy && hint.is_none() && !self.form.old.0.is_empty();
            if primary(ui, ok, if self.busy { "Đang đổi…" } else { "Đổi mật khẩu" }) {
                let (old, new) = (self.form.old.clone(), self.form.new.clone());
                let phrase = self.form.phrase.trim().to_owned();
                self.run(Tag::ChangePassword, Request::ChangePassword { old, new, phrase });
            }
            keep = !ui.add_enabled(!self.busy, Button::new("Hủy")).clicked();
        });
        keep
    }

    fn restore(&mut self, ui: &mut Ui) -> bool {
        ui.heading("Khôi phục từ bản sao lưu");
        ui.label(if self.screen == Screen::Main {
            "Các mục trong bản sao được gộp vào két này. Mục trùng thì giữ bản mới hơn."
        } else {
            "Bản sao trở thành một két riêng, dùng mật khẩu chính của bản sao. Các két đang có được giữ nguyên."
        });
        if self.screen != Screen::Main {
            let hint = self.next_name();
            name_field(ui, &mut self.form.name, &hint);
        }
        text_field(ui, "Đường dẫn file .fybr", &mut self.form.path);
        secret_field(ui, "Mật khẩu chính của bản sao", &mut self.form.old, self.form.show);
        ui.checkbox(&mut self.form.show, "Hiện mật khẩu");
        self.error_line(ui);
        let mut keep = true;
        ui.horizontal(|ui| {
            let ok = !self.busy && !self.form.path.trim().is_empty() && !self.form.old.0.is_empty();
            if primary(ui, ok, if self.busy { "Đang mở…" } else { "Khôi phục" }) {
                // Explorer's "Copy as path" adds the quotes.
                let path = PathBuf::from(self.form.path.trim().trim_matches('"'));
                match sys::read_backup(&path) {
                    Ok(b) => {
                        let password = self.form.old.clone();
                        let name = self.form.name.clone();
                        self.run(Tag::Import, Request::Import { name, file_hex: to_hex(&b), password });
                    }
                    Err(e) => self.error = Some(format!("Không đọc được file: {e}")),
                }
            }
            keep = !ui.add_enabled(!self.busy, Button::new("Hủy")).clicked();
        });
        keep
    }
}

fn recent_sheets() -> Vec<PathBuf> {
    // Tests must not depend on, or show, the files of whoever runs them.
    if cfg!(test) {
        return Vec::new();
    }
    sys::recent_files(&sheet::EXTENSIONS, 5)
}

enum Picked {
    File(Box<SheetImport>),
    Nothing,
    Cancel,
}

/// Stays until dismissed: the plain-text file is now the weakest spot.
fn sheet_done(ui: &mut Ui, added: usize, skipped: usize, path: &std::path::Path) -> bool {
    ui.heading(format!("Đã nhập {added} mục"));
    if skipped > 0 {
        ui.label(format!("Bỏ qua {skipped} mục đã có y hệt trong két."));
    }
    ui.label(
        RichText::new("File gốc vẫn chứa mật khẩu không mã hóa, app nào cũng đọc được.").color(danger(ui)),
    );
    ui.label("Hãy kiểm tra vài mục trong két, rồi xóa hẳn file này bằng Shift+Delete, cả bản trên OneDrive hay email nếu có:");
    ui.add(egui::Label::new(RichText::new(path.display().to_string()).monospace()).wrap());
    !primary(ui, true, "Đã hiểu")
}

/// One entry of the list. Returns whether it was clicked.
fn row(ui: &mut Ui, e: &EntryMeta, selected: bool) -> bool {
    let (rect, r) = ui.allocate_exact_size(Vec2::new(ui.available_width(), 46.0), Sense::click());
    if !ui.is_rect_visible(rect) {
        return false;
    }
    r.widget_info(|| egui::WidgetInfo::selected(egui::Role::Button, true, selected, &e.title));
    let v = ui.visuals();
    let fill = if selected {
        v.selection.bg_fill
    } else if r.hovered() || r.has_focus() {
        v.widgets.hovered.weak_bg_fill
    } else {
        Color32::TRANSPARENT
    };
    ui.painter().rect_filled(rect, 6.0, fill);
    let (strong, weak) = (v.strong_text_color(), if selected { v.text_color() } else { v.weak_text_color() });
    let painter = ui.painter().with_clip_rect(rect.shrink2(Vec2::new(10.0, 0.0)).intersect(ui.clip_rect()));
    let x = rect.left() + 10.0;
    let sub = if e.username.is_empty() { &e.url } else { &e.username };
    let body = TextStyle::Body.resolve(ui.style());
    if sub.is_empty() {
        painter.text(egui::pos2(x, rect.center().y), egui::Align2::LEFT_CENTER, &e.title, body, strong);
    } else {
        let small = TextStyle::Small.resolve(ui.style());
        painter.text(egui::pos2(x, rect.center().y), egui::Align2::LEFT_BOTTOM, &e.title, body, strong);
        painter.text(egui::pos2(x, rect.center().y + 1.0), egui::Align2::LEFT_TOP, sub, small, weak);
    }
    r.clicked()
}

impl eframe::App for App {
    fn logic(&mut self, ctx: &egui::Context, _: &mut eframe::Frame) {
        while let Some((tag, res)) = self.client.poll() {
            self.reply(ctx, tag, res);
        }
        if self.notice.as_ref().is_some_and(|n| n.until <= Instant::now()) {
            self.notice = None;
        }
        while let Some(ask) = self.fills.as_ref().and_then(|rx| rx.try_recv().ok()) {
            if matches!(self.screen, Screen::Create | Screen::Dead) {
                ask.answer(FillReply::Refused);
            } else {
                self.ask = Some(ask);
                self.ask_search.clear();
            }
            ctx.send_viewport_cmd(egui::ViewportCommand::Minimized(false));
            ctx.send_viewport_cmd(egui::ViewportCommand::Focus);
        }
        while let Some(program) = self.strays.as_ref().and_then(|rx| rx.try_recv().ok()) {
            // One line per program every ten minutes is enough.
            let fresh = self.reported.get(&program).is_none_or(|t| t.elapsed() >= Duration::from_secs(600));
            if fresh {
                if self.reported.len() > 100 {
                    self.reported.clear();
                }
                self.reported.insert(program.clone(), Instant::now());
                self.client.ask(Tag::Report, Request::Report(Report::StrayFill { program }));
            }
        }
        if self.ask.as_ref().is_some_and(Ask::gone) {
            self.ask = None;
        }
        if matches!(self.screen, Screen::Main | Screen::Unlock) {
            // Notices the vault locking itself and new alerts, and tells it
            // about activity that causes no request, such as typing a long note.
            if self.last_poll.elapsed() >= POLL {
                self.last_poll = Instant::now();
                if std::mem::take(&mut self.active) && self.screen == Screen::Main {
                    self.client.ask(Tag::Touch, Request::Touch);
                }
                self.client.ask(Tag::Status, Request::Status);
            }
            ctx.request_repaint_after(POLL);
        }
    }

    fn ui(&mut self, ui: &mut Ui, _: &mut eframe::Frame) {
        let ctx = ui.ctx().clone();
        self.active |= ctx.input(|i| !i.events.is_empty());
        if ctx.input(|i| i.key_pressed(Key::F8)) {
            self.client.ask(Tag::Capture, Request::AllowCapture(!self.allow_capture));
        }
        if ctx.input(|i| i.viewport().close_requested()) && !self.quitting && self.dirty() {
            ctx.send_viewport_cmd(egui::ViewportCommand::CancelClose);
            self.dialog = Some(Dialog::Discard(Next::Close));
        }
        if self.screen == Screen::Main {
            self.main_screen(ui);
        } else {
            let frame = Frame::new().fill(ui.visuals().panel_fill);
            CentralPanel::default().frame(frame).show(ui, |ui| match self.screen {
                Screen::Create => self.create_screen(ui),
                Screen::Unlock => self.unlock_screen(ui),
                Screen::Dead => Self::column(ui, 0.3, |ui| {
                    ui.heading("Mất kết nối với két");
                    ui.label("Két đã được khóa. Hãy đóng cửa sổ này rồi mở lại FyberPass.");
                }),
                _ => {}
            });
        }
        // The prompt goes first; an open dialog waits behind it, untouched.
        if self.screen == Screen::Main && self.ask.is_some() {
            self.fill_prompt(&ctx);
        } else {
            self.dialogs(&ctx);
        }
    }

    /// Ctrl+C and Ctrl+X in text fields go through our own clipboard code too,
    /// so that nothing copied here reaches the history or stays behind.
    fn output_hook(&mut self, _: &egui::Context, out: &mut egui::FullOutput) {
        let mut text = None;
        out.platform_output.commands.retain_mut(|c| match c {
            egui::OutputCommand::CopyText(t) => {
                text = Some(Secret(std::mem::take(t)));
                false
            }
            _ => true,
        });
        if let Some(t) = text {
            self.copy("văn bản", &t.0);
        }
    }

    fn on_exit(&mut self, _: Option<&eframe::glow::Context>) {
        sys::clear_clipboard();
    }
}

#[cfg(test)]
#[path = "app_tests.rs"]
mod tests;
