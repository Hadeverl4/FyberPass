//! Reads passwords out of an Excel or CSV file.
//!
//! This runs in the UI, never in the vault service: spreadsheets are a complex
//! format from an untrusted source, and the parser must stay away from the keys.

use calamine::{Data, Reader, Xlsx, XlsxError};
use fyber_core::model::Entry;
use std::io::Cursor;
use std::path::Path;
use unicode_normalization::{char::is_combining_mark, UnicodeNormalization};
use zeroize::Zeroize;

const MAX_FILE: u64 = 10 * 1024 * 1024;
const MAX_ROWS: usize = 10_000;

pub const EXTENSIONS: [&str; 3] = ["xlsx", "xlsm", "csv"];

/// The parts of an entry, in the order used by `Columns`.
pub const FIELDS: [&str; 5] = ["Tên", "Tài khoản", "Mật khẩu", "Trang web", "Ghi chú"];
const PASSWORD: usize = 2;

/// Which column feeds each of `FIELDS`.
pub type Columns = [Option<usize>; FIELDS.len()];

#[derive(Clone, Default)]
pub struct Cell {
    pub text: String,
    /// Stored as a number or date, so Excel may have altered what was typed.
    converted: bool,
}

impl Drop for Cell {
    fn drop(&mut self) {
        self.text.zeroize();
    }
}

pub struct Table {
    pub name: String,
    pub rows: Vec<Vec<Cell>>,
}

/// Reads every non-empty sheet. Errors are ready to show to the user.
pub fn read(path: &Path) -> Result<Vec<Table>, String> {
    let ext = path.extension().and_then(|e| e.to_str()).unwrap_or_default().to_lowercase();
    if !EXTENSIONS.contains(&ext.as_str()) {
        return Err("Chỉ đọc được file .xlsx, .xlsm và .csv. Với file .xls, hãy mở bằng Excel rồi lưu thành .xlsx.".into());
    }
    let io = |e: std::io::Error| format!("Không đọc được file: {e}");
    if std::fs::metadata(path).map_err(io)?.len() > MAX_FILE {
        return Err("File lớn hơn 10 MB. Hãy tách thành nhiều file nhỏ hơn.".into());
    }
    let mut bytes = std::fs::read(path).map_err(io)?;
    let tables = if ext == "csv" { csv(&bytes) } else { excel(&bytes) };
    bytes.zeroize();
    let mut tables = tables?;
    tables.retain(|t| !t.rows.is_empty());
    if tables.is_empty() {
        return Err("File không có dữ liệu.".into());
    }
    if tables.iter().any(|t| t.rows.len() > MAX_ROWS) {
        return Err(format!("Một trang tính có hơn {MAX_ROWS} hàng. Hãy tách nhỏ ra."));
    }
    Ok(tables)
}

fn excel(bytes: &[u8]) -> Result<Vec<Table>, String> {
    let mut book = Xlsx::new(Cursor::new(bytes)).map_err(|e| match e {
        XlsxError::Password => "File Excel này đặt mật khẩu mở. Hãy bỏ mật khẩu trong Excel rồi thử lại.".to_owned(),
        _ => "File bị hỏng hoặc không phải file Excel.".to_owned(),
    })?;
    let mut tables = Vec::new();
    for name in book.sheet_names().to_vec() {
        // Chart sheets and the like have no cells.
        let Ok(range) = book.worksheet_range(&name) else { continue };
        let rows = range.rows().map(|r| r.iter().map(cell).collect::<Vec<_>>());
        tables.push(Table { name, rows: rows.filter(|r| !blank(r)).collect() });
    }
    Ok(tables)
}

fn cell(d: &Data) -> Cell {
    match d {
        Data::Empty | Data::Error(_) => Cell::default(),
        Data::String(s) => Cell { text: s.clone(), converted: false },
        other => Cell { text: other.to_string(), converted: true },
    }
}

fn csv(bytes: &[u8]) -> Result<Vec<Table>, String> {
    let text = std::str::from_utf8(bytes)
        .map_err(|_| "File CSV không ở dạng UTF-8. Trong Excel, hãy lưu thành “CSV UTF-8” hoặc .xlsx.")?
        .trim_start_matches('\u{feff}');
    // Excel uses ';' where ',' is the decimal separator, as in Vietnam.
    let first = text.lines().next().unwrap_or_default();
    let delimiter =
        (*b"\t;,").into_iter().max_by_key(|&d| first.bytes().filter(|&b| b == d).count());
    let mut reader = csv::ReaderBuilder::new()
        .has_headers(false)
        .flexible(true)
        .delimiter(delimiter.unwrap_or(b','))
        .from_reader(text.as_bytes());
    let mut rows = Vec::new();
    for r in reader.records() {
        let r = r.map_err(|_| "File CSV bị hỏng.")?;
        let row: Vec<Cell> = r.iter().map(|s| Cell { text: s.to_owned(), converted: false }).collect();
        if !blank(&row) {
            rows.push(row);
        }
    }
    Ok(vec![Table { name: "CSV".into(), rows }])
}

fn blank(row: &[Cell]) -> bool {
    row.iter().all(|c| c.text.trim().is_empty())
}

/// Lower case, without diacritics, spaces or punctuation: "Mật khẩu:" -> "matkhau".
fn plain(s: &str) -> String {
    s.nfd()
        .filter(|&c| !is_combining_mark(c))
        .flat_map(char::to_lowercase)
        .map(|c| if c == 'đ' { 'd' } else { c })
        .filter(|c| c.is_alphanumeric())
        .collect()
}

/// Which field a heading names. Exact names first, then telling fragments.
fn field_of(heading: &str, exact: bool) -> Option<usize> {
    const EXACT: [&[&str]; FIELDS.len()] = [
        &["ten", "tieude", "tenmuc", "muc", "dichvu", "ungdung", "title", "name", "service", "app", "item"],
        &["taikhoan", "tentaikhoan", "tendangnhap", "tk", "username", "user", "login", "account", "email", "mail"],
        &["matkhau", "mk", "password", "pass", "pwd", "pw"],
        &["trangweb", "website", "web", "url", "link", "site", "diachiweb", "duongdan"],
        &["ghichu", "note", "notes", "comment", "comments", "mota"],
    ];
    const PART: [&[&str]; FIELDS.len()] = [
        &["tieude", "dichvu", "ungdung"],
        &["taikhoan", "dangnhap", "username", "email"],
        &["matkhau", "password"],
        &["website", "trangweb", "url"],
        &["ghichu", "note"],
    ];
    let h = plain(heading);
    if exact {
        EXACT.iter().position(|names| names.contains(&h.as_str()))
    } else {
        // Password before account, so "mật khẩu đăng nhập" is a password.
        [PASSWORD, 1, 3, 4, 0].into_iter().find(|&f| PART[f].iter().any(|p| h.contains(p)))
    }
}

fn match_columns(row: &[Cell]) -> Columns {
    let mut cols = Columns::default();
    for exact in [true, false] {
        for (i, c) in row.iter().enumerate() {
            if cols.contains(&Some(i)) {
                continue;
            }
            if let Some(f) = field_of(&c.text, exact).filter(|&f| cols[f].is_none()) {
                cols[f] = Some(i);
            }
        }
    }
    cols
}

/// How one sheet turns into entries. Guessed first, then adjusted by the user.
pub struct Plan {
    /// The row holding the headings, if there is one.
    pub header: Option<usize>,
    pub columns: Columns,
    /// Adds columns that feed no field to the notes instead of dropping them.
    pub keep_rest: bool,
}

impl Plan {
    /// Looks for a heading row near the top; titles and blank lines often
    /// come before it.
    pub fn guess(t: &Table) -> Self {
        for (i, row) in t.rows.iter().take(10).enumerate() {
            let columns = match_columns(row);
            if columns[PASSWORD].is_some() && columns.iter().flatten().count() >= 2 {
                return Self { header: Some(i), columns, keep_rest: true };
            }
        }
        Self { header: None, columns: Columns::default(), keep_rest: true }
    }

    pub fn heading(&self, t: &Table, col: usize) -> String {
        let text = self.header.and_then(|h| t.rows[h].get(col)).map(|c| c.text.trim()).unwrap_or_default();
        if text.is_empty() {
            format!("Cột {}", letters(col))
        } else {
            text.to_owned()
        }
    }

    pub fn entries(&self, t: &Table) -> Vec<Entry> {
        let first = self.header.map_or(0, |h| h + 1);
        t.rows[first..].iter().filter_map(|r| self.entry(t, r)).collect()
    }

    fn entry(&self, t: &Table, row: &[Cell]) -> Option<Entry> {
        let get = |f: usize| self.columns[f].and_then(|c| row.get(c)).map(|c| c.text.as_str()).unwrap_or_default();
        let mut e = Entry::default();
        e.title = get(0).trim().to_owned();
        e.username = get(1).trim().to_owned();
        // Not trimmed: a space can be part of a password.
        e.password = get(PASSWORD).to_owned();
        e.url = get(3).trim().to_owned();
        e.notes = get(4).trim().to_owned();
        if [&e.title, &e.username, &e.password, &e.url, &e.notes].iter().all(|s| s.trim().is_empty()) {
            return None;
        }
        if self.keep_rest {
            for (i, c) in row.iter().enumerate() {
                if !self.columns.contains(&Some(i)) && !c.text.trim().is_empty() {
                    if !e.notes.is_empty() {
                        e.notes.push('\n');
                    }
                    e.notes += &format!("{}: {}", self.heading(t, i), c.text.trim());
                }
            }
        }
        if e.title.is_empty() {
            let host = host(&e.url);
            e.title = [host, &e.username].into_iter().find(|s| !s.is_empty()).unwrap_or("Không tên").to_owned();
        }
        Some(e)
    }

    /// Passwords Excel holds as a number or date: a leading zero, or the whole
    /// original text, may already be lost in the file.
    pub fn converted_passwords(&self, t: &Table) -> usize {
        let Some(col) = self.columns[PASSWORD] else { return 0 };
        let first = self.header.map_or(0, |h| h + 1);
        t.rows[first..].iter().filter(|r| r.get(col).is_some_and(|c| c.converted)).count()
    }
}

fn host(url: &str) -> &str {
    let s = url.split_once("://").map_or(url, |(_, r)| r);
    let s = s.split(['/', '?', '#']).next().unwrap_or_default();
    s.strip_prefix("www.").unwrap_or(s)
}

/// Column number to Excel's letters: 0 -> A, 26 -> AA.
fn letters(mut n: usize) -> String {
    let mut s = String::new();
    loop {
        s.insert(0, (b'A' + (n % 26) as u8) as char);
        if n < 26 {
            return s;
        }
        n = n / 26 - 1;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rust_xlsxwriter::Workbook;

    fn file(name: &str, bytes: &[u8]) -> std::path::PathBuf {
        let p = std::env::temp_dir().join(format!("fyber-sheet-{}-{name}", std::process::id()));
        std::fs::write(&p, bytes).unwrap();
        p
    }

    fn load(name: &str, bytes: &[u8]) -> Result<Vec<Table>, String> {
        let p = file(name, bytes);
        let r = read(&p);
        std::fs::remove_file(p).unwrap();
        r
    }

    #[test]
    fn vietnamese_workbook_with_a_title_row_and_extra_columns() {
        let mut b = Workbook::new();
        b.add_worksheet().set_name("Trống").unwrap();
        let s = b.add_worksheet().set_name("Của tôi").unwrap();
        s.write(0, 0, "Danh sách mật khẩu 2026").unwrap();
        for (c, h) in ["STT", "Dịch vụ", "Tên đăng nhập", "Mật khẩu:", "Website", "SĐT"].iter().enumerate() {
            s.write(2, c as u16, *h).unwrap();
        }
        s.write(3, 0, 1).unwrap();
        s.write(3, 1, "Ngân hàng").unwrap();
        s.write(3, 2, "an").unwrap();
        s.write(3, 3, " có cách ").unwrap();
        s.write(3, 5, "0912").unwrap();
        s.write(5, 2, "binh").unwrap();
        s.write(5, 3, 123456).unwrap();
        s.write(5, 4, "https://www.github.com/login").unwrap();
        let t = load("a.xlsx", &b.save_to_buffer().unwrap()).unwrap();
        assert_eq!(t.len(), 1, "the empty sheet is skipped");
        let mut p = Plan::guess(&t[0]);
        assert_eq!(p.columns, [Some(1), Some(2), Some(3), Some(4), None]);
        let e = p.entries(&t[0]);
        assert_eq!(e.len(), 2);
        assert_eq!((e[0].title.as_str(), e[0].password.as_str()), ("Ngân hàng", " có cách "));
        assert_eq!(e[0].notes, "STT: 1\nSĐT: 0912");
        assert_eq!((e[1].title.as_str(), e[1].password.as_str()), ("github.com", "123456"));
        assert_eq!(p.converted_passwords(&t[0]), 1);
        p.keep_rest = false;
        assert_eq!(p.entries(&t[0])[0].notes, "");
    }

    #[test]
    fn chrome_export() {
        let t = load("c.csv", "name,url,username,password,note\r\nX,https://x.vn/,u,\"a,\"\"b\",\r\n".as_bytes()).unwrap();
        let e = Plan::guess(&t[0]).entries(&t[0]);
        assert_eq!((e[0].title.as_str(), e[0].password.as_str(), e[0].url.as_str()), ("X", "a,\"b", "https://x.vn/"));
    }

    #[test]
    fn semicolon_csv_with_bom() {
        let t = load("d.csv", "\u{feff}Tài khoản;Mật khẩu\nan;0123\n\n".as_bytes()).unwrap();
        let e = Plan::guess(&t[0]).entries(&t[0]);
        assert_eq!(e.len(), 1);
        assert_eq!((e[0].title.as_str(), e[0].password.as_str()), ("an", "0123"));
    }

    #[test]
    fn no_headings_means_no_guess() {
        let t = load("e.csv", b"gmail,an,pw1\nbank,an,pw2\n").unwrap();
        let mut p = Plan::guess(&t[0]);
        assert!(p.header.is_none() && p.columns == Columns::default());
        p.columns = [Some(0), Some(1), Some(2), None, None];
        assert_eq!(p.entries(&t[0]).len(), 2);
        assert_eq!(p.heading(&t[0], 27), "Cột AB");
    }

    #[test]
    fn password_headings_win_over_account_words() {
        assert_eq!(field_of("Mật khẩu đăng nhập", false), Some(PASSWORD));
        assert_eq!(field_of("EMAIL", true), Some(1));
    }

    #[test]
    fn bad_files_are_errors() {
        assert!(load("f.xlsx", b"not a zip").is_err());
        assert!(load("g.xls", b"").is_err());
        assert!(load("h.csv", b"").is_err());
        assert!(load("i.csv", &[0xff, 0xfe, 0x41]).is_err());
    }
}
