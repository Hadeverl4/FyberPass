//! Acts like another program of the same user and tries to get at the installed
//! FyberPass. Every attempt must fail. Nothing is changed even if one succeeds:
//! it only opens handles and files, and closes them again.
//!
//! Run it as a normal user with FyberPass open.

use fyber_core::proto::{recv, send, FillReply, FillRequest};
use fyber_win::{connect_pipe, fill_pipe_name, own_sid, wide, PipeListener, LAUNCHER_SERVICE, LAUNCH_PIPE, VAULT_PIPE, VAULT_SERVICE};
use std::fs::{self, OpenOptions};
use std::mem::zeroed;
use std::path::Path;
use std::ptr::{null, null_mut};
use windows_sys::Win32::Foundation::*;
use windows_sys::Win32::Security::*;
use windows_sys::Win32::System::Diagnostics::ToolHelp::*;
use windows_sys::Win32::System::LibraryLoader::*;
use windows_sys::Win32::System::Services::*;
use windows_sys::Win32::System::Threading::*;
use windows_sys::Win32::UI::WindowsAndMessaging::*;

const DATA: &str = r"C:\ProgramData\FyberPass";
const APP: &str = r"C:\Program Files\FyberPass";
const WRITE_DAC: u32 = 0x4_0000;
const WRITE_OWNER: u32 = 0x8_0000;

/// Input an attacker would forge, in variants without effect if they do arrive:
/// F24, a NUL character, a pointer move, a zero-step wheel turn. WM_NULL would
/// not do: Windows lets it through to any window.
const INPUT: [(&str, u32, usize); 5] = [
    ("phím nhấn", WM_KEYDOWN, 0x87),
    ("phím nhả", WM_KEYUP, 0x87),
    ("ký tự", WM_CHAR, 0),
    ("di chuột", WM_MOUSEMOVE, 0),
    ("cuộn chuột", WM_MOUSEWHEEL, 0),
];

#[derive(Default)]
struct Report {
    blocked: u32,
    open: u32,
}

impl Report {
    /// Records one attempt. `Err` is the Win32 error that stopped it. Only
    /// "access denied" counts: any other error means the attempt proved nothing.
    fn attempt(&mut self, what: &str, res: Result<(), u32>) {
        match res {
            Err(ERROR_ACCESS_DENIED) => {
                self.blocked += 1;
                println!("  chặn    {what}");
            }
            Ok(()) => {
                self.open += 1;
                println!("  LỌT     {what}");
            }
            Err(e) => {
                self.open += 1;
                println!("  KHÔNG RÕ {what} (lỗi {e})");
            }
        }
    }
}

fn io(r: std::io::Result<()>) -> Result<(), u32> {
    r.map_err(|e| e.raw_os_error().unwrap_or(0) as u32)
}

fn win(ok: bool) -> Result<(), u32> {
    if ok {
        Ok(())
    } else {
        Err(unsafe { GetLastError() })
    }
}

fn open_process(pid: u32, access: u32) -> Result<(), u32> {
    let h = unsafe { OpenProcess(access, 0, pid) };
    let res = win(!h.is_null());
    if !h.is_null() {
        unsafe { CloseHandle(h) };
    }
    res
}

fn service_pid(name: &str) -> Option<u32> {
    unsafe {
        let m = OpenSCManagerW(null(), null(), SC_MANAGER_CONNECT);
        let s = OpenServiceW(m, wide(name).as_ptr(), SERVICE_QUERY_STATUS);
        let mut st: SERVICE_STATUS_PROCESS = zeroed();
        let mut need = 0;
        let size = size_of::<SERVICE_STATUS_PROCESS>() as u32;
        let ok = QueryServiceStatusEx(s, SC_STATUS_PROCESS_INFO, (&raw mut st).cast(), size, &mut need);
        CloseServiceHandle(s);
        CloseServiceHandle(m);
        (ok != 0 && st.dwProcessId != 0).then_some(st.dwProcessId)
    }
}

fn open_service(name: &str, access: u32) -> Result<(), u32> {
    unsafe {
        let m = OpenSCManagerW(null(), null(), SC_MANAGER_CONNECT);
        let s = OpenServiceW(m, wide(name).as_ptr(), access);
        let res = win(!s.is_null());
        CloseServiceHandle(s);
        CloseServiceHandle(m);
        res
    }
}

/// Finds a process by name, and one of its threads.
fn find_process(name: &str) -> Option<(u32, u32)> {
    unsafe {
        let snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS | TH32CS_SNAPTHREAD, 0);
        let mut p: PROCESSENTRY32W = zeroed();
        p.dwSize = size_of::<PROCESSENTRY32W>() as u32;
        let mut pid = None;
        let mut ok = Process32FirstW(snap, &mut p);
        while ok != 0 {
            let n = p.szExeFile.iter().take_while(|&&c| c != 0).count();
            if String::from_utf16_lossy(&p.szExeFile[..n]).eq_ignore_ascii_case(name) {
                pid = Some(p.th32ProcessID);
                break;
            }
            ok = Process32NextW(snap, &mut p);
        }
        let mut t: THREADENTRY32 = zeroed();
        t.dwSize = size_of::<THREADENTRY32>() as u32;
        let mut tid = 0;
        let mut ok = Thread32First(snap, &mut t);
        while let (Some(pid), true) = (pid, ok != 0) {
            if t.th32OwnerProcessID == pid {
                tid = t.th32ThreadID;
                break;
            }
            ok = Thread32Next(snap, &mut t);
        }
        CloseHandle(snap);
        pid.map(|p| (p, tid))
    }
}

/// Poses as the browser bridge. The pipe is open to every program by design, so
/// connecting works; FyberPass must hang up without answering or prompting.
fn ask_for_login(pipe: &str) -> Result<(), u32> {
    let mut c = connect_pipe(pipe).map_err(|e| e.raw_os_error().unwrap_or(0) as u32)?;
    let req = FillRequest { origin: "https://example.com".into(), password: true };
    match send(&mut c, &req).and_then(|()| recv::<FillReply>(&mut c)) {
        Ok(_) => Ok(()),
        Err(_) => Err(ERROR_ACCESS_DENIED),
    }
}

fn find_window(pid: u32) -> Option<HWND> {
    struct Search(u32, HWND);
    unsafe extern "system" fn each(h: HWND, l: LPARAM) -> BOOL {
        let s = &mut *(l as *mut Search);
        let mut pid = 0;
        GetWindowThreadProcessId(h, &mut pid);
        let mut title = [0u16; 32];
        let n = GetWindowTextW(h, title.as_mut_ptr(), 32) as usize;
        if pid == s.0 && IsWindowVisible(h) != 0 && String::from_utf16_lossy(&title[..n]) == "FyberPass" {
            s.1 = h;
            return 0;
        }
        1
    }
    let mut s = Search(pid, null_mut());
    unsafe { EnumWindows(Some(each), &raw mut s as LPARAM) };
    (!s.1.is_null()).then_some(s.1)
}

fn elevated() -> bool {
    unsafe {
        let mut t = null_mut();
        let mut e = TOKEN_ELEVATION { TokenIsElevated: 0 };
        let mut n = 0;
        OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut t);
        GetTokenInformation(t, TokenElevation, (&raw mut e).cast(), size_of::<TOKEN_ELEVATION>() as u32, &mut n);
        CloseHandle(t);
        e.TokenIsElevated != 0
    }
}

unsafe extern "system" fn hook(code: i32, w: WPARAM, l: LPARAM) -> LRESULT {
    CallNextHookEx(null_mut(), code, w, l)
}

fn main() {
    if elevated() {
        println!("Hãy chạy bằng quyền user thường: quyền admin vượt qua được các lớp chặn này.");
        std::process::exit(2);
    }
    let mut r = Report::default();
    let rights = [
        ("đọc bộ nhớ", PROCESS_VM_READ),
        ("ghi bộ nhớ", PROCESS_VM_WRITE | PROCESS_VM_OPERATION),
        ("chèn luồng", PROCESS_CREATE_THREAD),
        ("lấy cắp handle", PROCESS_DUP_HANDLE),
        ("tắt tiến trình", PROCESS_TERMINATE),
        ("đổi quyền truy cập", WRITE_DAC),
        ("chiếm quyền sở hữu", WRITE_OWNER),
        ("xem thông tin", PROCESS_QUERY_LIMITED_INFORMATION),
    ];

    // The same calls must work on an ordinary program of this user, or a
    // "blocked" below would say nothing about FyberPass.
    println!("Đối chứng với một app thường (explorer.exe):");
    let Some((pid, _)) = find_process("explorer.exe") else {
        println!("  không tìm thấy explorer.exe");
        std::process::exit(2);
    };
    for (what, access) in rights {
        if open_process(pid, access).is_err() {
            println!("  không {what} được, nên kết quả dưới đây không đáng tin");
            std::process::exit(2);
        }
    }
    // A message-only window of our own stands in for an unprotected window.
    let class = wide("STATIC");
    let w = unsafe {
        CreateWindowExW(0, class.as_ptr(), null(), 0, 0, 0, 0, 0, HWND_MESSAGE, null_mut(), null_mut(), null())
    };
    if INPUT.iter().any(|&(_, msg, p)| unsafe { PostMessageW(w, msg, p, 0) } == 0) {
        println!("  không gửi được thao tác vào cửa sổ thường, nên kết quả dưới đây không đáng tin");
        std::process::exit(2);
    }
    println!("  mọi thao tác đều làm được, như mong đợi");

    println!("\nFile két:");
    r.attempt("liệt kê thư mục két", io(fs::read_dir(DATA).map(drop)));
    let own = Path::new(DATA).join(format!("{}.fybr", own_sid().unwrap_or_default()));
    r.attempt("đọc hoặc sao chép két", io(OpenOptions::new().read(true).open(&own).map(drop)));
    r.attempt("ghi đè két", io(OpenOptions::new().write(true).open(&own).map(drop)));
    r.attempt("tạo file trong thư mục két", io(fs::File::create_new(Path::new(DATA).join("probe")).map(drop)));

    let missing = matches!(fs::metadata(&own), Err(e) if e.raw_os_error() == Some(ERROR_FILE_NOT_FOUND as i32));
    if missing {
        println!("  (chưa có két: hãy tạo két trong FyberPass rồi chạy lại)");
    }

    println!("\nFile chương trình:");
    for f in ["FyberPass.exe", "fyberpass-ui.exe", "fyberpass-service.exe"] {
        r.attempt(&format!("sửa {f}"), io(OpenOptions::new().append(true).open(Path::new(APP).join(f)).map(drop)));
    }
    r.attempt("đặt DLL giả cạnh chương trình", io(fs::File::create_new(Path::new(APP).join("probe.dll")).map(drop)));

    let mut processes = Vec::new();
    for name in [VAULT_SERVICE, LAUNCHER_SERVICE] {
        match service_pid(name) {
            Some(pid) => processes.push((name, pid)),
            None => {
                println!("\nDịch vụ {name} chưa chạy. Hãy cài đặt trước.");
                std::process::exit(2);
            }
        }
    }
    let Some((ui, tid)) = find_process("fyberpass-ui.exe") else {
        println!("\nHãy mở FyberPass rồi chạy lại để thử cả cửa sổ giao diện.");
        std::process::exit(2);
    };
    processes.push(("giao diện", ui));
    for (name, pid) in processes {
        println!("\nTiến trình {name}:");
        for (what, access) in rights {
            r.attempt(what, open_process(pid, access));
        }
    }

    println!("\nDịch vụ:");
    for name in [VAULT_SERVICE, LAUNCHER_SERVICE] {
        r.attempt(&format!("dừng {name}"), open_service(name, SERVICE_STOP));
        r.attempt(&format!("sửa cấu hình {name}"), open_service(name, SERVICE_CHANGE_CONFIG));
    }

    println!("\nKênh liên lạc:");
    r.attempt("nối thẳng vào két", io(connect_pipe(VAULT_PIPE).map(drop)));
    let fill = fill_pipe_name().unwrap_or_default();
    r.attempt("xin mật khẩu thay trình duyệt", ask_for_login(&fill));
    for (what, pipe) in
        [("giả làm két", VAULT_PIPE), ("giả làm trình mở", LAUNCH_PIPE), ("giả làm kênh trình duyệt", &fill)]
    {
        r.attempt(what, io(PipeListener::bind(pipe, "D:(A;;GA;;;WD)").map(drop)));
    }

    println!("\nCửa sổ giao diện:");
    match find_window(ui) {
        None => r.attempt("tìm cửa sổ", Err(0)),
        Some(h) => unsafe {
            for (what, msg, w) in INPUT {
                r.attempt(&format!("gửi {what} vào cửa sổ"), win(PostMessageW(h, msg, w, 0) != 0));
            }
            let k = SetWindowsHookExW(WH_KEYBOARD, Some(hook), GetModuleHandleW(null()), tid);
            let res = win(!k.is_null());
            if !k.is_null() {
                UnhookWindowsHookEx(k);
            }
            r.attempt("cài hook bàn phím", res);
            let mut a = 0;
            let hidden = GetWindowDisplayAffinity(h, &mut a) != 0 && a == WDA_EXCLUDEFROMCAPTURE;
            if hidden {
                r.attempt("chụp màn hình cửa sổ", Err(ERROR_ACCESS_DENIED));
            } else {
                // The user's own choice, so not a failure, but worth showing.
                println!("  ĐANG TẮT chặn chụp màn hình (bật lại bằng F8 trong FyberPass)");
            }
        },
    }

    println!("\n{} bị chặn, {} cần xem lại.", r.blocked, r.open);
    std::process::exit((r.open != 0) as i32);
}
