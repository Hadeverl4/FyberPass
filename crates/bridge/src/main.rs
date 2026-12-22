//! Native messaging host: the browser starts it when the extension asks for a
//! login. It passes one question to FyberPass and one answer back, and decides
//! nothing itself.
//!
//! Both sides happen to use the same framing: a u32 length, then JSON.

use fyber_core::proto::{recv, send, FillReply, FillRequest};
use fyber_win::{connect_pipe, fill_pipe_name, LAUNCH_PIPE};
use serde::{Deserialize, Serialize};
use std::fs::File;
use std::io::{self, Read, Write};
use std::time::{Duration, Instant};
use windows_sys::Win32::Foundation::ERROR_FILE_NOT_FOUND;
use windows_sys::Win32::UI::WindowsAndMessaging::{AllowSetForegroundWindow, ASFW_ANY};
use zeroize::{Zeroize, ZeroizeOnDrop};

#[derive(Deserialize)]
struct FromExtension {
    origin: String,
    password: bool,
}

/// `error` is one of the codes the extension knows how to explain.
#[derive(Serialize, Zeroize, ZeroizeOnDrop)]
struct ToExtension {
    ok: bool,
    username: String,
    password: String,
    error: String,
}

fn failed(error: &str) -> ToExtension {
    ToExtension { ok: false, username: String::new(), password: String::new(), error: error.to_owned() }
}

/// Connects to the open FyberPass window, opening it first if needed.
fn connect() -> io::Result<File> {
    let name = fill_pipe_name()?;
    // The browser is in front right now; let FyberPass come forward.
    unsafe { AllowSetForegroundWindow(ASFW_ANY) };
    let missing = |e: &io::Error| e.raw_os_error() == Some(ERROR_FILE_NOT_FOUND as i32);
    match connect_pipe(&name) {
        Err(e) if missing(&e) => {}
        other => return other,
    }
    let mut code = [0u8; 4];
    connect_pipe(LAUNCH_PIPE)?.read_exact(&mut code)?;
    let start = Instant::now();
    loop {
        match connect_pipe(&name) {
            Err(e) if missing(&e) && start.elapsed() < Duration::from_secs(10) => {
                std::thread::sleep(Duration::from_millis(100));
            }
            other => return other,
        }
    }
}

fn ask(q: FromExtension) -> ToExtension {
    let Ok(mut pipe) = connect() else { return failed("unavailable") };
    let req = FillRequest { origin: q.origin, password: q.password };
    match send(&mut pipe, &req).and_then(|()| recv(&mut pipe)) {
        Ok(FillReply::Login { mut username, mut password }) => ToExtension {
            ok: true,
            username: std::mem::take(&mut username.0),
            password: std::mem::take(&mut password.0),
            error: String::new(),
        },
        Ok(FillReply::Refused) => failed("refused"),
        Err(_) => failed("unavailable"),
    }
}

fn main() {
    let _ = fyber_win::harden(false);
    let (mut input, mut output) = (io::stdin().lock(), io::stdout().lock());
    if let Ok(q) = recv::<FromExtension>(&mut input) {
        let _ = send(&mut output, &ask(q)).and_then(|()| output.flush());
    }
}
