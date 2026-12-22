//! What the Start menu shortcut runs. It only asks the launcher service to open
//! the UI, and neither sees nor holds anything secret.
#![windows_subsystem = "windows"]

use fyber_win::{connect_pipe, message_box, LAUNCH_PIPE};
use std::io::{self, Read};
use windows_sys::Win32::Foundation::ERROR_FILE_NOT_FOUND;
use windows_sys::Win32::UI::WindowsAndMessaging::{AllowSetForegroundWindow, ASFW_ANY};

fn launch() -> io::Result<()> {
    // Lets the new window come to the front; only we hold that right now.
    unsafe { AllowSetForegroundWindow(ASFW_ANY) };
    let mut code = [0u8; 4];
    connect_pipe(LAUNCH_PIPE)?.read_exact(&mut code)?;
    match u32::from_le_bytes(code) {
        0 => Ok(()),
        e => Err(io::Error::from_raw_os_error(e as i32)),
    }
}

fn main() {
    if let Err(e) = launch() {
        message_box(&if e.raw_os_error() == Some(ERROR_FILE_NOT_FOUND as i32) {
            "Dịch vụ FyberPass chưa chạy. Hãy khởi động lại máy hoặc cài lại FyberPass.".to_owned()
        } else {
            format!("Không mở được FyberPass.\n\n{e}")
        });
        std::process::exit(1);
    }
}
