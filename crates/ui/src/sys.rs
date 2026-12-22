//! Win32 calls only the UI needs: inherited handles, clipboard, Documents.

use fyber_win::{check, wide};
use std::fs::File;
use std::io::{self, Write};
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::path::{Path, PathBuf};
use std::ptr::null_mut;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::Duration;
use windows_sys::core::GUID;
use windows_sys::Win32::Foundation::*;
use windows_sys::Win32::Storage::FileSystem::{GetFileType, FILE_TYPE_PIPE};
use windows_sys::Win32::System::Com::CoTaskMemFree;
use windows_sys::Win32::System::DataExchange::*;
use windows_sys::Win32::System::Memory::{GlobalAlloc, GlobalLock, GlobalUnlock, GMEM_MOVEABLE};
use windows_sys::Win32::System::Ole::CF_UNICODETEXT;
use windows_sys::Win32::System::SystemInformation::GetLocalTime;
use windows_sys::Win32::System::Threading::{WaitForSingleObject, INFINITE};
use windows_sys::Win32::UI::Shell::{FOLDERID_Desktop, FOLDERID_Documents, FOLDERID_Downloads, SHGetKnownFolderPath};
use zeroize::Zeroizing;

pub const CLIPBOARD_SECS: u64 = 20;

/// Unix milliseconds as local date and time, e.g. 19/12/2026 15:04.
pub fn local_time(ms: u64) -> String {
    use windows_sys::Win32::System::Time::{FileTimeToSystemTime, SystemTimeToTzSpecificLocalTime};
    let ft = ms.saturating_mul(10_000).saturating_add(116_444_736_000_000_000);
    let ft = FILETIME { dwLowDateTime: ft as u32, dwHighDateTime: (ft >> 32) as u32 };
    let (mut utc, mut t) = unsafe { (std::mem::zeroed(), std::mem::zeroed::<SYSTEMTIME>()) };
    let ok = unsafe { FileTimeToSystemTime(&ft, &mut utc) != 0 && SystemTimeToTzSpecificLocalTime(std::ptr::null(), &utc, &mut t) != 0 };
    if !ok {
        return String::new();
    }
    format!("{:02}/{:02}/{} {:02}:{:02}", t.wDay, t.wMonth, t.wYear, t.wHour, t.wMinute)
}

#[cfg_attr(feature = "dev", allow(dead_code))]
pub fn inherited_pipe(h: usize) -> Option<File> {
    let h = h as HANDLE;
    (unsafe { GetFileType(h) } == FILE_TYPE_PIPE).then(|| unsafe { File::from_raw_handle(h) })
}

#[cfg_attr(feature = "dev", allow(dead_code))]
pub fn inherited_event(h: usize) -> Option<OwnedHandle> {
    let h = h as HANDLE;
    let state = unsafe { WaitForSingleObject(h, 0) };
    (state == WAIT_TIMEOUT || state == WAIT_OBJECT_0).then(|| unsafe { OwnedHandle::from_raw_handle(h) })
}

/// Blocks until the event is set; `false` if it can no longer be waited on.
pub fn wait(ev: &OwnedHandle) -> bool {
    unsafe { WaitForSingleObject(ev.as_raw_handle(), INFINITE) == WAIT_OBJECT_0 }
}

struct Clipboard;

impl Clipboard {
    fn open() -> io::Result<Self> {
        // Another program may be holding it for a moment.
        for _ in 0..10 {
            if unsafe { OpenClipboard(null_mut()) } != 0 {
                return Ok(Self);
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        Err(io::Error::last_os_error())
    }

    fn put(&self, format: u32, bytes: &[u8]) -> io::Result<()> {
        unsafe {
            let mem = GlobalAlloc(GMEM_MOVEABLE, bytes.len());
            let p = if mem.is_null() { null_mut() } else { GlobalLock(mem) };
            if p.is_null() {
                return Err(io::Error::last_os_error());
            }
            std::ptr::copy_nonoverlapping(bytes.as_ptr(), p.cast(), bytes.len());
            GlobalUnlock(mem);
            // On success the clipboard owns the block.
            if SetClipboardData(format, mem).is_null() {
                let e = io::Error::last_os_error();
                GlobalFree(mem);
                return Err(e);
            }
        }
        Ok(())
    }
}

impl Drop for Clipboard {
    fn drop(&mut self) {
        unsafe { CloseClipboard() };
    }
}

/// Sequence number of our last copy; 0 when nothing of ours is out there.
static COPIED: AtomicU32 = AtomicU32::new(0);

/// Copies `text`, keeps it out of clipboard history and cloud sync, and
/// removes it again after `CLIPBOARD_SECS`.
pub fn copy(text: &str) -> io::Result<()> {
    let mut bytes = Zeroizing::new(Vec::with_capacity(text.len() * 2 + 2));
    for u in text.encode_utf16().chain([0]) {
        bytes.extend_from_slice(&u.to_le_bytes());
    }
    {
        let c = Clipboard::open()?;
        check(unsafe { EmptyClipboard() })?;
        // The exclusions go first: if one fails, the secret is never placed.
        for name in [
            "ExcludeClipboardContentFromMonitorProcessing",
            "CanIncludeInClipboardHistory",
            "CanUploadToCloudClipboard",
        ] {
            let format = unsafe { RegisterClipboardFormatW(wide(name).as_ptr()) };
            check((format != 0) as BOOL)?;
            c.put(format, &0u32.to_le_bytes())?;
        }
        c.put(CF_UNICODETEXT as u32, &bytes)?;
    }
    let seq = unsafe { GetClipboardSequenceNumber() };
    COPIED.store(seq, Ordering::SeqCst);
    std::thread::spawn(move || {
        std::thread::sleep(Duration::from_secs(CLIPBOARD_SECS));
        if COPIED.load(Ordering::SeqCst) == seq {
            clear_clipboard();
        }
    });
    Ok(())
}

/// Empties the clipboard if it still holds what we put there.
pub fn clear_clipboard() {
    let seq = COPIED.swap(0, Ordering::SeqCst);
    if seq != 0 && unsafe { GetClipboardSequenceNumber() } == seq {
        if let Ok(_c) = Clipboard::open() {
            unsafe { EmptyClipboard() };
        }
    }
}

fn folder(id: &GUID) -> io::Result<PathBuf> {
    let mut p = null_mut();
    let hr = unsafe { SHGetKnownFolderPath(id, 0, null_mut(), &mut p) };
    let path = (hr == 0).then(|| unsafe {
        let n = (0..).take_while(|&i| *p.add(i) != 0).count();
        PathBuf::from(String::from_utf16_lossy(std::slice::from_raw_parts(p, n)))
    });
    unsafe { CoTaskMemFree(p.cast()) };
    path.ok_or_else(|| io::Error::from_raw_os_error(hr))
}

/// Writes a backup into Documents under a new, dated name.
pub fn write_backup(bytes: &[u8]) -> io::Result<PathBuf> {
    let mut t = unsafe { std::mem::zeroed::<SYSTEMTIME>() };
    unsafe { GetLocalTime(&mut t) };
    let path = folder(&FOLDERID_Documents)?.join(format!(
        "FyberPass-{:04}{:02}{:02}-{:02}{:02}{:02}.fybr",
        t.wYear, t.wMonth, t.wDay, t.wHour, t.wMinute, t.wSecond
    ));
    let mut f = File::create_new(&path)?;
    f.write_all(bytes)?;
    f.sync_all()?;
    Ok(path)
}

/// The most recent backup in Documents, as a starting point for restoring.
pub fn newest_backup() -> Option<PathBuf> {
    std::fs::read_dir(folder(&FOLDERID_Documents).ok()?)
        .ok()?
        .flatten()
        .filter(|e| e.path().extension().is_some_and(|x| x == "fybr"))
        .max_by_key(|e| e.metadata().and_then(|m| m.modified()).ok())
        .map(|e| e.path())
}

/// The newest files with one of `extensions` in Downloads, Documents and
/// Desktop. Stands in for the system file dialog, which would load other
/// programs' shell extensions into this process.
pub fn recent_files(extensions: &[&str], count: usize) -> Vec<PathBuf> {
    let mut files: Vec<_> = [FOLDERID_Downloads, FOLDERID_Documents, FOLDERID_Desktop]
        .iter()
        .filter_map(|id| std::fs::read_dir(folder(id).ok()?).ok())
        .flat_map(|dir| dir.flatten())
        .filter(|e| {
            let p = e.path();
            let ext = p.extension().and_then(|x| x.to_str()).unwrap_or_default().to_lowercase();
            // "~$" marks Excel's lock files.
            extensions.contains(&ext.as_str()) && !e.file_name().to_string_lossy().starts_with("~$")
        })
        .map(|e| (e.metadata().and_then(|m| m.modified()).ok(), e.path()))
        .collect();
    files.sort_by(|a, b| b.cmp(a));
    files.into_iter().take(count).map(|(_, p)| p).collect()
}

pub fn read_backup(path: &Path) -> io::Result<Vec<u8>> {
    // Anything larger is not a vault; do not read it into memory.
    if std::fs::metadata(path)?.len() > 24 * 1024 * 1024 {
        return Err(io::ErrorKind::FileTooLarge.into());
    }
    std::fs::read(path)
}
