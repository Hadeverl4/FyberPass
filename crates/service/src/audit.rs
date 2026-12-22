//! Writes down the accesses Windows refused to FyberPass.
//!
//! Windows checks every request for a file or a process against its access
//! list and turns an attacker away without FyberPass hearing of it. When
//! auditing is on (scripts\install.ps1 turns it on for refusals only), an
//! object that carries an audit list also gets each refusal written to the
//! Security log, with the program that asked. The vault folder gets its audit
//! list at install; this module puts one on the FyberPass processes and copies
//! the refusals into the journal, where the app shows them.

use fyber_core::journal::{self, clip, from_refusal, now_ms, Event, Record, ATTACKS};
use fyber_win::{check, wide, Sd};
use std::fs;
use std::io;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::path::PathBuf;
use std::ptr::{null, null_mut};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};
use windows_sys::core::GUID;
use windows_sys::Win32::Foundation::*;
use windows_sys::Win32::Security::Authentication::Identity::{AuditFree, AuditQuerySystemPolicy};
use windows_sys::Win32::Security::*;
use windows_sys::Win32::System::EventLog::*;
use windows_sys::Win32::System::Threading::*;

const DATA: &str = r"C:\ProgramData\FyberPass";
/// Where in the Security log reading has got to.
const POSITION: &str = "attacks.pos";
/// Failed requests, by anyone, for the rights that would let a program read,
/// change, stop or take over a process. Asking only for its name or whether it
/// still runs is not logged: Task Manager does that all the time.
const PROCESS_SACL: &str = "S:(AU;FA;0xd2bff;;;WD)";
/// Refusals (4656 marked "audit failure"), and the log being cleared (1102).
const QUERY: &str = "*[System[(EventID=4656 and band(Keywords,4503599627370496)) or EventID=1102]]";
const FIELDS: [&str; 7] = [
    "Event/System/EventID",
    "Event/System/TimeCreated/@SystemTime",
    "Event/EventData/Data[@Name='SubjectUserName']",
    "Event/EventData/Data[@Name='ObjectType']",
    "Event/EventData/Data[@Name='ObjectName']",
    "Event/EventData/Data[@Name='AccessMask']",
    "Event/EventData/Data[@Name='ProcessName']",
];
/// The audit subcategories the install script turns on for failures.
const FILE_SYSTEM: GUID = GUID::from_u128(0x0cce921d_69ae_11d9_bed3_505054503030);
const KERNEL_OBJECT: GUID = GUID::from_u128(0x0cce921f_69ae_11d9_bed3_505054503030);
const ACCESS_SYSTEM_SECURITY: u32 = 0x0100_0000;
const POLICY_AUDIT_EVENT_FAILURE: u32 = 2;

/// Whether this process may set audit lists.
static READY: AtomicBool = AtomicBool::new(false);

fn ready() -> bool {
    READY.load(Ordering::SeqCst)
}

/// Starts watching. Returns at once; a problem only means less gets logged.
pub fn start(vault_pid: fn() -> io::Result<u32>) {
    READY.store(enable_security_privilege().is_ok(), Ordering::SeqCst);
    let _ = watch(std::process::id());
    std::thread::spawn(move || run(vault_pid));
}

fn enable_security_privilege() -> io::Result<()> {
    let mut token = null_mut();
    check(unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES, &mut token) })?;
    let token = unsafe { OwnedHandle::from_raw_handle(token) };
    let mut luid = LUID { LowPart: 0, HighPart: 0 };
    check(unsafe { LookupPrivilegeValueW(null(), wide("SeSecurityPrivilege").as_ptr(), &mut luid) })?;
    let tp = TOKEN_PRIVILEGES {
        PrivilegeCount: 1,
        Privileges: [LUID_AND_ATTRIBUTES { Luid: luid, Attributes: SE_PRIVILEGE_ENABLED }],
    };
    check(unsafe { AdjustTokenPrivileges(token.as_raw_handle(), 0, &tp, 0, null_mut(), null_mut()) })?;
    // Reports success even when the token does not hold the privilege.
    match unsafe { GetLastError() } {
        ERROR_NOT_ALL_ASSIGNED => Err(io::Error::from_raw_os_error(ERROR_PRIVILEGE_NOT_HELD as i32)),
        _ => Ok(()),
    }
}

/// Puts the audit list on a process.
pub fn watch(pid: u32) -> io::Result<()> {
    if !ready() {
        return Err(io::Error::from_raw_os_error(ERROR_PRIVILEGE_NOT_HELD as i32));
    }
    let sd = Sd::new(PROCESS_SACL)?;
    let h = unsafe { OpenProcess(ACCESS_SYSTEM_SECURITY, 0, pid) };
    if h.is_null() {
        return Err(io::Error::last_os_error());
    }
    let h = unsafe { OwnedHandle::from_raw_handle(h) };
    // Leaves the integrity label alone, which is set separately.
    check(unsafe { SetKernelObjectSecurity(h.as_raw_handle(), SACL_SECURITY_INFORMATION, sd.as_ptr()) })
}

/// Whether Windows logs refusals in both subcategories; `None` if unknown.
fn auditing() -> Option<bool> {
    if !ready() {
        return None;
    }
    let guids = [FILE_SYSTEM, KERNEL_OBJECT];
    let mut info = null_mut();
    if unsafe { AuditQuerySystemPolicy(guids.as_ptr(), 2, &mut info) } == 0 {
        return None;
    }
    let on = unsafe { std::slice::from_raw_parts(info, 2) }
        .iter()
        .all(|i| i.AuditingInformation & POLICY_AUDIT_EVENT_FAILURE != 0);
    unsafe { AuditFree(info.cast()) };
    Some(on)
}

/// An event log handle.
struct Evt(EVT_HANDLE);
impl Drop for Evt {
    fn drop(&mut self) {
        if self.0 != 0 {
            unsafe { EvtClose(self.0) };
        }
    }
}

fn path(name: &str) -> PathBuf {
    PathBuf::from(DATA).join(name)
}

fn record(event: Event) {
    let _ = journal::append(&path(ATTACKS), &[Record::new("", event)]);
}

fn run(vault_pid: fn() -> io::Result<u32>) {
    let signal = unsafe { CreateEventW(null(), 1, 1, null()) };
    if signal.is_null() {
        return;
    }
    let signal = unsafe { OwnedHandle::from_raw_handle(signal) };
    let fields: Vec<Vec<u16>> = FIELDS.iter().map(wide).collect();
    let ptrs: Vec<*const u16> = fields.iter().map(|f| f.as_ptr()).collect();
    let ctx = Evt(unsafe { EvtCreateRenderContext(ptrs.len() as u32, ptrs.as_ptr(), EvtRenderContextValues) });
    let mut sub: Option<(Evt, Evt)> = None;
    let mut tried: Option<Instant> = None;
    let (mut watched, mut audit_on) = (0, None);
    loop {
        // The vault service may have been restarted after a crash.
        if let Ok(pid) = vault_pid() {
            if pid != watched && watch(pid).is_ok() {
                watched = pid;
            }
        }
        if let Some(on) = auditing() {
            if audit_on.is_some_and(|was| was != on) || (audit_on.is_none() && !on) {
                record(if on { Event::AuditOn } else { Event::AuditOff });
            }
            audit_on = Some(on);
        }
        if sub.is_none() && tried.is_none_or(|t| t.elapsed() >= Duration::from_secs(60)) {
            tried = Some(Instant::now());
            sub = subscribe(signal.as_raw_handle()).ok();
        }
        if let Some((s, bookmark)) = &sub {
            if ctx.0 == 0 || drain(s, bookmark, &ctx, signal.as_raw_handle()).is_err() {
                sub = None;
            }
        }
        unsafe { WaitForSingleObject(signal.as_raw_handle(), 10_000) };
    }
}

/// Subscribes to the Security log from where reading stopped last time, or
/// from now on if that is unknown. Returns the subscription and its bookmark.
fn subscribe(signal: HANDLE) -> io::Result<(Evt, Evt)> {
    let saved = fs::read_to_string(path(POSITION)).ok().map(wide);
    let bookmark = saved.map(|x| Evt(unsafe { EvtCreateBookmark(x.as_ptr()) })).filter(|b| b.0 != 0);
    let (channel, query) = (wide("Security"), wide(QUERY));
    let go = |bm: EVT_HANDLE, flags| unsafe {
        EvtSubscribe(0, signal, channel.as_ptr(), query.as_ptr(), bm, null(), None, flags)
    };
    let mut h = bookmark.as_ref().map_or(0, |b| go(b.0, EvtSubscribeStartAfterBookmark));
    if h == 0 {
        // No bookmark yet, or its event is gone with a cleared log.
        h = go(0, EvtSubscribeToFutureEvents);
    }
    if h == 0 {
        return Err(io::Error::last_os_error());
    }
    let bookmark = match bookmark {
        Some(b) => b,
        None => Evt(unsafe { EvtCreateBookmark(null()) }),
    };
    Ok((Evt(h), bookmark))
}

/// Copies whatever has arrived into the journal.
fn drain(sub: &Evt, bookmark: &Evt, ctx: &Evt, signal: HANDLE) -> io::Result<()> {
    loop {
        let mut handles = [0 as EVT_HANDLE; 64];
        let mut n = 0;
        if unsafe { EvtNext(sub.0, handles.len() as u32, handles.as_mut_ptr(), 0, 0, &mut n) } == 0 {
            let e = io::Error::last_os_error();
            if e.raw_os_error() == Some(ERROR_NO_MORE_ITEMS as i32) {
                unsafe { ResetEvent(signal) };
                return Ok(());
            }
            return Err(e);
        }
        let events: Vec<Evt> = handles[..n as usize].iter().map(|&h| Evt(h)).collect();
        let mut records: Vec<Record> = Vec::new();
        for r in events.iter().filter_map(|e| parse(ctx, e)) {
            // A burst of the same attempt becomes one line.
            match records.iter_mut().find(|x| x.event == r.event) {
                Some(x) => {
                    x.count += 1;
                    x.time = x.time.max(r.time);
                }
                None => records.push(r),
            }
        }
        // Not moving the bookmark on failure means the events are read again.
        journal::append(&path(ATTACKS), &records)?;
        if let Some(last) = events.last() {
            if unsafe { EvtUpdateBookmark(bookmark.0, last.0) } != 0 {
                if let Some(xml) = render(0, bookmark.0, EvtRenderBookmark) {
                    let text = wide_to_string(&xml);
                    let _ = fs::write(path(POSITION), text);
                }
            }
        }
    }
}

/// Renders into a buffer aligned for `EVT_VARIANT`.
fn render(ctx: EVT_HANDLE, h: EVT_HANDLE, flags: u32) -> Option<Vec<u64>> {
    let (mut used, mut count) = (0u32, 0u32);
    unsafe { EvtRender(ctx, h, flags, 0, null_mut(), &mut used, &mut count) };
    if used == 0 {
        return None;
    }
    let mut buf = vec![0u64; (used as usize).div_ceil(8)];
    let size = (buf.len() * 8) as u32;
    let ok = unsafe { EvtRender(ctx, h, flags, size, buf.as_mut_ptr().cast(), &mut used, &mut count) };
    (ok != 0).then_some(buf)
}

fn wide_to_string(buf: &[u64]) -> String {
    let w: &[u16] = unsafe { std::slice::from_raw_parts(buf.as_ptr().cast(), buf.len() * 4) };
    let n = w.iter().position(|&c| c == 0).unwrap_or(w.len());
    String::from_utf16_lossy(&w[..n])
}

fn parse(ctx: &Evt, e: &Evt) -> Option<Record> {
    let buf = render(ctx.0, e.0, EvtRenderEventValues)?;
    if buf.len() * 8 < FIELDS.len() * size_of::<EVT_VARIANT>() {
        return None;
    }
    let v: &[EVT_VARIANT] = unsafe { std::slice::from_raw_parts(buf.as_ptr().cast(), FIELDS.len()) };
    let id = number(&v[0])?;
    // FILETIME: 100 ns steps since 1601.
    let time = number(&v[1]).map_or_else(now_ms, |ft| (ft / 10_000).saturating_sub(11_644_473_600_000));
    let event = if id == 1102 {
        Event::AuditCleared
    } else {
        let mask = number(&v[5]).unwrap_or(0) as u32;
        from_refusal(&string(&v[3]), &string(&v[4]), mask, &string(&v[6]), &clip(&string(&v[2])))?
    };
    Some(Record { time, logged: now_ms(), count: 1, sid: String::new(), event })
}

fn string(v: &EVT_VARIANT) -> String {
    if v.Type & 0x7f != EvtVarTypeString as u32 {
        return String::new();
    }
    let p = unsafe { v.Anonymous.StringVal };
    if p.is_null() {
        return String::new();
    }
    let n = (0..).take_while(|&i| unsafe { *p.add(i) } != 0).count();
    String::from_utf16_lossy(unsafe { std::slice::from_raw_parts(p, n) })
}

fn number(v: &EVT_VARIANT) -> Option<u64> {
    let t = v.Type & 0x7f;
    unsafe {
        match t {
            _ if t == EvtVarTypeByte as u32 => Some(v.Anonymous.ByteVal.into()),
            _ if t == EvtVarTypeUInt16 as u32 => Some(v.Anonymous.UInt16Val.into()),
            _ if t == EvtVarTypeUInt32 as u32 || t == EvtVarTypeHexInt32 as u32 => Some(v.Anonymous.UInt32Val.into()),
            _ if t == EvtVarTypeUInt64 as u32 || t == EvtVarTypeHexInt64 as u32 || t == EvtVarTypeFileTime as u32 => {
                Some(v.Anonymous.UInt64Val)
            }
            _ if t == EvtVarTypeString as u32 => {
                let s = string(v);
                let s = s.trim();
                match s.strip_prefix("0x") {
                    Some(hex) => u64::from_str_radix(hex, 16).ok(),
                    None => s.parse().ok(),
                }
            }
            _ => None,
        }
    }
}
