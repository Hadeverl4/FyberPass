use crate::{audit, OnAway};
use fyber_core::proto::{send, Hello};
use fyber_win::{
    check, connect_pipe, harden, protect_own_process, token_sid, wide, PipeListener, Sd, LAUNCH_PIPE,
    VAULT_PIPE, VAULT_SERVICE,
};
use std::collections::HashMap;
use std::ffi::c_void;
use std::fs::File;
use std::io::{self, Write};
use std::mem::zeroed;
use std::os::windows::io::{AsHandle, AsRawHandle, FromRawHandle, OwnedHandle};
use std::ptr::{null, null_mut};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use windows_service::service::ServiceAccess;
use windows_service::service_manager::{ServiceManager, ServiceManagerAccess};
use windows_sys::Win32::Foundation::*;
use windows_sys::Win32::Security::*;
use windows_sys::Win32::System::Environment::*;
use windows_sys::Win32::System::Pipes::*;
use windows_sys::Win32::System::RemoteDesktop::WTSQueryUserToken;
use windows_sys::Win32::System::Threading::*;
use windows_sys::Win32::UI::Shell::GetUserProfileDirectoryW;

/// The UI process is owned by SYSTEM and grants the user nothing, so no program
/// of theirs can open it; the High label keeps lower ones out a second time.
const UI_SDDL: &str = "O:SYG:SYD:P(A;;GA;;;SY)(A;;0x101000;;;BA)S:(ML;;NWNRNX;;;HI)";

/// Interactive users may connect; nobody may add instances (0x4), and nothing
/// may connect over the network.
const LAUNCH_SDDL: &str = "D:P(D;;GA;;;NU)(A;;GA;;;SY)(A;;0x12019b;;;IU)";

struct Ui {
    process: OwnedHandle,
    show: OwnedHandle,
}

/// Running UIs by Windows session.
type Uis = Arc<Mutex<HashMap<u32, Ui>>>;

pub fn start() -> io::Result<OnAway> {
    harden(false)?;
    protect_own_process("D:P(A;;GA;;;SY)(A;;0x101000;;;BA)")?;
    audit::start(vault_pid);
    let mut pipe = PipeListener::bind(LAUNCH_PIPE, LAUNCH_SDDL)?;
    let uis = Uis::default();
    std::thread::spawn(move || loop {
        match pipe.accept() {
            Ok(conn) => {
                let uis = uis.clone();
                std::thread::spawn(move || request(&uis, conn));
            }
            Err(_) => std::thread::sleep(Duration::from_millis(200)),
        }
    });
    Ok(Box::new(|| ()))
}

/// The connection itself is the whole request: nothing is read from it. The
/// session comes from the kernel, not from the client.
fn request(uis: &Uis, mut conn: File) {
    let mut session = 0;
    let res = check(unsafe { GetNamedPipeClientSessionId(conn.as_raw_handle(), &mut session) })
        .and_then(|()| open_ui(uis, session));
    let code = match res {
        Ok(()) => 0,
        Err(e) => e.raw_os_error().unwrap_or(ERROR_GEN_FAILURE as i32) as u32,
    };
    let _ = conn.write_all(&code.to_le_bytes());
}

fn open_ui(uis: &Uis, session: u32) -> io::Result<()> {
    let mut uis = uis.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(ui) = uis.get(&session) {
        if unsafe { WaitForSingleObject(ui.process.as_raw_handle(), 0) } == WAIT_TIMEOUT {
            return check(unsafe { SetEvent(ui.show.as_raw_handle()) });
        }
        uis.remove(&session);
    }
    uis.insert(session, spawn(session)?);
    Ok(())
}

fn owned(h: HANDLE) -> OwnedHandle {
    unsafe { OwnedHandle::from_raw_handle(h) }
}

/// The process the service manager started as the vault service.
fn vault_pid() -> io::Result<u32> {
    ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT)
        .and_then(|m| m.open_service(VAULT_SERVICE, ServiceAccess::QUERY_STATUS))
        .and_then(|s| s.query_status())
        .map_err(io::Error::other)?
        .process_id
        .ok_or_else(|| io::Error::from_raw_os_error(ERROR_SERVICE_NOT_ACTIVE as i32))
}

/// Connects to the vault service, making sure it really is the vault service:
/// the master password will travel over this connection.
fn connect_vault(sid: String) -> io::Result<File> {
    let expected = vault_pid()?;
    let mut conn = connect_pipe(VAULT_PIPE)?;
    let mut actual = 0;
    check(unsafe { GetNamedPipeServerProcessId(conn.as_raw_handle(), &mut actual) })?;
    if actual != expected {
        return Err(io::Error::from_raw_os_error(ERROR_ACCESS_DENIED as i32));
    }
    send(&mut conn, &Hello { sid })?;
    Ok(conn)
}

/// The session user's token, raised to High integrity. It gains no
/// administrator rights; it only becomes unreachable for Medium processes,
/// which covers window messages, input hooks and key-state polling.
fn ui_token(session: u32) -> io::Result<(OwnedHandle, String)> {
    let mut user = null_mut();
    check(unsafe { WTSQueryUserToken(session, &mut user) })?;
    let user = owned(user);
    let sid = token_sid(user.as_handle())?;
    let mut primary = null_mut();
    check(unsafe {
        DuplicateTokenEx(
            user.as_raw_handle(),
            TOKEN_ALL_ACCESS,
            null(),
            SecurityIdentification,
            TokenPrimary,
            &mut primary,
        )
    })?;
    let primary = owned(primary);

    let mut high = [0u32; 4];
    let mut len = size_of_val(&high) as u32;
    check(unsafe { CreateWellKnownSid(WinHighLabelSid, null_mut(), high.as_mut_ptr().cast(), &mut len) })?;
    let label = TOKEN_MANDATORY_LABEL {
        Label: SID_AND_ATTRIBUTES { Sid: high.as_mut_ptr().cast(), Attributes: 0x20 /* SE_GROUP_INTEGRITY */ },
    };
    check(unsafe {
        SetTokenInformation(
            primary.as_raw_handle(),
            TokenIntegrityLevel,
            (&raw const label).cast(),
            size_of::<TOKEN_MANDATORY_LABEL>() as u32 + len,
        )
    })?;
    Ok((primary, sid))
}

/// System variables only. The user's own could redirect DLL or driver lookups
/// inside the UI, and any program of theirs can edit those. The exception is
/// where the user's profile is: left at the system value, C:\Users\Default,
/// Windows puts Documents there too, where the user cannot write. The real
/// path comes from the machine's profile list, which only administrators can
/// change.
fn ui_environment(token: &OwnedHandle) -> io::Result<Vec<u16>> {
    let mut env = null_mut();
    check(unsafe { CreateEnvironmentBlock(&mut env, null_mut(), 0) })?;
    let env = EnvBlock(env);
    let mut vars = Vec::new();
    let mut p = env.0 as *const u16;
    loop {
        let n = (0..).take_while(|&i| unsafe { *p.add(i) } != 0).count();
        if n == 0 {
            break;
        }
        vars.push(String::from_utf16_lossy(unsafe { std::slice::from_raw_parts(p, n) }));
        p = unsafe { p.add(n + 1) };
    }

    let mut len = 0u32;
    unsafe { GetUserProfileDirectoryW(token.as_raw_handle(), null_mut(), &mut len) };
    let mut buf = vec![0u16; len as usize];
    check(unsafe { GetUserProfileDirectoryW(token.as_raw_handle(), buf.as_mut_ptr(), &mut len) })?;
    let profile = String::from_utf16_lossy(&buf).trim_end_matches('\0').to_owned();
    Ok(with_profile(vars, &profile))
}

/// The environment block made of `vars`, with the profile variables set to
/// `profile`.
fn with_profile(mut vars: Vec<String>, profile: &str) -> Vec<u16> {
    let (drive, rest) = profile.split_at(if profile.as_bytes().get(1) == Some(&b':') { 2 } else { 0 });
    let replaced = ["USERPROFILE=", "HOMEDRIVE=", "HOMEPATH="];
    vars.retain(|v| !replaced.iter().any(|r| v.len() >= r.len() && v[..r.len()].eq_ignore_ascii_case(r)));
    vars.push(format!("USERPROFILE={profile}"));
    if !drive.is_empty() {
        vars.push(format!("HOMEDRIVE={drive}"));
        vars.push(format!("HOMEPATH={rest}"));
    }
    // Windows expects the block sorted, ignoring case.
    vars.sort_by_key(|v| v.to_uppercase());
    let mut block: Vec<u16> = vars.iter().flat_map(|v| v.encode_utf16().chain([0])).collect();
    block.push(0);
    block
}

struct EnvBlock(*mut c_void);
impl Drop for EnvBlock {
    fn drop(&mut self) {
        unsafe { DestroyEnvironmentBlock(self.0) };
    }
}

struct AttrList(Vec<u64>);
impl AttrList {
    fn new(count: u32) -> io::Result<Self> {
        let mut size = 0;
        unsafe { InitializeProcThreadAttributeList(null_mut(), count, 0, &mut size) };
        let mut buf = vec![0u64; size.div_ceil(8)];
        check(unsafe { InitializeProcThreadAttributeList(buf.as_mut_ptr().cast(), count, 0, &mut size) })?;
        Ok(Self(buf))
    }
    fn ptr(&mut self) -> LPPROC_THREAD_ATTRIBUTE_LIST {
        self.0.as_mut_ptr().cast()
    }
    /// `value` must outlive the process creation call.
    fn set<T: ?Sized>(&mut self, attribute: u32, value: &T) -> io::Result<()> {
        check(unsafe {
            UpdateProcThreadAttribute(
                self.ptr(),
                0,
                attribute as usize,
                (value as *const T).cast(),
                size_of_val(value),
                null_mut(),
                null(),
            )
        })
    }
}
impl Drop for AttrList {
    fn drop(&mut self) {
        unsafe { DeleteProcThreadAttributeList(self.ptr()) };
    }
}

fn spawn(session: u32) -> io::Result<Ui> {
    let (token, sid) = ui_token(session)?;
    let vault = connect_vault(sid)?;
    let show = unsafe { CreateEventW(null(), 0, 0, null()) };
    if show.is_null() {
        return Err(io::Error::last_os_error());
    }
    let show = owned(show);

    // Exactly these two handles are inherited, nothing else.
    let handles = [vault.as_raw_handle(), show.as_raw_handle()];
    for h in handles {
        check(unsafe { SetHandleInformation(h, HANDLE_FLAG_INHERIT, HANDLE_FLAG_INHERIT) })?;
    }
    // Always-on: heap termination, bottom-up + high-entropy ASLR, no extension
    // points, no untrusted fonts, no remote or low-integrity DLLs, System32
    // first. In force from the first instruction, before any DLL loads.
    let policy: u64 =
        1 << 12 | 1 << 16 | 1 << 20 | 1 << 32 | 1 << 48 | 1 << 52 | 1 << 56 | 1 << 60;
    let mut attrs = AttrList::new(2)?;
    attrs.set(PROC_THREAD_ATTRIBUTE_HANDLE_LIST, &handles)?;
    attrs.set(PROC_THREAD_ATTRIBUTE_MITIGATION_POLICY, &policy)?;

    let env = ui_environment(&token)?;

    let dir = std::env::current_exe()?.parent().map(|p| p.to_owned()).unwrap_or_default();
    let exe = dir.join("fyberpass-ui.exe");
    let mut cmd = wide(format!("\"{}\" {} {}", exe.display(), handles[0] as usize, handles[1] as usize));
    let (exe, dir) = (wide(exe), wide(dir));
    let mut desktop = wide(r"winsta0\default");

    let sd = Sd::new(UI_SDDL)?;
    let sa = sd.attributes();
    let mut si: STARTUPINFOEXW = unsafe { zeroed() };
    si.StartupInfo.cb = size_of::<STARTUPINFOEXW>() as u32;
    si.StartupInfo.lpDesktop = desktop.as_mut_ptr();
    si.lpAttributeList = attrs.ptr();
    let mut pi: PROCESS_INFORMATION = unsafe { zeroed() };
    check(unsafe {
        CreateProcessAsUserW(
            token.as_raw_handle(),
            exe.as_ptr(),
            cmd.as_mut_ptr(),
            &sa,
            &sa,
            1,
            EXTENDED_STARTUPINFO_PRESENT | CREATE_UNICODE_ENVIRONMENT | CREATE_SUSPENDED,
            env.as_ptr().cast(),
            dir.as_ptr(),
            (&raw const si).cast(),
            &mut pi,
        )
    })?;
    let (process, thread) = (owned(pi.hProcess), owned(pi.hThread));
    // The audit list goes on before the first instruction runs. Windows checks
    // the privilege for that against the user's token if it comes with the
    // creation, so it is set here, with the launcher's. Without it the window
    // still opens; only fewer attempts get logged.
    let _ = audit::watch(pi.dwProcessId);
    if unsafe { ResumeThread(thread.as_raw_handle()) } == u32::MAX {
        let e = io::Error::last_os_error();
        unsafe { TerminateProcess(process.as_raw_handle(), 1) };
        return Err(e);
    }
    Ok(Ui { process, show })
}

#[cfg(test)]
mod tests {
    use super::with_profile;

    #[test]
    fn the_profile_replaces_the_default_one_and_nothing_else_changes() {
        let vars = ["windir=C:\\WINDOWS", "USERPROFILE=C:\\Users\\Default", "Path=C:\\WINDOWS\\system32", "userprofile=x"];
        let block = with_profile(vars.iter().map(|v| v.to_string()).collect(), r"C:\Users\Thịnh");
        assert_eq!(&block[block.len() - 2..], [0, 0], "a block ends with an empty string");
        let text = String::from_utf16(&block[..block.len() - 2]).unwrap();
        let got: Vec<&str> = text.split('\0').collect();
        assert_eq!(
            got,
            [
                r"HOMEDRIVE=C:",
                r"HOMEPATH=\Users\Thịnh",
                r"Path=C:\WINDOWS\system32",
                r"USERPROFILE=C:\Users\Thịnh",
                r"windir=C:\WINDOWS",
            ]
        );
    }
}
