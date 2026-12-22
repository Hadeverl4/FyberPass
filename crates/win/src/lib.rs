//! Thin wrappers over the Win32 calls shared by the service, stub, UI and probe.
#![cfg(windows)]

use std::ffi::{OsStr, OsString};
use std::fs::File;
use std::io::{self, Read, Write};
use std::os::windows::ffi::{OsStrExt, OsStringExt};
use std::os::windows::io::{AsHandle, AsRawHandle, BorrowedHandle, FromRawHandle, OwnedHandle};
use std::path::PathBuf;
use std::ptr::{null, null_mut};
use std::time::{Duration, Instant};
use windows_sys::Win32::Foundation::*;
use windows_sys::Win32::Security::Authorization::*;
use windows_sys::Win32::Security::*;
use windows_sys::Win32::Storage::FileSystem::*;
use windows_sys::Win32::System::LibraryLoader::*;
use windows_sys::Win32::System::Pipes::*;
use windows_sys::Win32::System::RemoteDesktop::ProcessIdToSessionId;
use windows_sys::Win32::System::Threading::*;
use windows_sys::Win32::UI::WindowsAndMessaging::*;

pub const LAUNCH_PIPE: &str = r"\\.\pipe\FyberPass.Launch";
pub const VAULT_PIPE: &str = r"\\.\pipe\FyberPass.Vault";
pub const VAULT_SERVICE: &str = "FyberPassVault";
pub const LAUNCHER_SERVICE: &str = "FyberPassLauncher";

pub fn wide(s: impl AsRef<OsStr>) -> Vec<u16> {
    s.as_ref().encode_wide().chain([0]).collect()
}

/// Turns a Win32 BOOL into a `Result`.
pub fn check(ok: BOOL) -> io::Result<()> {
    if ok == 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

/// A security descriptor parsed from SDDL.
pub struct Sd(PSECURITY_DESCRIPTOR);

// Immutable once parsed, and LocalFree may run on any thread.
unsafe impl Send for Sd {}

impl Sd {
    pub fn new(sddl: &str) -> io::Result<Self> {
        let mut p = null_mut();
        let s = wide(sddl);
        check(unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(s.as_ptr(), SDDL_REVISION_1, &mut p, null_mut())
        })?;
        Ok(Self(p))
    }

    /// The result borrows `self`: keep the `Sd` alive while it is in use.
    pub fn as_ptr(&self) -> PSECURITY_DESCRIPTOR {
        self.0
    }

    pub fn attributes(&self) -> SECURITY_ATTRIBUTES {
        SECURITY_ATTRIBUTES {
            nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: self.0,
            bInheritHandle: 0,
        }
    }
}

impl Drop for Sd {
    fn drop(&mut self) {
        unsafe { LocalFree(self.0) };
    }
}

/// The user SID of a token, as a string.
pub fn token_sid(token: BorrowedHandle) -> io::Result<String> {
    // u64 elements keep the buffer aligned for TOKEN_USER.
    let mut buf = [0u64; 32];
    let mut len = 0;
    check(unsafe {
        GetTokenInformation(token.as_raw_handle(), TokenUser, buf.as_mut_ptr().cast(), size_of_val(&buf) as u32, &mut len)
    })?;
    let user = unsafe { &*buf.as_ptr().cast::<TOKEN_USER>() };
    let mut p = null_mut();
    check(unsafe { ConvertSidToStringSidW(user.User.Sid, &mut p) })?;
    let s = unsafe {
        let n = (0..).take_while(|&i| *p.add(i) != 0).count();
        String::from_utf16_lossy(std::slice::from_raw_parts(p, n))
    };
    unsafe { LocalFree(p.cast()) };
    Ok(s)
}

pub fn own_sid() -> io::Result<String> {
    let mut t = null_mut();
    check(unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut t) })?;
    let t = unsafe { OwnedHandle::from_raw_handle(t) };
    token_sid(t.as_handle())
}

/// Accepts connections on a local-only named pipe. Always keeps an instance
/// open, so the name cannot be taken over while the service runs.
pub struct PipeListener {
    name: Vec<u16>,
    sd: Sd,
    next: File,
}

impl PipeListener {
    /// Fails if the name already exists, i.e. if something is squatting on it.
    pub fn bind(name: &str, sddl: &str) -> io::Result<Self> {
        let (name, sd) = (wide(name), Sd::new(sddl)?);
        let next = Self::instance(&name, &sd, FILE_FLAG_FIRST_PIPE_INSTANCE)?;
        Ok(Self { name, sd, next })
    }

    fn instance(name: &[u16], sd: &Sd, flag: u32) -> io::Result<File> {
        let h = unsafe {
            CreateNamedPipeW(
                name.as_ptr(),
                PIPE_ACCESS_DUPLEX | flag,
                PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
                32,
                65536,
                65536,
                0,
                &sd.attributes(),
            )
        };
        if h == INVALID_HANDLE_VALUE {
            return Err(io::Error::last_os_error());
        }
        Ok(unsafe { File::from_raw_handle(h) })
    }

    pub fn accept(&mut self) -> io::Result<File> {
        let ok = unsafe { ConnectNamedPipe(self.next.as_raw_handle(), null_mut()) };
        let err = if ok == 0 { unsafe { GetLastError() } } else { 0 };
        let next = Self::instance(&self.name, &self.sd, 0)?;
        let cur = std::mem::replace(&mut self.next, next);
        match err {
            0 | ERROR_PIPE_CONNECTED => Ok(cur),
            e => Err(io::Error::from_raw_os_error(e as i32)),
        }
    }
}

/// The pipe on which the UI of this Windows session takes fill requests.
pub fn fill_pipe_name() -> io::Result<String> {
    let mut session = 0;
    check(unsafe { ProcessIdToSessionId(GetCurrentProcessId(), &mut session) })?;
    Ok(format!(r"\\.\pipe\FyberPass.Fill.{session}"))
}

/// A pipe with exactly one instance, which serves one client after another.
/// Clients run as the same user as the server, so the right to add instances
/// cannot be kept from them while the server has it. With one, none needs it.
///
/// Reads give up at the deadline, so a silent client cannot block the pipe.
pub struct SinglePipe {
    pipe: File,
    deadline: Instant,
}

impl SinglePipe {
    /// Fails if the name already exists.
    pub fn bind(name: &str) -> io::Result<Self> {
        // Open to this user's ordinary programs, hence the Medium label, but
        // not to the network, and without the right to add instances (0x4).
        let sddl = format!("D:P(D;;GA;;;NU)(A;;0x12019b;;;{})S:(ML;;NW;;;ME)", own_sid()?);
        let (name, sd) = (wide(name), Sd::new(&sddl)?);
        let h = unsafe {
            CreateNamedPipeW(
                name.as_ptr(),
                PIPE_ACCESS_DUPLEX | FILE_FLAG_FIRST_PIPE_INSTANCE,
                PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
                1,
                65536,
                65536,
                0,
                &sd.attributes(),
            )
        };
        if h == INVALID_HANDLE_VALUE {
            return Err(io::Error::last_os_error());
        }
        Ok(Self { pipe: unsafe { File::from_raw_handle(h) }, deadline: Instant::now() })
    }

    pub fn accept(&mut self) -> io::Result<()> {
        if unsafe { ConnectNamedPipe(self.pipe.as_raw_handle(), null_mut()) } != 0 {
            return Ok(());
        }
        let e = io::Error::last_os_error();
        if e.raw_os_error() == Some(ERROR_PIPE_CONNECTED as i32) {
            return Ok(());
        }
        // A client that left before we got here has to be cleared away.
        self.disconnect();
        Err(e)
    }

    pub fn disconnect(&mut self) {
        unsafe { DisconnectNamedPipe(self.pipe.as_raw_handle()) };
    }

    pub fn set_deadline(&mut self, d: Duration) {
        self.deadline = Instant::now() + d;
    }

    fn available(&self) -> io::Result<u32> {
        let mut n = 0;
        check(unsafe {
            PeekNamedPipe(self.pipe.as_raw_handle(), null_mut(), 0, null_mut(), &mut n, null_mut())
        })?;
        Ok(n)
    }

    pub fn connected(&self) -> bool {
        self.available().is_ok()
    }

    /// The executable of the connected client.
    pub fn client_path(&self) -> io::Result<PathBuf> {
        let mut pid = 0;
        check(unsafe { GetNamedPipeClientProcessId(self.pipe.as_raw_handle(), &mut pid) })?;
        let h = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
        if h.is_null() {
            return Err(io::Error::last_os_error());
        }
        let h = unsafe { OwnedHandle::from_raw_handle(h) };
        let mut buf = [0u16; 1024];
        let mut len = buf.len() as u32;
        check(unsafe { QueryFullProcessImageNameW(h.as_raw_handle(), 0, buf.as_mut_ptr(), &mut len) })?;
        Ok(OsString::from_wide(&buf[..len as usize]).into())
    }
}

impl Read for SinglePipe {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        while self.available()? == 0 {
            if Instant::now() >= self.deadline {
                return Err(io::ErrorKind::TimedOut.into());
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        self.pipe.read(buf)
    }
}

impl Write for SinglePipe {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.pipe.write(buf)
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Opens a pipe as a client. The server may identify but not impersonate us,
/// so a fake server gains nothing from the connection.
pub fn connect_pipe(name: &str) -> io::Result<File> {
    let name = wide(name);
    for _ in 0..20 {
        let h = unsafe {
            CreateFileW(
                name.as_ptr(),
                // GENERIC_WRITE would also ask for the right to create pipe
                // instances, which the launch pipe deliberately withholds.
                FILE_GENERIC_READ | (FILE_GENERIC_WRITE & !FILE_APPEND_DATA),
                0,
                null(),
                OPEN_EXISTING,
                SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION,
                null_mut(),
            )
        };
        if h != INVALID_HANDLE_VALUE {
            return Ok(unsafe { File::from_raw_handle(h) });
        }
        let e = io::Error::last_os_error();
        if e.raw_os_error() != Some(ERROR_PIPE_BUSY as i32) {
            return Err(e);
        }
        unsafe { WaitNamedPipeW(name.as_ptr(), 250) };
    }
    Err(io::ErrorKind::TimedOut.into())
}

/// Applies process mitigations that cannot be undone later. `strict` adds the
/// ones a process hosting GPU drivers cannot live with.
pub fn harden(strict: bool) -> io::Result<()> {
    // Each policy is a one-DWORD bit field.
    let set = |policy: PROCESS_MITIGATION_POLICY, bits: u32| {
        check(unsafe { SetProcessMitigationPolicy(policy, (&raw const bits).cast(), 4) })
    };
    check(unsafe { SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32) })?;
    // No AppInit DLLs, global hooks, legacy IMEs or Winsock LSPs in here.
    set(ProcessExtensionPointDisablePolicy, 1)?;
    // NoRemoteImages | NoLowMandatoryLabelImages | PreferSystem32Images
    set(ProcessImageLoadPolicy, 1 | 2 | 4)?;
    if strict {
        // No new executable memory: injected shellcode cannot run.
        set(ProcessDynamicCodePolicy, 1)?;
        set(ProcessStrictHandleCheckPolicy, 1 | 2)?;
        // Only Microsoft-signed DLLs may load from now on.
        set(ProcessSignaturePolicy, 1)?;
        forbid_children()?;
    }
    Ok(())
}

pub fn forbid_children() -> io::Result<()> {
    let bits = 1u32;
    check(unsafe { SetProcessMitigationPolicy(ProcessChildProcessPolicy, (&raw const bits).cast(), 4) })
}

/// Replaces the DACL of the current process.
pub fn protect_own_process(sddl: &str) -> io::Result<()> {
    let sd = Sd::new(sddl)?;
    check(unsafe {
        SetKernelObjectSecurity(
            GetCurrentProcess(),
            DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
            sd.0,
        )
    })
}

pub fn message_box(text: &str) {
    let (t, c) = (wide(text), wide("FyberPass"));
    unsafe { MessageBoxW(null_mut(), t.as_ptr(), c.as_ptr(), MB_OK | MB_ICONWARNING | MB_SETFOREGROUND) };
}
