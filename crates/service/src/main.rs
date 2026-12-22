//! Two services in one executable, selected by the first argument:
//!
//! * `vault` runs as its own unprivileged virtual account. It is the only
//!   process that can read the vault files and the only one that holds keys.
//! * `launcher` runs as LocalSystem because only that can start a program in a
//!   user's session at a raised integrity level. It reads no input from users
//!   and never sees a password.

mod audit;
mod launcher;
mod vault;

use fyber_win::{LAUNCHER_SERVICE, VAULT_SERVICE};
use std::ffi::OsString;
use std::sync::mpsc;
use std::time::Duration;
use windows_service::service::{
    PowerEventParam, ServiceControl, ServiceControlAccept, ServiceExitCode, ServiceState, ServiceStatus,
    ServiceType, SessionChangeReason,
};
use windows_service::service_control_handler::{self, ServiceControlHandlerResult};
use windows_service::{define_windows_service, service_dispatcher};

define_windows_service!(ffi_vault, vault_main);
define_windows_service!(ffi_launcher, launcher_main);

fn main() {
    let res = match std::env::args().nth(1).as_deref() {
        Some("vault") => service_dispatcher::start(VAULT_SERVICE, ffi_vault),
        Some("launcher") => service_dispatcher::start(LAUNCHER_SERVICE, ffi_launcher),
        _ => {
            eprintln!("Started by the Windows service manager; see scripts\\install.ps1.");
            std::process::exit(2);
        }
    };
    if let Err(e) = res {
        eprintln!("{e}");
        std::process::exit(1);
    }
}

fn vault_main(_: Vec<OsString>) {
    run(VAULT_SERVICE, vault::start);
}

fn launcher_main(_: Vec<OsString>) {
    run(LAUNCHER_SERVICE, launcher::start);
}

/// Called when the user may be walking away: lock whatever is open.
type OnAway = Box<dyn Fn() + Send + Sync>;

fn run(name: &'static str, start: fn() -> std::io::Result<OnAway>) {
    let (stop_tx, stop_rx) = mpsc::channel();
    // Set before the handler exists, so no event can arrive ahead of it.
    let started = start();
    let (on_away, error) = match started {
        Ok(f) => (f, None),
        Err(e) => (Box::new(|| ()) as OnAway, Some(e)),
    };
    let handler = move |c| {
        match c {
            ServiceControl::Interrogate => {}
            ServiceControl::Stop | ServiceControl::Shutdown => {
                on_away();
                let _ = stop_tx.send(());
            }
            ServiceControl::SessionChange(p) => {
                if matches!(
                    p.reason,
                    SessionChangeReason::SessionLock
                        | SessionChangeReason::SessionLogoff
                        | SessionChangeReason::ConsoleDisconnect
                        | SessionChangeReason::RemoteDisconnect
                ) {
                    on_away();
                }
            }
            ServiceControl::PowerEvent(PowerEventParam::Suspend) => on_away(),
            ServiceControl::PowerEvent(_) => {}
            _ => return ServiceControlHandlerResult::NotImplemented,
        }
        ServiceControlHandlerResult::NoError
    };
    let Ok(status) = service_control_handler::register(name, handler) else { return };
    let report = |state, exit_code| {
        let _ = status.set_service_status(ServiceStatus {
            service_type: ServiceType::OWN_PROCESS,
            current_state: state,
            controls_accepted: ServiceControlAccept::STOP
                | ServiceControlAccept::SHUTDOWN
                | ServiceControlAccept::SESSION_CHANGE
                | ServiceControlAccept::POWER_EVENT,
            exit_code,
            checkpoint: 0,
            wait_hint: Duration::default(),
            process_id: None,
        });
    };
    if let Some(e) = error {
        // Shown by `sc query` and in the System event log.
        let code = e.raw_os_error().unwrap_or(1) as u32;
        report(ServiceState::Stopped, ServiceExitCode::Win32(code));
        return;
    }
    report(ServiceState::Running, ServiceExitCode::NO_ERROR);
    let _ = stop_rx.recv();
    report(ServiceState::Stopped, ServiceExitCode::NO_ERROR);
}
