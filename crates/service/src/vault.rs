use crate::OnAway;
use fyber_core::proto::{recv, Hello};
use fyber_core::server::Server;
use fyber_core::vault::KdfParams;
use fyber_win::{harden, own_sid, protect_own_process, PipeListener, VAULT_PIPE};
use std::fs::File;
use std::io;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

const IDLE: Duration = Duration::from_secs(5 * 60);

pub fn start() -> io::Result<OnAway> {
    harden(true)?;
    // SYSTEM only. Administrators may see that the process exists, no more.
    protect_own_process("D:P(A;;GA;;;SY)(A;;0x101000;;;BA)")?;

    // Not taken from the environment, which an installer bug or an admin tool
    // could redirect; the install script creates and locks down this folder.
    let dir = PathBuf::from(r"C:\ProgramData\FyberPass");
    let server = Server::new(dir, KdfParams::default(), IDLE);

    // Only SYSTEM, i.e. the launcher, may connect. The UI never opens this
    // pipe: it inherits a connection the launcher has already made.
    let me = own_sid()?;
    let mut pipe = PipeListener::bind(VAULT_PIPE, &format!("D:P(A;;GA;;;SY)(A;;GA;;;{me})"))?;

    let s = server.clone();
    std::thread::spawn(move || loop {
        match pipe.accept() {
            Ok(conn) => {
                let s = s.clone();
                std::thread::spawn(move || client(&s, conn));
            }
            Err(_) => std::thread::sleep(Duration::from_millis(200)),
        }
    });
    Ok(Box::new(move || server.lock_all()))
}

fn client(server: &Arc<Server>, mut conn: File) {
    let Ok(hello) = recv::<Hello>(&mut conn) else { return };
    // Reopening the app right after closing it can arrive before the previous
    // connection has been torn down, so give that a moment.
    for _ in 0..15 {
        match server.serve(&mut conn, &hello.sid) {
            Err(e) if e.kind() == io::ErrorKind::AddrInUse => std::thread::sleep(Duration::from_millis(200)),
            _ => return,
        }
    }
}
