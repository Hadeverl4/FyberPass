//! Receives fill requests from the browser bridge.
//!
//! Any program of this user can reach the pipe, so a request is only ever a
//! question: nothing leaves without a click in this window, which other
//! programs can neither see into nor click.

use eframe::egui;
use fyber_core::proto::{recv, send, FillReply, FillRequest};
use fyber_core::site::Site;
use fyber_win::SinglePipe;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{channel, Receiver, RecvTimeoutError, Sender};

use std::sync::Arc;
use std::time::{Duration, Instant};

const DECIDE: Duration = Duration::from_secs(120);

pub struct Ask {
    pub site: Site,
    /// False when the page only shows an account field so far.
    pub password: bool,
    pub since: Instant,
    /// The entry the user clicked, and whether it should remember the page.
    /// Kept in the request itself, so that approval never carries over to a
    /// later one.
    pub approved: Option<(String, bool)>,
    reply: Sender<FillReply>,
    /// The browser gave up, or time ran out.
    gone: Arc<AtomicBool>,
}

impl Ask {
    #[cfg(test)]
    pub fn for_test(origin: &str) -> (Self, Receiver<FillReply>) {
        let (reply, rx) = channel();
        let (site, since) = (Site::parse(origin).unwrap(), Instant::now());
        (Self { site, password: true, since, approved: None, reply, gone: Arc::default() }, rx)
    }
    pub fn answer(&self, r: FillReply) {
        let _ = self.reply.send(r);
    }
    pub fn gone(&self) -> bool {
        self.gone.load(Ordering::SeqCst)
    }
}

/// Listens on `pipe` for connections made by the program at `bridge`. Any
/// other program that connects is named on `strays`, to be logged.
pub fn start(mut pipe: SinglePipe, bridge: PathBuf, ctx: egui::Context, strays: Sender<String>) -> Receiver<Ask> {
    let (tx, rx) = channel();
    std::thread::spawn(move || loop {
        if pipe.accept().is_err() {
            std::thread::sleep(Duration::from_secs(1));
            continue;
        }
        match pipe.client_path() {
            // Not a security boundary, as a program can tamper with a bridge it
            // started itself. It does keep stray programs from raising prompts.
            Ok(p) if p.as_os_str().eq_ignore_ascii_case(&bridge) => {
                if !serve(&mut pipe, &tx, &ctx) {
                    return;
                }
            }
            other => {
                let _ = strays.send(other.map(|p| p.display().to_string()).unwrap_or_default());
                ctx.request_repaint();
            }
        }
        pipe.disconnect();
    });
    rx
}

/// Returns false once the app is gone.
fn serve(pipe: &mut SinglePipe, tx: &Sender<Ask>, ctx: &egui::Context) -> bool {
    pipe.set_deadline(Duration::from_secs(2));
    let Ok(req) = recv::<FillRequest>(pipe) else { return true };
    let Some(site) = Site::parse(&req.origin) else {
        finish(pipe, &FillReply::Refused);
        return true;
    };
    let (reply, answer) = channel();
    let gone = Arc::new(AtomicBool::new(false));
    let since = Instant::now();
    if tx.send(Ask { site, password: req.password, since, approved: None, reply, gone: gone.clone() }).is_err() {
        return false;
    }
    ctx.request_repaint();
    let reply = loop {
        match answer.recv_timeout(Duration::from_millis(200)) {
            Ok(r) => break r,
            Err(RecvTimeoutError::Disconnected) => break FillReply::Refused,
            Err(RecvTimeoutError::Timeout) if since.elapsed() > DECIDE || !pipe.connected() => {
                break FillReply::Refused
            }
            Err(RecvTimeoutError::Timeout) => {}
        }
    };
    gone.store(true, Ordering::SeqCst);
    ctx.request_repaint();
    finish(pipe, &reply);
    true
}

/// Sends the last message of a connection and lets the client read it, since
/// disconnecting discards whatever is still unread.
fn finish(pipe: &mut SinglePipe, reply: &FillReply) {
    if send(pipe, reply).is_ok() {
        let sent = Instant::now();
        while pipe.connected() && sent.elapsed() < Duration::from_secs(2) {
            std::thread::sleep(Duration::from_millis(20));
        }
    }
}
