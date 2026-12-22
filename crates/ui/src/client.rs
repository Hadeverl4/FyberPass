//! Talks to the vault on a worker thread, so deriving keys never freezes the UI.

use eframe::egui;
use fyber_core::proto::{recv, send, Request, Response};
use std::io::{self, Read, Write};
use std::sync::mpsc::{channel, Receiver, Sender};

pub trait Stream: Read + Write + Send {}
impl<T: Read + Write + Send> Stream for T {}

/// What a reply is for.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Tag {
    Status,
    Touch,
    Capture,
    /// Creating or unlocking the vault.
    Open,
    Lock,
    Select,
    DeleteVault,
    List,
    Get,
    Save,
    AddAll,
    /// Fetching the entry the user approved for the browser.
    Fill,
    /// Remembering the page's address in that entry.
    Bind,
    Delete,
    ChangePassword,
    Export,
    Import,
    Journal,
    JournalSeen,
    Report,
}

pub struct Client {
    tx: Sender<(Tag, Request)>,
    rx: Receiver<(Tag, io::Result<Response>)>,
}

impl Client {
    pub fn start(mut stream: Box<dyn Stream>, ctx: egui::Context) -> Self {
        let (tx, jobs) = channel::<(Tag, Request)>();
        let (done, rx) = channel();
        std::thread::spawn(move || {
            for (tag, req) in jobs {
                let res = send(&mut stream, &req).and_then(|()| recv(&mut stream));
                drop(req);
                let failed = res.is_err();
                let gone = done.send((tag, res)).is_err();
                ctx.request_repaint();
                if failed || gone {
                    return;
                }
            }
        });
        Self { tx, rx }
    }

    pub fn ask(&self, tag: Tag, req: Request) {
        // Fails only after an I/O error, which has been reported by then.
        let _ = self.tx.send((tag, req));
    }

    pub fn poll(&self) -> Option<(Tag, io::Result<Response>)> {
        self.rx.try_recv().ok()
    }
}

#[cfg(any(test, feature = "dev"))]
pub fn in_process(dir: std::path::PathBuf) -> impl Stream {
    struct Duplex(io::PipeReader, io::PipeWriter);
    impl Read for Duplex {
        fn read(&mut self, b: &mut [u8]) -> io::Result<usize> {
            self.0.read(b)
        }
    }
    impl Write for Duplex {
        fn write(&mut self, b: &[u8]) -> io::Result<usize> {
            self.1.write(b)
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }
    std::fs::create_dir_all(&dir).unwrap();
    let (r1, w1) = io::pipe().unwrap();
    let (r2, w2) = io::pipe().unwrap();
    std::thread::spawn(move || {
        let s = fyber_core::server::Server::new(dir, Default::default(), std::time::Duration::from_secs(300));
        s.serve(&mut Duplex(r1, w2), "S-1-5-21-0")
    });
    Duplex(r2, w1)
}
