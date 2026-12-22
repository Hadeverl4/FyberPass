#![cfg_attr(not(feature = "dev"), windows_subsystem = "windows")]

mod app;
mod client;
mod fill;
mod sheet;
mod sys;

use client::{Client, Stream};
use eframe::egui;
use std::os::windows::io::OwnedHandle;

/// The connection to the vault, and an event set when the user opens the app
/// again while it is already running.
type Setup = (Box<dyn Stream>, Option<OwnedHandle>);

#[cfg(not(feature = "dev"))]
fn setup() -> Option<Setup> {
    let mut args = std::env::args().skip(1).map(|a| a.parse::<usize>());
    let (pipe, show) = (args.next()?.ok()?, args.next()?.ok()?);
    let pipe = sys::inherited_pipe(pipe)?;
    Some((Box::new(pipe), Some(sys::inherited_event(show)?)))
}

#[cfg(feature = "dev")]
fn setup() -> Option<Setup> {
    Some((Box::new(client::in_process(std::env::temp_dir().join("FyberPass-dev"))), None))
}

/// Fails if another program holds the pipe's name; filling is then off, but
/// everything else works.
#[cfg(not(feature = "dev"))]
fn browser_requests(
    ctx: &egui::Context,
    strays: std::sync::mpsc::Sender<String>,
) -> std::io::Result<std::sync::mpsc::Receiver<fill::Ask>> {
    let pipe = fyber_win::SinglePipe::bind(&fyber_win::fill_pipe_name()?)?;
    let bridge = std::env::current_exe()?.with_file_name("fyberpass-bridge.exe");
    Ok(fill::start(pipe, bridge, ctx.clone(), strays))
}

fn main() {
    let hardened = fyber_win::harden(false).and_then(|()| fyber_win::forbid_children());
    if let Err(e) = hardened {
        fyber_win::message_box(&format!("Không bật được lớp bảo vệ tiến trình nên FyberPass sẽ không chạy.\n\n{e}"));
        return;
    }
    let Some((stream, show)) = setup() else {
        fyber_win::message_box("Hãy mở ứng dụng bằng biểu tượng FyberPass trong Start menu.");
        return;
    };
    let icon = eframe::icon_data::from_png_bytes(include_bytes!("../../../assets/icon.png")).unwrap_or_default();
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_title("FyberPass")
            .with_icon(icon)
            .with_inner_size([940.0, 620.0])
            .with_min_inner_size([720.0, 480.0])
            .with_drag_and_drop(false),
        centered: true,
        ..Default::default()
    };
    let res = eframe::run_native(
        "FyberPass",
        options,
        Box::new(move |cc| {
            // Screenshots, recorders and screen sharing do not see the window. On
            // until the vault reports that the user turned it off.
            let window = cc.winit_window().ok_or("no window")?.clone();
            let protect = move |on| window.set_content_protected(on && cfg!(not(feature = "dev")));
            protect(true);
            app::style(&cc.egui_ctx);
            if let Some(ev) = show {
                let ctx = cc.egui_ctx.clone();
                std::thread::spawn(move || {
                    while sys::wait(&ev) {
                        ctx.send_viewport_cmd(egui::ViewportCommand::Minimized(false));
                        ctx.send_viewport_cmd(egui::ViewportCommand::Focus);
                        ctx.request_repaint();
                    }
                });
            }
            let app = app::App::new(Client::start(stream, cc.egui_ctx.clone()), Box::new(protect));
            #[cfg(not(feature = "dev"))]
            let app = {
                let (tx, rx) = std::sync::mpsc::channel();
                app.with_fills(browser_requests(&cc.egui_ctx, tx)).with_strays(rx)
            };
            Ok(Box::new(app))
        }),
    );
    if let Err(e) = res {
        fyber_win::message_box(&format!("Không mở được cửa sổ.\n\n{e}"));
    }
}
