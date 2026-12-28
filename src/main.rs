#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use std::path::PathBuf;

use ciphersneaker::app::CipherSneakerApp;
use ciphersneaker::win_security::{
    apply_process_mitigations, observe_window_message, SessionEvents,
};
use winit::platform::windows::EventLoopBuilderExtWindows;

fn main() -> eframe::Result {
    let vault_dir = std::env::args_os()
        .nth(1)
        .map(PathBuf::from)
        .unwrap_or_else(|| std::env::current_dir().unwrap_or_else(|_| PathBuf::from(".")));

    if let Err(error) = std::fs::create_dir_all(&vault_dir) {
        eprintln!("Cannot open vault folder {}: {error}", vault_dir.display());
        return Ok(());
    }

    let session_events = SessionEvents::new();
    let hook_events = session_events.clone();
    let mut options = eframe::NativeOptions {
        viewport: eframe::egui::ViewportBuilder::default()
            .with_title("CipherSneaker")
            .with_inner_size([1120.0, 760.0])
            .with_min_inner_size([860.0, 560.0]),
        renderer: eframe::Renderer::Wgpu,
        ..Default::default()
    };
    options.event_loop_builder = Some(Box::new(move |builder| {
        builder.with_msg_hook(move |message| {
            // SAFETY: winit supplies a valid MSG pointer for this callback and
            // retains ownership of the message for the duration of the call.
            unsafe { observe_window_message(message, &hook_events) };
            false
        });
    }));

    eframe::run_native(
        "CipherSneaker",
        options,
        Box::new(move |cc| {
            let mitigations = apply_process_mitigations();
            if !mitigations.all_applied() {
                eprintln!(
                    "Required process mitigations are unavailable (dynamic code blocked: {}, extension points disabled: {})",
                    mitigations.dynamic_code_blocked, mitigations.extension_points_disabled
                );
                return Err("required process mitigations are unavailable".into());
            }
            Ok(Box::new(CipherSneakerApp::new(
                cc,
                vault_dir,
                session_events,
            )))
        }),
    )
}
