#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use std::path::PathBuf;

use cryptosneaker::app::CryptoSneakerApp;

fn main() -> eframe::Result {
    let vault_dir = std::env::args_os()
        .nth(1)
        .map(PathBuf::from)
        .unwrap_or_else(|| std::env::current_dir().unwrap_or_else(|_| PathBuf::from(".")));

    if let Err(error) = std::fs::create_dir_all(&vault_dir) {
        eprintln!("Cannot open vault folder {}: {error}", vault_dir.display());
        return Ok(());
    }

    let options = eframe::NativeOptions {
        viewport: eframe::egui::ViewportBuilder::default()
            .with_title("CryptoSneaker")
            .with_inner_size([1120.0, 760.0])
            .with_min_inner_size([860.0, 560.0]),
        ..Default::default()
    };

    eframe::run_native(
        "CryptoSneaker",
        options,
        Box::new(move |cc| Ok(Box::new(CryptoSneakerApp::new(cc, vault_dir)))),
    )
}
