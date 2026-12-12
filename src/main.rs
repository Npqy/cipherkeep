mod clipboard;
mod crypto;
mod gui;
mod signals;
mod storage;
mod vault;

use eframe::egui;

fn main() -> eframe::Result {
    disable_core_dumps();
    if let Some(exit_code) = clipboard::run_helper_if_requested() {
        std::process::exit(exit_code);
    }
    signals::install_shutdown_handlers();
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_title("CipherKeep")
            .with_inner_size([1080.0, 720.0])
            .with_min_inner_size([760.0, 520.0]),
        ..Default::default()
    };

    eframe::run_native(
        "CipherKeep",
        options,
        Box::new(|cc| Ok(Box::new(gui::CipherKeepApp::new(cc)))),
    )
}

fn disable_core_dumps() {
    #[cfg(unix)]
    {
        let limit = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        // SAFETY: `limit` is a valid rlimit structure for this process.
        unsafe {
            libc::setrlimit(libc::RLIMIT_CORE, &limit);
            #[cfg(target_os = "linux")]
            libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0);
        }
    }
}
