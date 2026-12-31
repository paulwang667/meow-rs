fn main() {
    // Packaging helper: emit a standard macOS .iconset from the same brand
    // recipe used by the native window and tray icon.
    let args: Vec<String> = std::env::args().collect();
    if args.len() == 2 && args[1] == "worker" {
        if meow_collab::jobs::worker().is_err() {
            std::process::exit(1);
        }
        return;
    }
    if args.len() == 3 && args[1] == "--export-iconset" {
        let dir = std::path::Path::new(&args[2]);
        if let Err(err) = meow_edge_gui::brand::export_iconset(dir) {
            eprintln!("failed to export iconset: {err}");
            std::process::exit(1);
        }
        return;
    }
    meow_edge_gui::run();
}
