//! Render a sample offline invitation poster for design review.
//! Usage: cargo run -p meow-edge-gui --example render_poster -- [join-url] [output.png]

use std::path::Path;

fn main() {
    let url = std::env::args().nth(1).unwrap_or_else(|| {
        "https://www.ai4opc.com.cn/join/inv-0000000000000000000000000000000000000000".to_owned()
    });
    let out = std::env::args()
        .nth(2)
        .unwrap_or_else(|| "/tmp/meow-invite-poster.png".to_owned());
    meow_edge_gui::poster::write_poster_png(&url, Path::new(&out)).expect("render invitation poster");
    println!("{out}");
}
