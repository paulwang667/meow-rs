//! Standalone witness for isolated P3 deployments. No ledger or controller credentials.
#[cfg(unix)]
fn main() -> std::io::Result<()> {
    use meow_billing::geo_ops::witness::Witness;
    use std::path::Path;
    let args: Vec<_> = std::env::args().collect();
    const USAGE: &str = "usage: geo_witness init DIR | init-from DIR SNAPSHOT SHA256 | verify DIR | verify-backup DIR KEYFILE | serve DIR SOCKET | export-tail DIR BASE TARGET FILE | rebuild DIR BASE TARGET FILE NEW_DIR";
    match args.as_slice() {
        [_, op, root, base, target, tail] if op == "export-tail" => {
            Witness::export_tail(Path::new(root), base, target, Path::new(tail))
        }
        [_, op, root, base, target, tail, dest] if op == "rebuild" => Witness::rebuild(
            Path::new(root),
            base,
            target,
            Path::new(tail),
            Path::new(dest),
        ),
        [_, op, root] if op == "init" => Witness::init(Path::new(root)),
        [_, op, root, snapshot, pin] if op == "init-from" => {
            Witness::init_from(Path::new(root), Path::new(snapshot), pin)
        }
        [_, op, root, key] if op == "verify-backup" => {
            let (seq, head) = Witness::verify_backup(Path::new(root), Path::new(key))?;
            println!("seq={seq} head={head}");
            Ok(())
        }
        [_, op, root] if op == "verify" => {
            let w = Witness::open(Path::new(root))?;
            println!("seq={} head={}", w.sequence(), w.checkpoint());
            Ok(())
        }
        [_, op, root, socket] if op == "serve" => {
            let mut w = Witness::open(Path::new(root))?;
            let listener = w.bind(Path::new(socket))?;
            loop {
                w.accept(&listener)?;
            }
        }
        _ => Err(std::io::Error::other(USAGE)),
    }
}
#[cfg(not(unix))]
fn main() {
    panic!("geo_witness requires a Unix socket")
}
