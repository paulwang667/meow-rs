//! Standalone witness for isolated P3 deployments. No ledger or controller credentials.
#[cfg(unix)]
fn main() -> std::io::Result<()> {
    use meow_billing::geo_ops::witness::Witness;
    use std::path::Path;
    let args: Vec<_> = std::env::args().collect();
    match args.as_slice() {
        [_, op, root] if op == "init" => Witness::init(Path::new(root)),
        [_,op,root,snapshot,pin] if op=="init-from"=>Witness::init_from(Path::new(root),Path::new(snapshot),pin),
        [_,op,root,key] if op=="verify-backup"=>{
            let (seq,head)=Witness::verify_backup(Path::new(root),Path::new(key))?;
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
        _ => Err(std::io::Error::other(
            "usage: geo_witness init DIR | init-from DIR SNAPSHOT SHA256 | verify DIR | verify-backup DIR KEYFILE | serve DIR SOCKET",
        )),
    }
}
#[cfg(not(unix))]
fn main() {
    panic!("geo_witness requires a Unix socket")
}
