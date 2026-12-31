use serde_json::Value;
use std::{
    io::{BufRead, BufReader},
    path::Path,
    process::{Child, Command, Stdio},
};

struct Server(Child);
impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}
fn cli(root: &Path, key: &str) -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_meow-collab"));
    cmd.current_dir(root).args(["--key", key]);
    cmd
}
fn ok(cmd: &mut Command) -> Value {
    let out = cmd.output().unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    serde_json::from_slice(&out.stdout).expect("JSON receipt")
}
fn reject(cmd: &mut Command) {
    let out = cmd.output().unwrap();
    assert!(!out.status.success(), "{out:?}");
}
fn start(root: &Path, peer: &Value, permissions: &[&str]) -> (Server, Value) {
    let mut server = Server(
        cli(root, "receiver")
            .args(["serve", "--allow", peer["id"].as_str().unwrap()])
            .args(permissions)
            .stdout(Stdio::piped())
            .spawn()
            .unwrap(),
    );
    let mut line = String::new();
    BufReader::new(server.0.stdout.take().unwrap())
        .read_line(&mut line)
        .unwrap();
    let info: Value = serde_json::from_str(&line).unwrap();

    (server, info)
}
#[test]
fn paired_devices() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let peer = ok(cli(root, "sender").arg("id"));
    let (_server, info) = start(root, &peer, &["--inbox", "in", "--thumbnails"]);
    let client = |key: &str| {
        let mut cmd = cli(root, key);
        cmd.args([
            "--peer",
            info["id"].as_str().unwrap(),
            "--addr",
            info["addr"].as_str().unwrap(),
        ]);
        cmd
    };
    let bytes = [0, 255, 0, 1, 2, 3];
    std::fs::write(root.join("file"), bytes).unwrap();
    reject(client("stranger").args(["send", "file"]));
    assert_eq!(std::fs::read_dir(root.join("in")).unwrap().count(), 0);
    let file = ok(client("sender").args(["send", "file"]));
    let path = root
        .join("in")
        .join(format!("{}.bin", file["id"].as_str().unwrap()));
    assert_eq!(std::fs::read(path).unwrap(), bytes);
    let sender = || client("sender");
    let wait = |id: &str| {
        for _ in 0..40 {
            let reply = ok(sender().args(["status", id]));
            if !matches!(reply["state"].as_str(), Some("queued" | "running")) {
                return reply["state"].clone();
            }
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
        panic!("worker did not finish")
    };
    let input = image::RgbaImage::from_pixel(640, 360, image::Rgba([39, 42, 190, 0]));
    input.save(root.join("original.png")).unwrap();
    let submitted = ok(sender().args(["submit", "original.png"]));
    let id = submitted["id"].as_str().unwrap();
    assert_eq!(submitted["state"], "queued");
    assert_eq!(wait(id), "completed");
    assert_eq!(ok(sender().args(["cancel", id]))["state"], "completed");
    reject(client("stranger").args(["fetch", id, "--output", "stolen.jpg"]));
    assert!(!root.join("stolen.jpg").exists());
    reject(sender().args(["fetch", id, "--output", "file"]));
    assert_eq!(std::fs::read(root.join("file")).unwrap(), bytes);
    let result = ok(sender().args(["fetch", id, "--output", "thumbnail.jpg"]));
    assert_eq!(result["id"], id);
    let jpeg = std::fs::read(root.join("thumbnail.jpg")).unwrap();
    assert_eq!(
        image::guess_format(&jpeg).unwrap(),
        image::ImageFormat::Jpeg
    );
    let img = image::load_from_memory(&jpeg).unwrap().to_rgb8();
    assert_eq!(img.dimensions(), (320, 180));
    assert!(img.get_pixel(0, 0).0.into_iter().all(|v| v >= 250));
    let jpg = ok(sender().args(["submit", "thumbnail.jpg"]));
    assert_eq!(wait(jpg["id"].as_str().unwrap()), "completed");
    let bad = ok(sender().args(["submit", "file"]));
    let invalid = bad["id"].as_str().unwrap();
    assert_eq!(wait(invalid), "failed");
    reject(sender().args(["fetch", invalid, "--output", "bad.jpg"]));
    assert!(!root.join("bad.jpg").exists());
    reject(sender().args(["cancel", "missing"]));
    // Read the receipt before the submitter drains its QUIC connection.
    // Use a real, large input to keep the decoder busy during cancellation.
    use image::{
        codecs::png::{CompressionType, FilterType, PngEncoder},
        ImageEncoder,
    };
    let png = std::fs::File::create(root.join("large.png")).unwrap();
    PngEncoder::new_with_quality(png, CompressionType::Default, FilterType::NoFilter)
        .write_image(
            &vec![30; 4000 * 4000 * 3],
            4000,
            4000,
            image::ExtendedColorType::Rgb8,
        )
        .unwrap();
    assert!(
        std::fs::metadata(root.join("large.png")).unwrap().len() <= meow_collab::wire::INPUT as u64
    );
    let mut submit = sender()
        .args(["submit", "large.png"])
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut input = String::new();
    BufReader::new(submit.stdout.take().unwrap())
        .read_line(&mut input)
        .unwrap();
    let task: Value = serde_json::from_str(&input).unwrap();
    let id = task["id"].as_str().unwrap();
    let mut progress = sender()
        .args(["status", id])
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut line = String::new();
    BufReader::new(progress.stdout.take().unwrap())
        .read_line(&mut line)
        .unwrap();
    assert_eq!(
        serde_json::from_str::<Value>(&line).unwrap()["state"],
        "running"
    );
    let cancelled = ok(sender().args(["cancel", id]));
    assert!(progress.wait().unwrap().success());
    assert!(submit.wait().unwrap().success());
    assert_eq!(cancelled["state"], "cancelled");
    assert_eq!(ok(sender().args(["cancel", id]))["state"], "cancelled");
    assert_eq!(wait(id), "cancelled");
    reject(sender().args(["fetch", id, "--output", "cancelled.jpg"]));
    assert!(!root.join("cancelled.jpg").exists());
    assert_eq!(std::fs::read_dir(root.join("in")).unwrap().count(), 1);
}

#[tokio::test]
async fn permissions_are_independent() {
    use meow_collab::{Client, Reply};
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let peer = ok(cli(root, "sender").arg("id"));
    reject(cli(root, "receiver").args(["serve", "--allow", peer["id"].as_str().unwrap()]));
    for (permissions, files) in [
        (&["--inbox", "in"][..], true),
        (&["--thumbnails"][..], false),
    ] {
        let (_server, info) = start(root, &peer, permissions);
        let key = iroh::SecretKey::from_bytes(
            &meow_iroh::edge::load_or_create_secret(&root.join("sender")).unwrap(),
        );
        let client = Client::bind(
            key,
            "127.0.0.1:0".parse().unwrap(),
            info["id"].as_str().unwrap().parse().unwrap(),
            info["addr"].as_str().unwrap().parse().unwrap(),
        )
        .await
        .unwrap();
        assert_eq!(
            matches!(client.send(b"file").await, Ok(Reply::Saved { .. })),
            files
        );
        assert_eq!(
            matches!(client.submit(b"unsupported").await, Ok(Reply::Task { .. })),
            !files
        );
        client.close().await;
    }
    assert_eq!(std::fs::read_dir(root.join("in")).unwrap().count(), 1);
}
