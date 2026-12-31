#[cfg(unix)]
#[tokio::main(flavor = "current_thread")]
async fn main() -> std::io::Result<()> {
    meow_billing::account_api::run_collab_directory().await
}

#[cfg(not(unix))]
fn main() {
    panic!("Unix socket required")
}
