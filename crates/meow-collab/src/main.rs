use anyhow::{ensure, Context, Result};
use clap::{Parser, Subcommand};
use iroh::SecretKey;
use meow_collab::{
    jobs,
    receiver::{save, serve},
    wire, Client,
};
use std::{net::SocketAddr, path::PathBuf};
use tokio::io::AsyncReadExt;
#[derive(Parser)]
#[command(about = "Private iroh collaboration between explicitly paired devices")]
struct Cli {
    /// Dedicated local collaboration identity (created on first use).
    #[arg(long, global = true)]
    key: Option<PathBuf>,
    /// Receiver public key, required for outgoing requests.
    #[arg(long)]
    peer: Option<String>,
    /// Receiver private IPv4 address and UDP port.
    #[arg(long)]
    addr: Option<SocketAddr>,
    /// Local loopback or private IPv4 address and port.
    #[arg(long, global = true, default_value = "127.0.0.1:0")]
    bind: SocketAddr,
    #[command(subcommand)]
    action: Action,
}
#[derive(Subcommand)]
enum Action {
    Id,
    /// Open a local panel. Use a private profile to resume account transfers.
    Panel {
        #[arg(long)]
        profile: Option<PathBuf>,
    },
    /// Allow this one sender until Ctrl-C. Enable at least one permission.
    Serve {
        #[arg(long)]
        allow: String,
        #[arg(long)]
        inbox: Option<PathBuf>,
        #[arg(long)]
        thumbnails: bool,
    },
    Send {
        file: PathBuf,
    },
    /// Generate a JPEG thumbnail of one JPEG or PNG.
    Submit {
        image: PathBuf,
    },
    Status {
        id: String,
    },
    Cancel {
        id: String,
    },
    Fetch {
        id: String,
        #[arg(long)]
        output: PathBuf,
    },
    #[command(hide = true)]
    Worker,
}

async fn read(path: PathBuf, limit: usize) -> Result<Vec<u8>> {
    let file = tokio::fs::File::open(path).await?;
    let meta = file.metadata().await?;
    ensure!(
        meta.is_file() && meta.len() <= limit as u64,
        "expected a regular file up to {limit} bytes"
    );
    let mut bytes = Vec::new();
    file.take(limit as u64 + 1).read_to_end(&mut bytes).await?;
    ensure!(bytes.len() <= limit, "file too large");
    Ok(bytes)
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<()> {
    let cli = Cli::parse();
    if matches!(cli.action, Action::Worker) {
        return jobs::worker();
    }
    if let Action::Panel { ref profile } = cli.action {
        let (url, panel) = if let Some(dir) = profile {
            meow_collab::panel::persistent(cli.bind, dir).await?
        } else {
            meow_collab::panel::start(cli.bind, &std::env::temp_dir()).await?
        };
        println!("{url}");
        tokio::signal::ctrl_c().await?;
        drop(panel);
        return Ok(());
    }
    let path = cli.key.context("provide --key PATH")?;
    if !path.try_exists()? {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        save(&path, &SecretKey::generate().to_bytes())?;
    }
    let key = SecretKey::from_bytes(&meow_iroh::edge::load_or_create_secret(&path)?);
    match cli.action {
        Action::Id => {
            println!("{}", serde_json::json!({"id":key.public().to_string()}));
        }
        Action::Serve {
            allow,
            inbox,
            thumbnails,
        } => {
            let allow = meow_iroh::parse_endpoint_id(&allow)?;
            let ep = meow_collab::listen(key, cli.bind).await?;
            let result = serve(&ep, allow, inbox, thumbnails).await;
            ep.close().await;
            result?;
        }
        action => {
            let peer = meow_iroh::parse_endpoint_id(&cli.peer.context("provide --peer")?)?;
            let addr = cli.addr.context("provide --addr")?;
            let client = Client::bind(key, cli.bind, peer, addr).await?;
            let reply = match action {
                Action::Send { file } => client.send(&read(file, wire::FILE).await?).await?,
                Action::Submit { image } => client.submit(&read(image, wire::INPUT).await?).await?,
                Action::Status { id } => client.status(id).await?,
                Action::Cancel { id } => client.cancel(id).await?,
                Action::Fetch { id, output } => {
                    let (receipt, bytes) = client.fetch(id).await?;
                    save(&output, &bytes)?;
                    receipt
                }
                _ => unreachable!(),
            };
            println!("{}", serde_json::to_string(&reply)?);
            client.close().await;
        }
    }
    Ok(())
}
