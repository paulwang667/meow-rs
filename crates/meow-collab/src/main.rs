mod jobs;
use anyhow::{bail, ensure, Context, Result};
use clap::{Parser, Subcommand};
use iroh::{endpoint::RecvStream, Endpoint, EndpointId, SecretKey};
use jobs::{new_id, Jobs};
use meow_collab::{wire, Client};
use std::{
    io::Write,
    net::SocketAddr,
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicUsize, Ordering},
        Arc,
    },
    time::Duration,
};
use tokio::{io::AsyncReadExt, sync::Semaphore, time::timeout};
use wire::{Reply, Request};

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

fn save(dest: &Path, data: &[u8]) -> Result<()> {
    let parent = dest
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let mut file = tempfile::NamedTempFile::new_in(parent)?;
    file.write_all(data)?;
    file.as_file().sync_all()?;
    file.persist_noclobber(dest)?;
    Ok(())
}

struct Receiver {
    inbox: Option<PathBuf>,
    remaining: AtomicUsize,
    jobs: Option<Arc<Jobs>>,
    uploads: Semaphore,
}
impl Receiver {
    async fn dispatch(&self, rx: &mut RecvStream) -> Result<(Reply, Vec<u8>)> {
        let request: Request = wire::header(rx).await?;
        let response = match request {
            Request::Send { file } => {
                let dir = self.inbox.as_ref().context("file delivery disabled")?;
                let _permit = self.uploads.try_acquire().context("busy")?;
                let bytes = wire::payload(rx, Some(&file), wire::FILE).await?;
                let cost = bytes.len().max(1 << 20);
                self.remaining
                    .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |n| {
                        n.checked_sub(cost)
                    })
                    .map_err(|_| anyhow::anyhow!("inbox session quota reached"))?;
                let id = new_id();
                let path = dir.join(format!("{id}.bin"));
                tokio::task::spawn_blocking(move || save(&path, &bytes))
                    .await?
                    .context("inbox write failed")?;
                Reply::Saved { id, file }
            }
            request => {
                let jobs = self.jobs.as_ref().context("tasks disabled")?;
                jobs.expire();
                if !matches!(request, Request::Thumbnail { .. }) {
                    wire::payload(rx, None, 0).await?;
                }
                match request {
                    Request::Thumbnail { image } => {
                        let _permit = self.uploads.try_acquire().context("busy")?;
                        let bytes = wire::payload(rx, Some(&image), wire::INPUT).await?;
                        jobs.submit(bytes)?
                    }
                    Request::Status { id } => jobs.status(id)?,
                    Request::Cancel { id } => jobs.cancel(id).await?,
                    Request::Fetch { id } => return jobs.fetch(id),
                    Request::Send { .. } => unreachable!(),
                }
            }
        };
        Ok((response, Vec::new()))
    }
}

async fn serve(
    ep: &Endpoint,
    allow: EndpointId,
    inbox: Option<PathBuf>,
    thumbnails: bool,
) -> Result<()> {
    ensure!(
        inbox.is_some() || thumbnails,
        "enable --inbox or --thumbnails"
    );
    ensure!(allow != ep.id(), "use distinct device keys");
    if let Some(dir) = &inbox {
        std::fs::create_dir_all(dir)?;
        ensure!(dir.is_dir(), "invalid inbox");
    }
    let receiver = Arc::new(Receiver {
        inbox,
        remaining: AtomicUsize::new(256 << 20),
        jobs: thumbnails.then(Jobs::new),
        uploads: Semaphore::new(2),
    });
    let addr = ep
        .bound_sockets()
        .into_iter()
        .next()
        .context("missing local address")?;
    println!(
        "{}",
        serde_json::json!({"id":ep.id().to_string(),"addr":addr,"files":receiver.inbox.is_some(),"thumbnails":thumbnails})
    );
    let slots = Arc::new(Semaphore::new(8));
    let mut tick = tokio::time::interval(Duration::from_secs(5));
    loop {
        let incoming = tokio::select! {
            _=tokio::signal::ctrl_c()=>break,
            _=tick.tick()=>{if let Some(j)=&receiver.jobs{j.expire();}continue;},
            value=ep.accept()=>match value {Some(v)=>v,None=>break},
        };
        let Ok(permit) = Arc::clone(&slots).try_acquire_owned() else {
            incoming.refuse();
            continue;
        };
        let service = Arc::clone(&receiver);
        tokio::spawn(async move {
            let _permit = permit;
            let _ = timeout(Duration::from_secs(45), async move {
                let conn = incoming.await?;
                if conn.remote_id() != allow {
                    conn.close(1u32.into(), b"unpaired");
                    bail!("unpaired");
                }
                let (mut tx, mut rx) = conn.accept_bi().await?;
                let (reply, data) = service.dispatch(&mut rx).await.unwrap_or_else(|err| {
                    (
                        Reply::Error {
                            reason: err.to_string(),
                        },
                        Vec::new(),
                    )
                });
                wire::write(&mut tx, &reply, &data).await?;
                tx.stopped().await?;
                Ok::<_, anyhow::Error>(())
            })
            .await;
        });
    }
    Ok(())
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
