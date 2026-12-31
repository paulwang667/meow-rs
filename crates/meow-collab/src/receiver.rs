use crate::{
    jobs::{new_id, Jobs},
    wire::{self, Reply, Request},
};
use anyhow::{bail, ensure, Context, Result};
use iroh::{endpoint::RecvStream, Endpoint, EndpointId};
use std::{
    io::Write,
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicUsize, Ordering},
        Arc,
    },
    time::Duration,
};
use tokio::{sync::Semaphore, time::timeout};
pub fn save(dest: &Path, data: &[u8]) -> Result<()> {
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

pub(crate) struct Receiver {
    pub(crate) transfers: parking_lot::Mutex<crate::transfer::Transfers>,
    pub(crate) files: parking_lot::Mutex<Vec<serde_json::Value>>,
    pub(crate) closed: tokio::sync::watch::Sender<bool>,
    inbox: Option<PathBuf>,
    remaining: AtomicUsize,
    pub(crate) jobs: Option<Arc<Jobs>>,
    uploads: Semaphore,
}
impl Receiver {
    pub(crate) fn new(inbox: Option<PathBuf>, thumbnails: bool) -> Result<Arc<Self>> {
        Self::open(inbox, thumbnails, false)
    }
    pub(crate) fn open(
        inbox: Option<PathBuf>,
        thumbnails: bool,
        restore: bool,
    ) -> Result<Arc<Self>> {
        if let Some(dir) = &inbox {
            std::fs::create_dir_all(dir)?;
            ensure!(dir.is_dir(), "invalid inbox");
        }
        let remaining = AtomicUsize::new(256 << 20);
        let (transfers, files) = if let (Some(dir), true) = (&inbox, restore) {
            crate::transfer::Transfers::restore(dir, &remaining)?
        } else {
            Default::default()
        };
        Ok(Arc::new(Self {
            files: parking_lot::Mutex::new(files),
            transfers: parking_lot::Mutex::new(transfers),
            closed: tokio::sync::watch::channel(false).0,
            inbox,
            remaining,
            jobs: thumbnails.then(Jobs::new),
            uploads: Semaphore::new(2),
        }))
    }
    pub(crate) fn stop(&self) {
        self.closed.send_replace(true);
        if let Some(j) = &self.jobs {
            j.stop_all();
        }
    }

    async fn dispatch(self: &Arc<Self>, rx: &mut RecvStream) -> Result<(Reply, Vec<u8>)> {
        let request: Request = wire::header(rx).await?;
        let response = match request {
            Request::Probe => {
                wire::payload(rx, None, 0).await?;
                Reply::Ready
            }
            operation @ (Request::Resume { .. } | Request::Append { .. }) => {
                let dir = self.inbox.clone().context("file delivery disabled")?;
                let _permit = self.uploads.try_acquire().context("busy")?;
                let (file, chunk) = match operation {
                    Request::Resume { file } => {
                        wire::payload(rx, None, 0).await?;
                        (file, None)
                    }
                    Request::Append {
                        file,
                        offset,
                        chunk,
                    } => {
                        let body = wire::payload(rx, Some(&chunk), wire::CHUNK).await?;
                        (file, Some((offset, body)))
                    }
                    _ => unreachable!(),
                };
                let owner = Arc::clone(self);
                tokio::task::spawn_blocking(move||{
                    let ack=owner.transfers.lock().receive(&dir,&owner.remaining,file,chunk)?;
                    if let Reply::Saved{id,file}=&ack{
                        let mut records=owner.files.lock();
                        if !records.iter().any(|f|f["id"]==*id){
                            records.push(serde_json::json!({"id":id,"bytes":file.bytes,"sha256":file.sha256}));
                        }
                    }
                    Ok::<_,anyhow::Error>(ack)
                }).await??
            }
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
                self.files
                    .lock()
                    .push(serde_json::json!({"id":id,"bytes":file.bytes,"sha256":file.sha256}));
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
                    _ => unreachable!(),
                }
            }
        };
        Ok((response, Vec::new()))
    }
}

pub async fn serve(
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
    let receiver = Receiver::new(inbox, thumbnails)?;
    let addr = ep
        .bound_sockets()
        .into_iter()
        .next()
        .context("missing local address")?;
    println!(
        "{}",
        serde_json::json!({"id":ep.id().to_string(),"addr":addr,"files":receiver.inbox.is_some(),"thumbnails":thumbnails})
    );
    tokio::select! {
        _=tokio::signal::ctrl_c()=>{},
        _=accept(ep,||Some((allow,Arc::clone(&receiver))))=>{},
    }
    receiver.stop();
    Ok(())
}

pub(crate) async fn accept(
    ep: &Endpoint,
    current: impl Fn() -> Option<(EndpointId, Arc<Receiver>)>,
) {
    let slots = Arc::new(Semaphore::new(8));
    let mut tick = tokio::time::interval(Duration::from_secs(5));
    loop {
        let incoming = tokio::select! {

            _=tick.tick()=>{if let Some((_,r))=current(){if let Some(j)=&r.jobs{j.expire();}}continue;},
            value=ep.accept()=>match value {Some(v)=>v,None=>break},
        };
        let Ok(permit) = Arc::clone(&slots).try_acquire_owned() else {
            incoming.refuse();
            continue;
        };
        let Some((allow, service)) = current() else {
            incoming.refuse();
            continue;
        };
        let mut closed = service.closed.subscribe();
        tokio::spawn(async move {
            let _permit = permit;
            tokio::select! {
            _=closed.wait_for(|s|*s)=>{},
            _=timeout(Duration::from_secs(45), async move {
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
            })=>{} }
        });
    }
}

#[test]
fn manual_inbox_does_not_reopen_another_peers_checkpoints() {
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("unrelated.checkpoint");
    std::fs::write(&path, b"another session").unwrap();
    let receiver = Receiver::new(Some(root.path().to_owned()), false).unwrap();
    assert!(receiver.transfers.lock().snapshot().is_empty());
    assert_eq!(std::fs::read(path).unwrap(), b"another session");
}
