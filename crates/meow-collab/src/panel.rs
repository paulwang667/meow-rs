//! Local UI adapter. LAN peers speak only the authenticated collaboration ALPN.
use crate::{
    jobs::new_id,
    receiver::{accept, Receiver},
    wire, Client,
};
use anyhow::{bail, ensure, Context, Result};
use axum::{
    body::to_bytes,
    extract::{Request, State},
    http::{header, StatusCode},
    response::{Html, IntoResponse, Response},
    routing::{get, post},
    Json, Router,
};
use iroh::{EndpointId, SecretKey};
use parking_lot::Mutex;
use serde_json::json;
use std::{net::SocketAddr, path::Path, sync::Arc};
use tokio::task::JoinHandle;

use crate::directory::Directory;
struct Link {
    history: Mutex<std::collections::VecDeque<serde_json::Value>>,
    account_device: Option<(String, String)>, // device id and trust partition
    peer: EndpointId,
    code: String,
    nonce: String,
    client: Arc<Client>,
    receiver: Arc<Receiver>,
    folder: std::path::PathBuf,
    _temp: tempfile::TempDir,
}
impl Link {
    fn validate_id(&self, id: &str) -> Result<()> {
        ensure!(
            id.len() == 32 && id.bytes().all(|b| b.is_ascii_hexdigit()),
            "invalid ID"
        );
        Ok(())
    }
}

struct App {
    secret: String,
    host: String,
    key: SecretKey,
    bind: SocketAddr,
    code: String,
    root: tempfile::TempDir,
    profile: Option<std::path::PathBuf>,
    _lock: Option<std::fs::File>,
    active: Mutex<Option<Arc<Link>>>,
    directory: tokio::sync::Mutex<Option<Directory>>,
}

impl App {
    fn unlink(&self) {
        if let Some(link) = self.active.lock().take() {
            link.receiver.stop();
        }
    }
    fn check_trust(&self, dir: &Directory) {
        let mut active = self.active.lock();
        if active.as_ref().is_some_and(|l| {
            l.account_device.as_ref().is_some_and(|(id, partition)| {
                !dir.allows(id, &l.code) || dir.storage_id(id).ok().as_ref() != Some(partition)
            })
        }) {
            if let Some(link) = active.take() {
                link.receiver.stop();
            }
        }
    }
    async fn handle(&self, req: Request) -> Result<Response> {
        let headers = req.headers().clone();
        let field = |name: &str| {
            headers
                .get(name)
                .and_then(|v| v.to_str().ok())
                .unwrap_or("")
                .to_owned()
        };
        let op = field("x-op");
        let nonce = field("x-session");
        let id = field("x-id");
        if op == "associate" {
            let registration = serde_json::from_slice(&to_bytes(req.into_body(), 2048).await?)?;
            let mut guard = self.directory.lock().await;
            ensure!(
                guard.is_none() && self.active.lock().is_none(),
                "请先结束已有会话"
            );
            *guard = Some(Directory::claim(registration, &self.code, &self.key).await?);
            return Ok(Json(json!({})).into_response());
        }
        if matches!(op.as_str(), "directory" | "trust" | "untrust" | "leave") {
            let mut guard = self.directory.lock().await;
            if op == "leave" {
                if let Some(d) = guard.take() {
                    self.unlink();
                    let _ = d.post(json!({"action":"leave"})).await;
                }
                return Ok(Json(json!({})).into_response());
            }
            if let Some(d) = guard.as_mut() {
                if op != "directory" {
                    d.sync(json!({"action":"trust","id":id,"allow":op=="trust"}))
                        .await?;
                    self.check_trust(d);
                }
                return Ok(Json(json!({"linked":true,"devices":d.devices,"active":self.active.lock().is_some()})).into_response());
            }
            return Ok(Json(json!({"linked":false,"devices":[]})).into_response());
        }
        if op == "info" {
            let active = self.active.lock();
            return Ok(Json(
                json!({"code":self.code,"compute":!cfg!(target_os="android"),
                "session":active.as_ref().map(|l|&l.nonce),"peer":active.as_ref().map(|l|&l.code)}),
            )
            .into_response());
        }
        if op == "pair" {
            let code = field("x-peer");
            let mut guard = self.directory.lock().await;
            ensure!(self.active.lock().is_none(), "disconnect first");
            let account_device = if let Some(d) = guard.as_mut() {
                d.sync(json!({"action":"sync"})).await?;
                ensure!(d.allows(&id, &code), "双方尚未互相信任");
                let partition = d.storage_id(&id)?;
                Some((id, partition))
            } else {
                ensure!(id.is_empty(), "请重新关联账户");
                None
            };
            let compute = field("x-compute") == "1";
            let files = field("x-files") == "1";
            let (peer, socket) = code.split_once('@').context("invalid device code")?;
            let peer = meow_iroh::parse_endpoint_id(peer)?;
            let addr = socket.parse::<SocketAddr>()?;
            let relay = field("x-relay") == "1";
            let client = Arc::new(if relay {
                ensure!(account_device.is_some(), "跨网络中继仅供同账户互信设备");
                Client::relay(self.key.clone(), peer).await?
            } else {
                Client::bind(self.key.clone(), self.bind, peer, addr).await?
            });
            let temp = tempfile::tempdir_in(self.root.path())?;
            let folder = match (&self.profile, &account_device) {
                (Some(root), Some((_, partition))) => root.join(partition),
                _ => temp.path().to_owned(),
            };
            std::fs::create_dir_all(&folder)?;
            let history = crate::durable::history(&folder.join("history.json"))?;
            ensure!(
                !compute || !cfg!(target_os = "android"),
                "desktop executor required"
            );
            let inbox = files.then(|| folder.join("inbox"));
            let restore = self.profile.is_some() && account_device.is_some();
            let receiver =
                tokio::task::spawn_blocking(move || Receiver::open(inbox, compute, restore))
                    .await??;
            let mut active = self.active.lock();
            ensure!(active.is_none(), "disconnect first");
            let session = new_id();
            if relay {
                let client = Arc::clone(&client);
                let service = Arc::clone(&receiver);
                let mut closed = receiver.closed.subscribe();
                tokio::spawn(async move {
                    tokio::select! {
                        _=closed.wait_for(|v|*v)=>{},
                        _=accept(&client.ep,||Some((peer,Arc::clone(&service))))=>{},
                        _=async {
                            loop {
                                let live=tokio::time::timeout(std::time::Duration::from_secs(14),client.call(wire::Request::Probe,&[])).await.is_ok_and(|res|res.is_ok());
                                client.verified.store(live,std::sync::atomic::Ordering::Relaxed);
                                tokio::time::sleep(std::time::Duration::from_secs(if live {24} else {2})).await;
                            }
                        }=>{},
                    }
                    client.ep.close().await;
                });
            }
            *active = Some(Arc::new(Link {
                history: Mutex::new(history),
                _temp: temp,
                peer,
                account_device,
                code,
                nonce: session.clone(),
                receiver,
                client,
                folder,
            }));
            return Ok(Json(json!({"session":session})).into_response());
        }
        let link = {
            let mut current = self.active.lock();
            let link = Arc::clone(current.as_ref().context("select a device")?);
            ensure!(nonce == link.nonce, "expired session");
            if op == "disconnect" {
                link.receiver.stop();
                current.take();
                // Explicit clear removes this local partition. Normal process exit keeps it.
                if link.folder != link._temp.path() {
                    std::fs::remove_dir_all(&link.folder)?;
                }
                return Ok(Json(json!({})).into_response());
            }
            link
        };
        let mut closed = link.receiver.closed.subscribe();
        tokio::select! {
            biased;
            _=closed.wait_for(|v|*v)=>bail!("session closed"),
            response=operate(&link,&op,&id,req)=>response
        }
    }
}

async fn operate(link: &Link, op: &str, id: &str, req: Request) -> Result<Response> {
    let client = &link.client;
    let jobs = || link.receiver.jobs.as_ref().context("tasks disabled");
    let headers = req.headers().clone();
    let field = |key: &str| {
        headers
            .get(key)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .to_owned()
    };
    let digest = field("x-sha256");
    let length = field("x-length");
    let at = field("x-offset");
    let batch = field("x-batch");
    let reply = match op {
        "snapshot" => {
            let tasks = link
                .receiver
                .jobs
                .as_ref()
                .map(|j| j.snapshot())
                .unwrap_or_default();
            return Ok(Json(json!({"relay":client.relay,"verified":client.relay_verified(),"retries":client.retries.load(std::sync::atomic::Ordering::Relaxed),"tasks":tasks,"history":&*link.history.lock(),"transfers":link.receiver.transfers.lock().snapshot(),"files":&*link.receiver.files.lock(),"compute":link.receiver.jobs.is_some()})).into_response());
        }
        "resume" | "append" => {
            let file = wire::Blob {
                bytes: length.parse()?,
                sha256: digest,
            };
            let offset = if op == "append" {
                Some(at.parse()?)
            } else {
                None
            };
            client
                .transfer(file, offset, &to_bytes(req.into_body(), wire::CHUNK).await?)
                .await?
        }
        "send" => {
            client
                .send(&to_bytes(req.into_body(), wire::FILE).await?)
                .await?
        }
        "submit" => {
            client
                .submit(&to_bytes(req.into_body(), wire::INPUT).await?)
                .await?
        }
        _ => {
            link.validate_id(id)?;
            match op {
                "file" => {
                    ensure!(
                        link.receiver.files.lock().iter().any(|f| f["id"] == id),
                        "unknown file"
                    );
                    let file = tokio::fs::read(link.folder.join("inbox").join(format!("{id}.bin")))
                        .await?;
                    return Ok(([(header::CONTENT_TYPE, "application/octet-stream")], file)
                        .into_response());
                }
                "status" => client.status(id.to_owned()).await?,
                "cancel" => client.cancel(id.to_owned()).await?,
                "stop" => jobs()?.cancel(id.to_owned()).await?,
                "fetch" | "result" => {
                    let (_, jpeg) = if op == "fetch" {
                        client.fetch(id.to_owned()).await?
                    } else {
                        jobs()?.fetch(id.to_owned())?
                    };
                    return Ok(([(header::CONTENT_TYPE, "image/jpeg")], jpeg).into_response());
                }
                _ => bail!("unknown operation"),
            }
        }
    };
    if let wire::Reply::Task { id, state } = &reply {
        let mut log = link.history.lock();
        if op == "submit" {
            if log.len() >= 64 {
                log.pop_front();
            }
            let time = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)?
                .as_millis();
            log.push_back(json!({"id":id,"state":state,"time":time,"batch":batch.chars().take(36).collect::<String>()}));
        } else if op != "stop" {
            if let Some(item) = log.iter_mut().find(|i| i["id"] == *id) {
                if matches!(
                    item["state"].as_str(),
                    Some("queued" | "running" | "cancelling")
                ) {
                    item["state"] = json!(state);
                }
            }
        }
        crate::durable::persist(&link.folder.join("history.json"), &*log)?;
    }
    Ok(Json(reply).into_response())
}
async fn api(State(app): State<Arc<App>>, req: Request) -> Response {
    let headers = req.headers().clone();
    let matches = |key: &str, value: &str| headers.get(key).is_some_and(|h| h == value);
    if !matches("host", &app.host) || !matches("x-panel", &app.secret) {
        return StatusCode::FORBIDDEN.into_response();
    }
    let mut response = match app.handle(req).await {
        Ok(v) => v,
        Err(e) => (
            StatusCode::BAD_REQUEST,
            Json(json!({"error":e.to_string()})),
        )
            .into_response(),
    };
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, "no-store".parse().unwrap());
    response
}

pub struct Panel {
    app: Arc<App>,
    web: JoinHandle<()>,
    listener: JoinHandle<()>,
    monitor: JoinHandle<()>,
}
impl Drop for Panel {
    fn drop(&mut self) {
        self.app.unlink();
        self.web.abort();
        self.listener.abort();
        self.monitor.abort();
    }
}

pub async fn start(bind: SocketAddr, root: &Path) -> Result<(String, Panel)> {
    launch(bind, root, None).await
}
pub async fn persistent(bind: SocketAddr, profile: &Path) -> Result<(String, Panel)> {
    launch(bind, profile, Some(profile)).await
}
async fn launch(
    mut bind: SocketAddr,
    root: &Path,
    profile: Option<&Path>,
) -> Result<(String, Panel)> {
    let (key, lock) = match profile {
        Some(dir) => {
            let (key, file) = crate::durable::profile(dir)?;
            (key, Some(file))
        }
        None => (SecretKey::generate(), None),
    };
    let ep = crate::listen(key.clone(), bind).await?;
    let addr = ep
        .bound_sockets()
        .into_iter()
        .next()
        .context("no endpoint")?;
    bind.set_port(0);
    let tcp = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let host = tcp.local_addr()?.to_string();
    let app = Arc::new(App {
        secret: new_id(),
        host,
        key,
        bind,
        code: format!("{}@{}", ep.id(), addr),
        root: tempfile::tempdir_in(root)?,
        profile: profile.map(Path::to_owned),
        _lock: lock,
        directory: tokio::sync::Mutex::new(None),
        active: Mutex::default(),
    });
    let owner = Arc::clone(&app);
    let monitor = tokio::spawn(async move {
        loop {
            tokio::time::sleep(std::time::Duration::from_secs(3)).await;
            let mut guard = owner.directory.lock().await;
            if let Some(d) = guard.as_mut() {
                if d.heartbeat().await.is_err() {
                    owner.unlink();
                    *guard = None;
                } else {
                    owner.check_trust(d);
                }
            }
        }
    });
    let url = format!("http://{}/#{}", app.host, app.secret);
    let state = Arc::clone(&app);
    let listener = tokio::spawn(async move {
        accept(&ep, || {
            state
                .active
                .lock()
                .as_ref()
                .filter(|l| !l.client.relay)
                .map(|l| (l.peer, Arc::clone(&l.receiver)))
        })
        .await;
    });
    let router=Router::new().route("/",get(||async{
        ([(header::CONTENT_SECURITY_POLICY,"default-src 'none'; connect-src 'self'; img-src blob: data:; style-src 'unsafe-inline'; script-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'"),(header::CACHE_CONTROL,"no-store")],Html(include_str!("../ui/index.html")))
    })).route("/panel.js",get(||async{([(header::CONTENT_TYPE,"text/javascript; charset=utf-8")],include_str!("../ui/panel.js"))}))
    .route("/api",post(api)).with_state(Arc::clone(&app));
    let web = tokio::spawn(async move {
        let _ = axum::serve(tcp, router).await;
    });
    Ok((
        url,
        Panel {
            app,
            web,
            listener,
            monitor,
        },
    ))
}
