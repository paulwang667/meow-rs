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

struct Link {
    peer: EndpointId,
    code: String,
    nonce: String,
    client: Client,
    receiver: Arc<Receiver>,
    folder: tempfile::TempDir,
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
    active: Mutex<Option<Arc<Link>>>,
}

impl App {
    fn unlink(&self) {
        if let Some(link) = self.active.lock().take() {
            link.receiver.stop();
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
            let compute = field("x-compute") == "1";
            let files = field("x-files") == "1";
            let (peer, socket) = code.split_once('@').context("invalid device code")?;
            let peer = meow_iroh::parse_endpoint_id(peer)?;
            let addr = socket.parse::<SocketAddr>()?;
            let client = Client::bind(self.key.clone(), self.bind, peer, addr).await?;
            let folder = tempfile::tempdir_in(self.root.path())?;
            ensure!(
                !compute || !cfg!(target_os = "android"),
                "desktop executor required"
            );
            let inbox = files.then(|| folder.path().join("inbox"));
            let receiver = Receiver::new(inbox, compute)?;
            let mut active = self.active.lock();
            ensure!(active.is_none(), "disconnect first");
            let session = new_id();
            *active = Some(Arc::new(Link {
                peer,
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
    let reply = match op {
        "snapshot" => {
            let tasks = link
                .receiver
                .jobs
                .as_ref()
                .map(|j| j.snapshot())
                .unwrap_or_default();
            return Ok(Json(json!({"tasks":tasks,"files":&*link.receiver.files.lock(),"compute":link.receiver.jobs.is_some()})).into_response());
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
                    let file =
                        tokio::fs::read(link.folder.path().join("inbox").join(format!("{id}.bin")))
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
}
impl Drop for Panel {
    fn drop(&mut self) {
        self.app.unlink();
        self.web.abort();
        self.listener.abort();
    }
}

pub async fn start(mut bind: SocketAddr, root: &Path) -> Result<(String, Panel)> {
    let key = SecretKey::generate();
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
        active: Mutex::default(),
    });
    let url = format!("http://{}/#{}", app.host, app.secret);
    let state = Arc::clone(&app);
    let listener = tokio::spawn(async move {
        accept(&ep, || {
            state
                .active
                .lock()
                .as_ref()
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
    Ok((url, Panel { app, web, listener }))
}
