//! A directory grant is scoped to presence only and never reaches the page.
use anyhow::{ensure, Context, Result};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::time::Duration;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Registration {
    origin: String,
    ticket: String,
    name: String,
}
#[derive(Serialize, Deserialize, Clone)]
pub struct Device {
    pub id: String,
    pub partition: Option<String>,
    online: bool,
    pub code: Option<String>,
    name: String,
    trusted: bool,
    requested: bool,
    fingerprint: String,
}
#[derive(Debug)]
struct Temporary;
impl std::fmt::Display for Temporary {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("目录暂时不可达")
    }
}
pub struct Directory {
    url: reqwest::Url,
    http: reqwest::Client,
    grant: String,
    pub devices: Vec<Device>,
}

impl Directory {
    pub async fn claim(input: Registration, code: &str, key: &iroh::SecretKey) -> Result<Self> {
        let mut url = reqwest::Url::parse(&input.origin)?;
        let local = url.scheme() == "http" && url.host_str() == Some("127.0.0.1");
        ensure!(
            (local || url.scheme() == "https")
                && (url.path() == "/"
                    || (url.scheme() == "https" && url.path() == "/collab-pilot"))
                && url.username().is_empty()
                && url.password().is_none()
                && url.query().is_none()
                && url.fragment().is_none(),
            "请填写可信 HTTPS 门户地址或隔离回环地址"
        );
        ensure!(
            input.ticket.starts_with("link-") && input.ticket.len() == 53,
            "关联码格式错误"
        );
        url.set_path(&format!(
            "{}/api/v1/account/collab-directory",
            url.path().trim_end_matches('/')
        ));
        let mut http = reqwest::Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(4));
        if local {
            http = http.tls_certs_only([]);
        }
        // The standalone Android APK does not bundle the Java classes required
        // by reqwest's platform verifier. Use the standard Mozilla trust set.
        #[cfg(target_os = "android")]
        if !local {
            let roots =
                rustls::RootCertStore::from_iter(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
            let tls = rustls::ClientConfig::builder_with_provider(std::sync::Arc::new(
                rustls::crypto::ring::default_provider(),
            ))
            .with_safe_default_protocol_versions()?
            .with_root_certificates(roots)
            .with_no_client_auth();
            http = http.tls_backend_preconfigured(tls);
        }
        let payload = format!(
            "meow/collab/claim/1\n{}\n{code}\n{}",
            input.ticket, input.name
        );
        let proof = hex::encode(key.sign(payload.as_bytes()).to_bytes());
        let mut directory = Self {
            url,
            http: http.build()?,
            grant: input.ticket,
            devices: Vec::new(),
        };
        let res = directory
            .post(json!({"action":"claim","code":code,"name":input.name,"proof":proof}))
            .await?;
        directory.grant = res["grant"].as_str().context("关联失败")?.to_owned();
        directory.sync(json!({"action":"sync"})).await?;
        Ok(directory)
    }
    pub async fn post(&self, request: Value) -> Result<Value> {
        let mut response = self
            .http
            .post(self.url.clone())
            .bearer_auth(&self.grant)
            .json(&request)
            .send()
            .await
            .context("无法连接设备目录")?;
        if response.status().is_server_error() {
            return Err(anyhow::anyhow!(Temporary));
        }
        ensure!(response.status().is_success(), "关联码、授权或设备已失效");
        let mut data = Vec::new();
        while let Some(chunk) = response.chunk().await? {
            ensure!(data.len() + chunk.len() <= 32768, "目录响应过大");
            data.extend_from_slice(&chunk);
        }
        Ok(serde_json::from_slice(&data)?)
    }
    // Only repeat sync. A rejected credential, malformed list or changed
    // authorization never receives a grace period. Bound retries below the lease.
    pub async fn heartbeat(&mut self) -> Result<()> {
        tokio::time::timeout(Duration::from_secs(13), async {
            for delay in [300, 900] {
                match self.sync(json!({"action":"sync"})).await {
                    Err(e)
                        if e.is::<Temporary>()
                            || e.downcast_ref::<reqwest::Error>().is_some_and(|err| {
                                err.is_timeout()
                                    || err.is_connect()
                                    || err.is_body()
                                    || err.is_request()
                            }) =>
                    {
                        tokio::time::sleep(Duration::from_millis(delay)).await;
                    }
                    other => return other,
                }
            }
            self.sync(json!({"action":"sync"})).await
        })
        .await
        .context("目录租约无法续期")?
    }
    pub async fn sync(&mut self, request: Value) -> Result<()> {
        let mut res = self.post(request).await?;
        self.devices = serde_json::from_value(res["devices"].take())?;
        self.devices.sort_by(|a, b| a.id.cmp(&b.id));
        Ok(())
    }
    pub fn storage_id(&self, id: &str) -> Result<String> {
        let partition = self
            .devices
            .iter()
            .find(|d| d.id == id)
            .and_then(|d| d.partition.as_deref())
            .context("missing trust partition")?;
        let namespace = format!("{}|{partition}", self.url);
        Ok(crate::wire::Blob::new(namespace.as_bytes()).sha256)
    }
    pub fn allows(&self, id: &str, code: &str) -> bool {
        self.devices
            .iter()
            .any(|d| d.id == id && d.code.as_deref() == Some(code))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{http::StatusCode, routing::post, Json, Router};
    use std::sync::{
        atomic::{AtomicUsize, Ordering},
        Arc,
    };

    #[tokio::test]
    async fn heartbeat_recovers_503_but_does_not_retry_revocation() {
        let calls = Arc::new(AtomicUsize::new(0));
        let count = Arc::clone(&calls);
        let app = Router::new().route(
            "/",
            post(move || {
                let n = count.fetch_add(1, Ordering::SeqCst);
                async move {
                    let status = match n {
                        0 => StatusCode::SERVICE_UNAVAILABLE,
                        1 => StatusCode::OK,
                        _ => StatusCode::UNAUTHORIZED,
                    };
                    (status, Json(json!({"devices":[]})))
                }
            }),
        );
        let tcp = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/", tcp.local_addr().unwrap())
            .parse()
            .unwrap();
        let task = tokio::spawn(async move { axum::serve(tcp, app).await.unwrap() });
        let mut directory = Directory {
            url,
            http: reqwest::Client::builder().no_proxy().build().unwrap(),
            grant: "synthetic".into(),
            devices: vec![],
        };
        directory.heartbeat().await.unwrap();
        assert_eq!(calls.load(Ordering::SeqCst), 2);
        assert!(directory.heartbeat().await.is_err());
        assert_eq!(calls.load(Ordering::SeqCst), 3);
        task.abort();
    }
}
