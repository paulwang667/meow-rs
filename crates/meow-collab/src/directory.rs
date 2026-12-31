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
        ensure!(response.status().is_success(), "关联码、授权或设备已失效");
        let mut data = Vec::new();
        while let Some(chunk) = response.chunk().await? {
            ensure!(data.len() + chunk.len() <= 32768, "目录响应过大");
            data.extend_from_slice(&chunk);
        }
        Ok(serde_json::from_slice(&data)?)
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
