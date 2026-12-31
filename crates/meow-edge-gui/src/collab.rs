//! Explicit local collaboration, independent of contribution and wallet state.
use std::{
    net::{Ipv4Addr, SocketAddr},
    sync::Arc,
};

pub struct Desktop {
    url: String,
    // Drop the panel before the executor. Closing this handle also revokes
    // permissions granted from browser tabs that may still be open.
    _panel: meow_collab::panel::Panel,
    _runtime: tokio::runtime::Runtime,
}

impl Desktop {
    pub fn open(ip: &str, active: Option<Arc<Self>>) -> Result<Arc<Self>, String> {
        let desktop = if let Some(current) = active {
            current
        } else {
            let ip = ip
                .trim()
                .parse::<Ipv4Addr>()
                .ok()
                .filter(|i| i.is_private() || i.is_loopback())
                .ok_or("请填写本机 Wi-Fi 的私网 IPv4 地址。")?;
            let runtime = tokio::runtime::Builder::new_multi_thread()
                .worker_threads(2)
                .enable_all()
                .build()
                .map_err(|_| "无法启动本机协同服务。")?;
            let (url, panel) = runtime
                .block_on(meow_collab::panel::persistent(
                    SocketAddr::from((ip, 0)),
                    &meow_iroh::default_control_dir().join("collab"),
                ))
                .map_err(|_| "无法监听该地址，请确认本机仍在这个网络中。")?;
            Arc::new(Self {
                url,
                _panel: panel,
                _runtime: runtime,
            })
        };
        crate::bridge::open_external(&desktop.url).map_err(|_| "无法打开本机协同面板。")?;
        Ok(desktop)
    }
}
