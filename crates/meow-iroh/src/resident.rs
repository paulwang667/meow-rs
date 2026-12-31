//! Owner-approved single gateway and single numeric target. No discovery,
//! relay fallback, automatic enrollment, egress probe or scheduling.
use super::*;
use crate::EdgeConfigFile;
use iroh::{endpoint::presets::Minimal, EndpointAddr, RelayMode};
use std::net::{IpAddr, SocketAddrV4};

struct Pinned(SocketAddrV4);
impl AclPolicy for Pinned {
    fn allow_target(&self, t: &wire::Target, port: u16) -> bool {
        matches!(t, wire::Target::Ipv4(octets) if *octets==self.0.ip().octets())
            && port == self.0.port()
            && StrictAcl.allow_target(t, port)
    }
    fn allow_ip(&self, ip: IpAddr, port: u16) -> bool {
        ip == IpAddr::V4(*self.0.ip()) && port == self.0.port() && StrictAcl.allow_ip(ip, port)
    }
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Approval {
    pub gateway: SocketAddrV4,
    pub target: SocketAddrV4,
    pub admission: String,
    pub edge_id: String,
    pub gateway_id: String,
    pub owner_approved: bool,
}

impl Approval {
    pub fn valid(&self, file: &EdgeConfigFile) -> bool {
        self.owner_approved
            && self.edge_id == file.edge_id
            && self.gateway_id == file.gateway_id
            && !self.admission.trim().is_empty()
            && self.gateway.port() != 0
            && matches!(self.target.port(), 443 | 8443)
            && [self.gateway, self.target]
                .iter()
                .all(|a| StrictAcl.allow_ip(IpAddr::V4(*a.ip()), a.port()))
            && !file.owner_id.is_empty()
            && file.device_token.starts_with("dev-")
            && !file.terms_version.is_empty()
            && !file.agreement_version.is_empty()
            && file.controller_url.starts_with("https://")
            && crate::parse_endpoint_id(&file.gateway_id).is_ok()
    }
}

pub async fn run(
    file: &EdgeConfigFile,
    approval: &Approval,
    state: Arc<EdgeControl>,
) -> Result<()> {
    if !approval.valid(file) {
        return Err(MeowError::Config("invalid appliance approval".into()));
    }
    let secret: [u8; 32] = std::fs::read(&file.key_path)
        .ok()
        .and_then(|b| b.try_into().ok())
        .ok_or_else(|| MeowError::Config("missing resident identity".into()))?;
    let key = SecretKey::from_bytes(&secret);
    if key.public().to_string() != file.edge_id {
        return Err(MeowError::Config("resident identity mismatch".into()));
    }
    let peer = crate::parse_endpoint_id(&file.gateway_id)
        .map_err(|_| MeowError::Config("gateway".into()))?;
    let ep = Endpoint::builder(Minimal)
        .secret_key(key)
        .relay_mode(RelayMode::Disabled)
        .transport_config(crate::transport::resident_transport())
        .alpns(vec![wire::ALPN.to_vec()])
        .bind()
        .await
        .map_err(|e| MeowError::Proxy(e.to_string()))?;
    let addr = EndpointAddr::new(peer).with_ip_addr(approval.gateway.into());
    serve(
        file,
        &ep,
        addr,
        &approval.admission,
        state,
        Arc::new(Pinned(approval.target)),
    )
    .await
}

/// Shared foreground session. The embedding host supplies its fixed target policy.
pub async fn serve(
    file: &EdgeConfigFile,
    ep: &Endpoint,
    addr: EndpointAddr,
    token: &str,
    state: Arc<EdgeControl>,
    acl: Arc<dyn AclPolicy>,
) -> Result<()> {
    let admission = Arc::new(StreamAdmission::new(8));
    state.set_admission(Arc::clone(&admission));
    // First poll sets the remote hold before accepting any streams.
    tokio::select! {
        biased;
        result=state.sync_portal(file)=>result.map_err(MeowError::Config),
        _=wait_stop(Some(&state))=>Ok(()),
        _=async {
            loop {
                if let Ok(conn)=ep.connect(addr.clone(),wire::ALPN).await{
                    state.set_connected(true);
                    send_hello(&conn,None,Some(token),Some(&state),false).await;
                    serve_connection(&conn,Arc::clone(&acl),Some(Arc::clone(&state)),Arc::clone(&admission),EdgeTimeouts::default()).await;
                    state.set_connected(false);
                }
                tokio::time::sleep(Duration::from_secs(5)).await;
            }
        }=>Ok(())
    }
}

#[test]
fn pinned_target_keeps_strict_local_acl() {
    let public = Pinned("1.1.1.1:443".parse().unwrap());
    assert!(public.allow_target(&wire::Target::Ipv4([1; 4]), 443));
    assert!(!public.allow_target(&wire::Target::Ipv4([1; 4]), 8443));
    assert!(!public.allow_ip("1.0.0.1".parse().unwrap(), 443));
    let internal = Pinned("192.168.0.1:443".parse().unwrap());
    assert!(!internal.allow_ip("192.168.0.1".parse().unwrap(), 443));
}
