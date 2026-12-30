//! Gateway-side iroh runtime: one shared `Endpoint` plus a registry of edge
//! connections that the edges opened *toward* the gateway.
//!
//! Connection direction is inverted on purpose (spec §3): an edge behind home
//! NAT/CGNAT cannot be reached inbound, so it dials the gateway's stable
//! EndpointId and holds the connection open. The gateway's accept loop files
//! each connection under the peer's cryptographic `EndpointId`. When a meow
//! `iroh` outbound adapter needs to tunnel a TCP flow, it looks up the edge's
//! connection here and opens a fresh bidirectional QUIC stream on it.
//!
//! ## Why lazy binding + a process-global singleton
//!
//! meow's config parser is synchronous, but `Endpoint::bind` is async. So the
//! gateway is created synchronously from its secret key and bound either
//! eagerly at startup ([`IrohGateway::ensure_bound`]) or lazily on the first
//! [`IrohGateway::dial`] via a `tokio::sync::OnceCell`. All `iroh` adapters in
//! one process share this runtime through [`gateway_global`], so there is a
//! single iroh Endpoint and a single accept loop regardless of how many edge
//! proxies the config declares.
//!
//! ## Phase 1 additions
//!
//! - **Admission allow-list**: when configured, only registered endpoint ids
//!   may connect (spec §5). The set is populated as the config parser walks
//!   `type: iroh` proxies, so it is complete before the first bind.
//! - **Egress registry**: each edge reports its own observed public IP via a
//!   HELLO control stream; the gateway records it in [`EdgeEntry`] (spec §6.3)
//!   — never inferring the exit from the tunnel peer.
//! - **Lifecycle**: a watcher per connection removes the registry entry on
//!   disconnect, so a dead edge stops being selected by url-test.

use std::collections::{HashMap, HashSet};
use std::fs;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

use dashmap::DashMap;
use iroh::endpoint::Connection;
use iroh::{Endpoint, EndpointId, SecretKey};
use meow_common::{MeowError, Result};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use tokio::sync::OnceCell;
use tracing::{debug, info, warn};

use crate::wire::{self, OpenRequest, WireError};

/// Persisted identity bytes for the gateway endpoint. 32-byte Ed25519 secret.
pub type SecretKeyBytes = [u8; 32];

/// Environment variable holding the gateway's 32-byte secret as 64 hex chars.
/// The gateway's stable EndpointId is derived from it; edges are configured
/// with that id. Kept out of the config file so it is never committed.
pub const GATEWAY_KEY_ENV: &str = "MEOW_IROH_GATEWAY_KEY";

/// Snapshot of one connected edge, exposed for the REST API / diagnostics.
#[derive(Debug, Clone)]
pub struct EdgeInfo {
    pub endpoint_id: EndpointId,
    /// Edge's self-observed public IP (empty if its probe failed).
    pub egress_ip: String,
    pub connected_at: Instant,
    /// P1-2: live tunneled streams currently open through this edge.
    pub active_streams: usize,
}

/// One registered edge connection plus its reported metadata.
struct EdgeEntry {
    conn: Connection,
    egress_ip: String,
    connected_at: Instant,
    /// SEC-01: set true once a valid HELLO (matching token when one is
    /// configured, or a token-less HELLO for token-less edges) is seen. A
    /// connection that never authenticates is held in the registry but is
    /// not returned by `edge_snapshot` / `dial`.
    authenticated: bool,
    /// Digest verified during an opt-in HELLO. Recheck against the current
    /// admission record on each geo selection to invalidate rotated tokens.
    geo_token_hash: Option<TokenHash>,
}

/// The bound half of the gateway: endpoint + accept loop. Created once.
struct Bound {
    endpoint: Endpoint,
    edges: Arc<DashMap<EndpointId, EdgeEntry>>,
}

/// SHA-256 digest of an edge's admission token. cleartext is never retained.
pub type TokenHash = [u8; 32];

/// Hash a token for storage/comparison. Shared by config parsing and tests.
pub fn hash_token(token: &str) -> TokenHash {
    let mut hasher = Sha256::new();
    hasher.update(token.as_bytes());
    hasher.finalize().into()
}

/// Admission record for one edge: its config label plus an optional token
/// digest. `token_hash: None` means legacy/no-token edge (authenticated on any
/// well-formed HELLO); `Some` requires a matching token in HELLO (SEC-01).
#[derive(Debug, Clone)]
pub struct EdgeAdmission {
    pub label: Arc<str>,
    pub token_hash: Option<TokenHash>,
}

/// Snapshot of one admission-list entry for the operator console.
#[derive(Debug, Clone)]
pub struct AdmissionEntryInfo {
    pub endpoint_id: EndpointId,
    pub label: Arc<str>,
    /// True when the edge must present a per-edge token in HELLO (SEC-01).
    pub token_required: bool,
    /// True when an authenticated connection from this edge is live now.
    pub connected: bool,
}

/// On-disk runtime admission overlay. Config parsing still registers the
/// YAML-declared edges on every load; this overlay records only console
/// mutations: runtime admissions that must survive a restart, and runtime
/// revokes that outrank the YAML declaration until the operator re-admits.
#[derive(Debug, Clone, Default, serde::Serialize, serde::Deserialize)]
struct AdmissionStateFile {
    #[serde(default)]
    version: u32,
    #[serde(default)]
    entries: Vec<PersistedAdmission>,
    #[serde(default)]
    revoked: Vec<String>,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
struct PersistedAdmission {
    endpoint_id: String,
    label: String,
    /// Hex SHA-256 digest only — the cleartext token is never written.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    token_hash: Option<String>,
}

struct AdmissionStore {
    path: PathBuf,
    added: HashMap<EndpointId, PersistedAdmission>,
    revoked: HashSet<EndpointId>,
}

impl AdmissionStore {
    fn persist(&self) -> std::result::Result<(), String> {
        let mut entries: Vec<PersistedAdmission> = self.added.values().cloned().collect();
        entries.sort_by(|a, b| a.endpoint_id.cmp(&b.endpoint_id));
        let mut revoked: Vec<String> = self.revoked.iter().map(ToString::to_string).collect();
        revoked.sort();
        let file = AdmissionStateFile {
            version: 1,
            entries,
            revoked,
        };
        let body =
            serde_json::to_vec_pretty(&file).map_err(|e| format!("encode admission state: {e}"))?;
        if let Some(parent) = self.path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)
                    .map_err(|e| format!("create {}: {e}", parent.display()))?;
            }
        }
        let mut tmp = self.path.clone().into_os_string();
        tmp.push(".tmp");
        let tmp = PathBuf::from(tmp);
        let mut options = fs::OpenOptions::new();
        options.create(true).write(true).truncate(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt as _;
            options.mode(0o600);
        }
        let mut file = options
            .open(&tmp)
            .map_err(|e| format!("open {}: {e}", tmp.display()))?;
        file.write_all(&body)
            .and_then(|()| file.sync_all())
            .map_err(|e| format!("write {}: {e}", tmp.display()))?;
        drop(file);
        fs::rename(&tmp, &self.path).map_err(|e| format!("rename {}: {e}", self.path.display()))?;
        Ok(())
    }
}

fn parse_token_hash_hex(text: &str) -> Option<TokenHash> {
    let raw = hex::decode(text.trim()).ok()?;
    raw.try_into().ok()
}

fn read_admission_file(path: &Path) -> std::result::Result<AdmissionStateFile, String> {
    match fs::read(path) {
        Ok(bytes) => serde_json::from_slice(&bytes)
            .map_err(|e| format!("parse admission state {}: {e}", path.display())),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(AdmissionStateFile {
            version: 1,
            ..AdmissionStateFile::default()
        }),
        Err(e) => Err(format!("read {}: {e}", path.display())),
    }
}

/// Shared gateway runtime. Cloned as `Arc` into every `iroh` outbound adapter.
pub struct IrohGateway {
    secret: SecretKeyBytes,
    /// Derived once since every geo candidate must match the bound identity.
    endpoint_id: EndpointId,
    /// `None` = accept any edge (Phase 0 / test mode). `Some` = only ids in
    /// the map may connect. The config parser registers one id per `type: iroh`
    /// proxy as it parses, so the set is complete before the first bind.
    allowed: Option<Arc<DashMap<EndpointId, EdgeAdmission>>>,
    /// Optional persistence overlay for runtime admission mutations. `None`
    /// keeps the legacy in-memory-only behaviour (config-defined state only).
    admission_store: parking_lot::Mutex<Option<AdmissionStore>>,
    open_timeout: Duration,
    /// UP-02/03: explicitly configured relay URLs. Empty keeps the n0 default
    /// preset; non-empty builds a custom `RelayMode` (wss URLs included).
    relay_urls: Vec<String>,
    bound: OnceCell<Bound>,
}

impl IrohGateway {
    /// Create a runtime from a secret key without binding yet. Pass `None` for
    /// `allowed` to accept any edge, or `Some(empty)` then [`Self::allow_edge`]
    /// to build an admission list.
    pub fn new(
        secret: SecretKeyBytes,
        allowed: Option<HashMap<EndpointId, Arc<str>>>,
        open_timeout: Duration,
    ) -> Arc<Self> {
        Self::new_with_relays(secret, allowed, open_timeout, Vec::new())
    }

    /// Like [`Self::new`], but pin the endpoint to explicitly configured
    /// relays (self-hosted and/or `wss://` fallback). URLs are validated at
    /// construction time: an invalid URL is a hard error, never a silent
    /// fallback to the public n0 relay fleet.
    pub fn new_with_relays(
        secret: SecretKeyBytes,
        allowed: Option<HashMap<EndpointId, Arc<str>>>,
        open_timeout: Duration,
        relay_urls: Vec<String>,
    ) -> Arc<Self> {
        if let Err(e) = crate::relay::parse_relay_urls(&relay_urls) {
            warn!(err = %e, "iroh: invalid relay configuration");
        }
        let allowed = allowed.map(|m| {
            Arc::new(
                m.into_iter()
                    .map(|(id, label)| {
                        (
                            id,
                            EdgeAdmission {
                                label,
                                token_hash: None,
                            },
                        )
                    })
                    .collect(),
            )
        });
        Arc::new(Self {
            secret,
            endpoint_id: SecretKey::from_bytes(&secret).public(),
            allowed,
            admission_store: parking_lot::Mutex::new(None),
            open_timeout,
            relay_urls,
            bound: OnceCell::new(),
        })
    }

    /// Configured relay URLs (empty means the n0 default preset). Exposed for
    /// the REST diagnostics view.
    pub fn relay_urls(&self) -> &[String] {
        &self.relay_urls
    }

    /// Register an edge id in the admission list with no token (legacy mode).
    /// No-op in accept-any mode. Returns false if a different label was already
    /// registered for this id.
    pub fn allow_edge(&self, id: EndpointId, label: Arc<str>) -> bool {
        self.allow_edge_with_token(id, label, None)
    }

    /// Register an edge with a token digest. A `Some` digest makes HELLO token
    /// verification mandatory for this edge; `None` keeps legacy behavior.
    /// Re-registering the same id with a different token is allowed (rotation)
    /// as long as the label matches.
    pub fn allow_edge_with_token(
        &self,
        id: EndpointId,
        label: Arc<str>,
        token_hash: Option<TokenHash>,
    ) -> bool {
        let Some(allowed) = self.allowed.as_ref() else {
            return true;
        };
        // A runtime revoke recorded in the admission state file outranks the
        // YAML declaration: config parsing (startup and reload) must not
        // silently re-admit the edge until the operator re-admits it.
        if self
            .admission_store
            .lock()
            .as_ref()
            .is_some_and(|store| store.revoked.contains(&id))
        {
            return true;
        }
        match allowed.entry(id) {
            dashmap::mapref::entry::Entry::Occupied(mut e) => {
                if e.get().label.as_ref() != label.as_ref() {
                    warn!(peer = %id.fmt_short(), "iroh: edge id registered under two names");
                    return false;
                }
                e.insert(EdgeAdmission { label, token_hash });
                true
            }
            dashmap::mapref::entry::Entry::Vacant(e) => {
                e.insert(EdgeAdmission { label, token_hash });
                true
            }
        }
    }

    /// Revoke an edge's admission: remove it from the allow-list and close any
    /// live connection. The edge can no longer re-register until `allow_edge`
    /// is called again. Returns true if the id was in the allow-list.
    /// No-op (returns false) in accept-any mode.
    ///
    /// When an admission store is attached, a successful revoke is recorded in
    /// the overlay so it survives restarts and config reloads.
    pub fn revoke_edge(&self, id: &EndpointId) -> bool {
        let removed = self
            .allowed
            .as_ref()
            .is_some_and(|allowed| allowed.remove(id).is_some());
        self.kick_edge(id);
        if removed {
            let mut guard = self.admission_store.lock();
            if let Some(store) = guard.as_mut() {
                let mut next = AdmissionStore {
                    path: store.path.clone(),
                    added: store.added.clone(),
                    revoked: store.revoked.clone(),
                };
                next.added.remove(id);
                next.revoked.insert(*id);
                match next.persist() {
                    Ok(()) => *store = next,
                    Err(e) => {
                        warn!(peer = %id.fmt_short(), err = %e, "iroh: failed to persist admission revoke");
                    }
                }
            }
        }
        removed
    }

    /// Runtime admission from the operator console: registers the edge,
    /// clears any recorded revoke and persists the change when a store is
    /// attached. Returns `Ok(false)` if the id is already registered under a
    /// different label (same contract as [`Self::allow_edge_with_token`]).
    pub fn admit_edge_persisted(
        &self,
        id: EndpointId,
        label: Arc<str>,
        token_hash: Option<TokenHash>,
    ) -> std::result::Result<bool, String> {
        let Some(allowed) = self.allowed.as_ref() else {
            return Ok(true);
        };
        let mut guard = self.admission_store.lock();
        if let Some(existing) = allowed.get(&id) {
            if existing.label.as_ref() != label.as_ref() {
                warn!(peer = %id.fmt_short(), "iroh: edge id registered under two names");
                return Ok(false);
            }
        }
        if let Some(store) = guard.as_mut() {
            let mut next = AdmissionStore {
                path: store.path.clone(),
                added: store.added.clone(),
                revoked: store.revoked.clone(),
            };
            next.added.insert(
                id,
                PersistedAdmission {
                    endpoint_id: id.to_string(),
                    label: label.to_string(),
                    token_hash: token_hash.map(hex::encode),
                },
            );
            next.revoked.remove(&id);
            next.persist()?;
            *store = next;
        }
        allowed.insert(id, EdgeAdmission { label, token_hash });
        Ok(true)
    }

    /// Full admission list (registered ids even when offline) for the console.
    pub fn admission_snapshot(&self) -> Vec<AdmissionEntryInfo> {
        let Some(allowed) = self.allowed.as_ref() else {
            return Vec::new();
        };
        let connected: HashSet<EndpointId> = self
            .bound
            .get()
            .map(|bound| {
                bound
                    .edges
                    .iter()
                    .filter(|entry| entry.value().authenticated)
                    .map(|entry| *entry.key())
                    .collect()
            })
            .unwrap_or_default();
        let mut out: Vec<AdmissionEntryInfo> = allowed
            .iter()
            .map(|entry| AdmissionEntryInfo {
                endpoint_id: *entry.key(),
                label: Arc::clone(&entry.value().label),
                token_required: entry.value().token_hash.is_some(),
                connected: connected.contains(entry.key()),
            })
            .collect();
        out.sort_by_key(|info| info.endpoint_id.to_string());
        out
    }

    /// Load the runtime admission overlay from `path` and attach it to this
    /// gateway. Revoked ids are removed from the allow-list (and kicked);
    /// runtime-added entries are re-registered. A missing file is an empty
    /// overlay; an unreadable/corrupt file is returned as an error and leaves
    /// the gateway unchanged so the operator can inspect it.
    pub fn attach_admission_store(&self, path: PathBuf) -> std::result::Result<(), String> {
        let Some(allowed) = self.allowed.as_ref() else {
            return Err("gateway admission list is disabled (accept-any mode)".into());
        };
        let file = read_admission_file(&path)?;
        let mut revoked = HashSet::new();
        for raw in &file.revoked {
            match parse_endpoint_id(raw) {
                Ok(id) => {
                    revoked.insert(id);
                    allowed.remove(&id);
                    self.kick_edge(&id);
                }
                Err(e) => {
                    warn!(raw = %raw, err = %e, "iroh: ignoring invalid revoked endpoint-id in admission state");
                }
            }
        }
        let mut added = HashMap::new();
        for entry in &file.entries {
            let id = match parse_endpoint_id(&entry.endpoint_id) {
                Ok(id) => id,
                Err(e) => {
                    warn!(raw = %entry.endpoint_id, err = %e, "iroh: ignoring invalid endpoint-id in admission state");
                    continue;
                }
            };
            if revoked.contains(&id) {
                continue;
            }
            let token_hash = match entry.token_hash.as_deref() {
                None => None,
                Some(hex_text) => match parse_token_hash_hex(hex_text) {
                    Some(hash) => Some(hash),
                    None => {
                        warn!(peer = %id.fmt_short(), "iroh: ignoring invalid token digest in admission state");
                        continue;
                    }
                },
            };
            allowed.insert(
                id,
                EdgeAdmission {
                    label: Arc::from(entry.label.as_str()),
                    token_hash,
                },
            );
            added.insert(id, entry.clone());
        }
        *self.admission_store.lock() = Some(AdmissionStore {
            path,
            added,
            revoked,
        });
        Ok(())
    }

    /// Close an edge's live connection without touching its admission entry —
    /// it may reconnect on its own (e.g. after a config push). Returns true if
    /// a connection was open.
    pub fn kick_edge(&self, id: &EndpointId) -> bool {
        let Some(bound) = self.bound.get() else {
            return false;
        };
        let entry = bound.edges.remove(id);
        if let Some((_, edge)) = entry {
            edge.conn.close(0u32.into(), b"kicked");
            true
        } else {
            false
        }
    }

    /// Whether admission-list mode is active (no list = accept any edge).
    pub fn admission_enabled(&self) -> bool {
        self.allowed.is_some()
    }

    /// Derive the gateway's stable EndpointId from its secret key — no bind
    /// required. Hand this to edges so they know whom to dial.
    pub fn endpoint_id(&self) -> EndpointId {
        self.endpoint_id
    }

    /// Install an already-bound endpoint as this runtime's bound half. Used by
    /// tests to inject a relay-disabled, locally-connected endpoint, and by
    /// advanced callers that manage the endpoint themselves.
    pub fn install_endpoint(self: &Arc<Self>, endpoint: Endpoint) {
        let edges = Arc::new(DashMap::new());
        info!(id = %endpoint.id().fmt_short(), "iroh gateway endpoint installed");
        self.spawn_accept_loop(endpoint.clone(), Arc::clone(&edges));
        // A test may call install twice across runtime rebuilds; set it best
        // effort and ignore an already-initialized cell.
        let _ = self.bound.set(Bound { endpoint, edges });
    }

    /// Spawn the accept loop that files each edge connection by peer id, wires
    /// its HELLO control stream, and removes it on disconnect.
    fn spawn_accept_loop(&self, endpoint: Endpoint, edges: Arc<DashMap<EndpointId, EdgeEntry>>) {
        let allowed = self.allowed.clone();
        tokio::spawn(async move {
            loop {
                let Some(incoming) = endpoint.accept().await else {
                    debug!("iroh gateway accept loop ended");
                    break;
                };
                let edges = Arc::clone(&edges);
                let allowed = allowed.clone();
                tokio::spawn(async move {
                    let conn = match incoming.await {
                        Ok(c) => c,
                        Err(e) => {
                            warn!("iroh: incoming connection failed: {e}");
                            return;
                        }
                    };
                    let id = conn.remote_id();
                    let expected_token = if let Some(allow) = allowed.as_ref() {
                        let Some(admission) = allow.get(&id).map(|e| e.clone()) else {
                            warn!(peer = %id.fmt_short(), "iroh: rejected unregistered edge");
                            conn.close(0u32.into(), b"unregistered");
                            return;
                        };
                        admission.token_hash
                    } else {
                        None
                    };
                    // A token-bearing edge starts unauthenticated; a legacy
                    // edge (no token configured) is authenticated on connect.
                    let authenticated = expected_token.is_none();
                    info!(peer = %id.fmt_short(), "iroh: edge connected");
                    edges.insert(
                        id,
                        EdgeEntry {
                            conn: conn.clone(),
                            egress_ip: String::new(),
                            connected_at: Instant::now(),
                            authenticated,
                            geo_token_hash: None,
                        },
                    );

                    // Control streams: the edge opens unidirectional streams
                    // for HELLO (once, on connect) and periodic egress updates
                    // (OBS-03). Keep accepting them for this connection's
                    // lifetime and dispatch by the 2-byte frame header.
                    let ctl_edges = Arc::clone(&edges);
                    let ctl_conn = conn.clone();
                    let generation = conn.stable_id();
                    tokio::spawn(async move {
                        loop {
                            let Ok(mut recv) = ctl_conn.accept_uni().await else {
                                break; // connection closed
                            };
                            let header = match wire::read_control_subtype(&mut recv).await {
                                Ok(h) => h,
                                Err(e) => {
                                    debug!(peer = %id.fmt_short(), "iroh: bad control header: {e}");
                                    continue;
                                }
                            };
                            match header {
                                wire::CTRL_HELLO => {
                                    // Third byte is the wire version; the rest
                                    // is the HELLO body.
                                    let mut ver = [0u8; 1];
                                    if let Err(e) = recv.read_exact(&mut ver).await {
                                        debug!(peer = %id.fmt_short(), "iroh: short HELLO: {e}");
                                        continue;
                                    }
                                    match wire::read_hello_body(&mut recv, ver[0]).await {
                                        Ok(hello) => {
                                            // SEC-01: constant-time token compare.
                                            let token_ok = match expected_token {
                                                Some(expected) => {
                                                    let actual = hash_token(&hello.token);
                                                    bool::from(actual.ct_eq(&expected))
                                                }
                                                None => true,
                                            };
                                            if !token_ok {
                                                warn!(peer = %id.fmt_short(), "iroh: edge HELLO token rejected");
                                                ctl_edges.remove_if(&id, |_, e| {
                                                    e.conn.stable_id() == generation
                                                });
                                                ctl_conn.close(0u32.into(), b"bad token");
                                                return;
                                            }
                                            if let Some(mut entry) = ctl_edges
                                                .get_mut(&id)
                                                .filter(|e| e.conn.stable_id() == generation)
                                            {
                                                entry.geo_token_hash = expected_token
                                                    .filter(|_| hello.advertises_geo());
                                                entry.egress_ip = hello.egress_ip.clone();
                                                entry.authenticated = true;
                                                if !hello.egress_ip.is_empty() {
                                                    let obs = crate::observability::observability();
                                                    obs.observe_egress(id, &hello.egress_ip);
                                                    drop(entry);
                                                    obs.recompute_duplicates();
                                                }
                                                info!(
                                                    peer = %id.fmt_short(),
                                                    egress = %if hello.egress_ip.is_empty() { "unknown" } else { &hello.egress_ip },
                                                    proto = %hello.proto,
                                                    "iroh: edge HELLO"
                                                );
                                            }
                                        }
                                        Err(e) => {
                                            debug!(peer = %id.fmt_short(), "iroh: bad HELLO: {e}");
                                        }
                                    }
                                }
                                wire::CTRL_EGRESS_UPDATE => {
                                    // OBS-03: periodic egress re-probe. Only
                                    // authenticated edges may update their IP.
                                    match wire::read_egress_update_body(&mut recv).await {
                                        Ok(ip) if !ip.is_empty() => {
                                            let Some(mut entry) =
                                                ctl_edges.get_mut(&id).filter(|e| {
                                                    e.authenticated
                                                        && e.conn.stable_id() == generation
                                                })
                                            else {
                                                continue;
                                            };
                                            entry.egress_ip = ip.clone();
                                            let obs = crate::observability::observability();
                                            let changed = obs.observe_egress(id, &ip);
                                            drop(entry);
                                            obs.recompute_duplicates();
                                            if changed {
                                                info!(peer = %id.fmt_short(), egress = %ip, "iroh: egress drift via re-probe");
                                            }
                                        }
                                        Ok(_) => {}
                                        Err(e) => {
                                            debug!(peer = %id.fmt_short(), "iroh: bad egress update: {e}");
                                        }
                                    }
                                }
                                other => {
                                    debug!(peer = %id.fmt_short(), subtype = other, "iroh: unknown control subtype");
                                }
                            }
                        }
                    });

                    // Lifecycle watcher: when the connection closes, remove THIS
                    // generation only. `remove_if` prevents a slow old watcher
                    // from deleting a newer connection that reconnected under the
                    // same id.
                    let watch_edges = Arc::clone(&edges);
                    tokio::spawn(async move {
                        let reason = conn.closed().await;
                        // `stable_id` uniquely identifies the QUIC connection;
                        // only remove if the registry still holds this exact
                        // generation (a reconnected edge may have replaced it).
                        let removed =
                            watch_edges.remove_if(&id, |_, e| e.conn.stable_id() == generation);
                        if removed.is_some() {
                            // OBS-04: edge offline alert.
                            crate::observability::observability().emit(
                                crate::observability::Alert {
                                    ts_ms: crate::observability::observability_now_ms(),
                                    trace_id: None,
                                    kind: crate::observability::AlertKind::EdgeOffline { edge: id },
                                },
                            );
                        }
                        debug!(peer = %id.fmt_short(), %reason, "iroh: edge disconnected");
                    });
                });
            }
        });
    }

    async fn bind_once(&self) -> Result<&Bound> {
        self.bound
            .get_or_try_init(|| async {
                let max_streams = crate::transport::max_streams_from_env(
                    crate::transport::GATEWAY_MAX_STREAMS_ENV,
                )
                .map_err(MeowError::Config)?
                .unwrap_or(crate::transport::DEFAULT_MAX_BIDI_STREAMS);
                let sk = SecretKey::from_bytes(&self.secret);
                let relay = crate::relay::relay_mode(&self.relay_urls)?;
                let endpoint = Endpoint::builder(iroh::endpoint::presets::N0)
                    .secret_key(sk)
                    .transport_config(crate::transport::transport_config(max_streams))
                    .alpns(vec![wire::ALPN.to_vec()])
                    .relay_mode(relay)
                    .bind()
                    .await
                    .map_err(|e| MeowError::Proxy(format!("iroh gateway bind failed: {e}")))?;

                let edges = Arc::new(DashMap::new());
                info!(id = %endpoint.id().fmt_short(), "iroh gateway endpoint bound");
                self.spawn_accept_loop(endpoint.clone(), Arc::clone(&edges));

                Ok(Bound { endpoint, edges })
            })
            .await
    }

    /// Eagerly bind the endpoint at startup so edges can connect before the
    /// first proxied flow. Idempotent. Returns the gateway's EndpointId.
    pub async fn ensure_bound(&self) -> Result<EndpointId> {
        Ok(self.bind_once().await?.endpoint.id())
    }

    /// Number of authenticated edges currently connected (0 before first bind).
    /// Unauthenticated token-bearing edges that have not sent a valid HELLO are
    /// intentionally excluded from selection and diagnostics.
    pub fn edge_count(&self) -> usize {
        self.bound
            .get()
            .map_or(0, |b| b.edges.iter().filter(|e| e.authenticated).count())
    }

    pub fn has_edge(&self, id: &EndpointId) -> bool {
        self.bound
            .get()
            .is_some_and(|b| b.edges.get(id).is_some_and(|e| e.authenticated))
    }

    /// Snapshot of all authenticated edges, for the REST API / diagnostics.
    pub fn edge_snapshot(&self) -> Vec<EdgeInfo> {
        self.bound.get().map_or_else(Vec::new, |b| {
            b.edges
                .iter()
                .filter(|e| e.authenticated)
                .map(|e| EdgeInfo {
                    endpoint_id: *e.key(),
                    egress_ip: e.value().egress_ip.clone(),
                    connected_at: e.value().connected_at,
                    active_streams: crate::observability::observability()
                        .edge_active_streams(e.key()),
                })
                .collect()
        })
    }

    /// Capture the exact live connection under the same registry guard as
    /// its capability, admission and egress checks. Never fall back to v1.
    fn checked_geo_connection(&self, id: &EndpointId, ip_digest: &str) -> Option<Connection> {
        let bound = self.bound.get()?;
        if bound.endpoint.id() != self.endpoint_id() {
            return None;
        }
        let admission = self.allowed.as_ref()?.get(id)?;
        let edge = bound.edges.get(id)?;
        if !edge.authenticated
            || edge.conn.close_reason().is_some()
            || !bool::from(edge.geo_token_hash?.ct_eq(&admission.token_hash?))
            || meow_common::geo::ip_digest(edge.egress_ip.parse().ok()?) != ip_digest
        {
            return None;
        }
        Some(edge.conn.clone())
    }

    pub(crate) fn geo_connection(&self, id: &EndpointId, ip_digest: &str) -> Option<usize> {
        Some(self.checked_geo_connection(id, ip_digest)?.stable_id())
    }

    pub(crate) async fn dial_geo(
        &self,
        id: &EndpointId,
        target: wire::Target,
        port: u16,
        trace_id: [u8; 16],
        generation: usize,
        ip_digest: &str,
    ) -> Result<crate::conn::IrohStreamConn> {
        let conn = self
            .checked_geo_connection(id, ip_digest)
            .filter(|c| c.stable_id() == generation)
            .ok_or_else(|| MeowError::Proxy("iroh: geo edge no longer eligible".into()))?;
        self.open_stream(id, conn, target, port, trace_id, Some(ip_digest))
            .await
    }

    /// Dial one logical TCP flow through edge `id` to `target`.
    pub async fn dial(
        &self,
        id: &EndpointId,
        target: wire::Target,
        port: u16,
        trace_id: [u8; 16],
    ) -> Result<crate::conn::IrohStreamConn> {
        let bound = self.bind_once().await?;
        let conn = bound
            .edges
            .get(id)
            .filter(|e| e.authenticated)
            .map(|e| e.value().conn.clone())
            .ok_or_else(|| {
                MeowError::Proxy(format!(
                    "iroh edge {} is not connected or not authenticated",
                    id.fmt_short()
                ))
            })?;

        self.open_stream(id, conn, target, port, trace_id, None)
            .await
    }

    async fn open_stream(
        &self,
        id: &EndpointId,
        conn: Connection,
        target: wire::Target,
        port: u16,
        trace_id: [u8; 16],
        geo_digest: Option<&str>,
    ) -> Result<crate::conn::IrohStreamConn> {
        // UP-04/OBS-04: feed the LIVE iroh link type into the relay-ratio
        // window instead of leaving `record_edge_link` injection-only. One
        // sample per proxied connection gives the "relay fallback ratio" the
        // spec asks for. `None` means no path is selected yet (mid-handshake);
        // skip it so an unsettled connection is not counted as a direct hit.
        let _ = observe_link_sample(&conn, *id);

        let open = OpenRequest {
            target: target.clone(),
            port,
            trace_id,
            flags: 0,
        };

        let stream_fut = conn.open_bi();
        let (mut send, mut recv) = tokio::time::timeout(self.open_timeout, stream_fut)
            .await
            .map_err(|_| MeowError::Proxy("iroh: open_bi timed out".into()))?
            .map_err(|e| MeowError::Proxy(format!("iroh: open_bi failed: {e}")))?;

        // Opening a stream may block on QUIC flow control. Recheck before
        // disclosing the destination if the edge changed while waiting.
        if geo_digest
            .is_some_and(|digest| self.geo_connection(id, digest) != Some(conn.stable_id()))
        {
            return Err(MeowError::Proxy(
                "iroh: geo edge changed before OPEN".into(),
            ));
        }
        let remote_label = format!("{}:{}", target.host(), port);
        wire::write_open(&mut send, &open)
            .await
            .map_err(gateway_wire_err)?;
        let reply = wire::read_reply(&mut recv)
            .await
            .map_err(gateway_wire_err)?;
        if reply.code == wire::REPLY_BUSY {
            crate::observability::observability().record_edge_busy(*id);
        }
        wire::ensure_ok(&reply).map_err(gateway_wire_err)?;

        debug!(
            peer = %id.fmt_short(),
            target = %remote_label,
            trace = %hex::encode(trace_id),
            "iroh: tunnel established"
        );

        // P1-2: count this live stream against the edge until the returned
        // conn is dropped (close, error, reset or task cancellation).
        let active_guard = crate::observability::ActiveStreamGuard::acquire(*id);
        Ok(crate::conn::IrohStreamConn::new(send, recv, remote_label)
            .with_active_guard(active_guard))
    }

    /// Shut down the endpoint gracefully (no-op if never bound).
    pub async fn shutdown(&self) {
        if let Some(bound) = self.bound.get() {
            let _ = bound.endpoint.close().await;
        }
    }
}

#[allow(clippy::needless_pass_by_value)] // used as map_err(fn) callback — must take by value
fn gateway_wire_err(e: WireError) -> MeowError {
    if matches!(&e, WireError::Refused { code, .. } if *code == wire::REPLY_BUSY) {
        return MeowError::EdgeBusy(format!("iroh protocol: {e}"));
    }
    MeowError::Proxy(format!("iroh protocol: {e}"))
}

/// UP-04/OBS-04: sample the live link type of an established edge connection
/// and feed it into the relay-ratio window. `true` means the currently
/// selected QUIC path is relayed; `false` means a direct IP path. If no path
/// is selected yet (connection still settling), nothing is recorded so an
/// unsettled connection is not miscounted as a direct hit.
///
/// Returns `Some(via_relay)` when a sample was recorded, `None` otherwise.
/// Kept as a free function so the link-type logic is unit-testable without a
/// full gateway, and so the dial path stays readable.
fn observe_link_sample(conn: &Connection, edge: EndpointId) -> Option<bool> {
    let via_relay = conn
        .paths()
        .iter()
        .find(iroh::endpoint::Path::is_selected)
        .map(|path| path.is_relay())?;
    crate::observability::observability().record_edge_link(edge, via_relay);
    Some(via_relay)
}

// ─── Process-global gateway ────────────────────────────────────────────────
//
// Config parsing is synchronous and each `type: iroh` proxy is parsed
// independently, but all must share ONE iroh Endpoint. The global is
// configured once from the gateway secret (env var / explicit call) and read
// by every adapter. Returns an error-free Option because a missing key is a
// config-time concern handled by the parser, not a dial-time panic.

static GLOBAL_GATEWAY: OnceLock<Arc<IrohGateway>> = OnceLock::new();

/// Install the process-global gateway. Returns false if already installed.
pub fn set_global_gateway(gateway: Arc<IrohGateway>) -> bool {
    GLOBAL_GATEWAY.set(gateway).is_ok()
}

/// Access the process-global gateway, if configured.
pub fn gateway_global() -> Option<&'static Arc<IrohGateway>> {
    GLOBAL_GATEWAY.get()
}

/// Parse a hex-encoded EndpointId (the edge's stable identity).
pub fn parse_endpoint_id(text: &str) -> Result<EndpointId> {
    text.trim()
        .parse::<EndpointId>()
        .map_err(|e| MeowError::Config(format!("invalid iroh endpoint-id '{text}': {e}")))
}

/// Parse a 64-char hex secret key into bytes.
pub fn parse_secret_hex(text: &str) -> Result<SecretKeyBytes> {
    let raw = hex::decode(text.trim())
        .map_err(|e| MeowError::Config(format!("iroh gateway key is not valid hex: {e}")))?;
    let arr: [u8; 32] = raw.try_into().map_err(|v: Vec<u8>| {
        MeowError::Config(format!(
            "iroh gateway key must be 32 bytes (64 hex chars), got {}",
            v.len()
        ))
    })?;
    Ok(arr)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn geo_requires_matching_gateway_token_capability_ip_and_generation() {
        use iroh::{endpoint::presets::Minimal, RelayMode};
        use meow_common::geo::ip_digest;

        async fn endpoint(key: u8) -> Endpoint {
            Endpoint::builder(Minimal)
                .secret_key(SecretKey::from_bytes(&[key; 32]))
                .relay_mode(RelayMode::Disabled)
                .alpns(vec![wire::ALPN.to_vec()])
                .bind()
                .await
                .unwrap()
        }

        for (key, token, capabilities, eligible) in [
            (90, Some(hash_token("valid")), 3, true),
            (90, Some(hash_token("valid")), 1, false),
            (90, None, 3, false),
            (91, Some(hash_token("valid")), 3, false),
        ] {
            let server = endpoint(key).await;
            let client = endpoint(92).await;
            let id = client.id();
            let address = server.addr();
            let gateway = IrohGateway::new([90; 32], Some(HashMap::new()), Duration::from_secs(1));
            gateway.allow_edge_with_token(id, Arc::from("home"), token);
            gateway.install_endpoint(server);
            let conn = client.connect(address, wire::ALPN).await.unwrap();
            let mut send = conn.open_uni().await.unwrap();
            wire::write_hello(
                &mut send,
                &wire::HelloFrame {
                    version: 1,
                    egress_ip: "2001:db8:0::1".into(),
                    capabilities,
                    proto: "meow-edge/1".into(),
                    token: "valid".into(),
                },
            )
            .await
            .unwrap();
            send.finish().unwrap();
            tokio::time::timeout(Duration::from_secs(5), async {
                while !gateway
                    .edge_snapshot()
                    .iter()
                    .any(|e| !e.egress_ip.is_empty())
                {
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
            })
            .await
            .unwrap();

            let digest = ip_digest("2001:db8::1".parse().unwrap());
            let generation = gateway.geo_connection(&id, &digest);
            assert_eq!(generation.is_some(), eligible);
            if let Some(generation) = generation {
                let wrong = ip_digest("2001:db8::2".parse().unwrap());
                assert_eq!(gateway.geo_connection(&id, &wrong), None);
                for (expected, ip) in [(generation.wrapping_add(1), &digest), (generation, &wrong)]
                {
                    let result = tokio::time::timeout(
                        Duration::from_secs(1),
                        gateway.dial_geo(
                            &id,
                            wire::Target::Ipv4([192, 0, 2, 5]),
                            443,
                            [0; 16],
                            expected,
                            ip,
                        ),
                    )
                    .await
                    .unwrap();
                    assert!(result.is_err());
                }
                let mut update = conn.open_uni().await.unwrap();
                wire::write_egress_update(&mut update, "2001:db8::2")
                    .await
                    .unwrap();
                update.finish().unwrap();
                tokio::time::timeout(Duration::from_secs(5), async {
                    while gateway.geo_connection(&id, &wrong) != Some(generation) {
                        tokio::time::sleep(Duration::from_millis(10)).await;
                    }
                })
                .await
                .unwrap();
                assert_eq!(gateway.geo_connection(&id, &digest), None);
                gateway.allow_edge_with_token(id, Arc::from("home"), Some(hash_token("rotated")));
                assert_eq!(gateway.geo_connection(&id, &wrong), None);
            }
            gateway.shutdown().await;
        }
    }

    #[test]
    fn admission_register_and_query() {
        let id = SecretKey::from_bytes(&[0x55; 32]).public();
        let gw = IrohGateway::new([0x11; 32], Some(HashMap::new()), Duration::from_secs(1));
        assert!(gw.admission_enabled());
        assert!(gw.allow_edge(id, Arc::from("edge-a")));
        assert!(gw.allow_edge(id, Arc::from("edge-a")));
        assert!(!gw.allow_edge(id, Arc::from("edge-b"))); // conflicting label
    }

    #[test]
    fn accept_any_has_no_admission() {
        let gw = IrohGateway::new([0x22; 32], None, Duration::from_secs(1));
        assert!(!gw.admission_enabled());
        assert!(gw.allow_edge(SecretKey::from_bytes(&[0x66; 32]).public(), Arc::from("x")));
    }

    #[test]
    fn token_hash_is_stable_and_secret_dependent() {
        let a = hash_token("shared-secret-1");
        let b = hash_token("shared-secret-1");
        let c = hash_token("shared-secret-2");
        assert_eq!(a, b);
        assert_ne!(a, c);
        // SHA-256 of empty string, so the helper is a plain digest with no salt.
        assert_eq!(a.len(), 32);
    }

    #[test]
    fn token_rotation_keeps_label_and_replaces_digest() {
        let id = SecretKey::from_bytes(&[0x77; 32]).public();
        let gw = IrohGateway::new([0x33; 32], Some(HashMap::new()), Duration::from_secs(1));
        let h1 = hash_token("old-token");
        let h2 = hash_token("new-token");
        assert!(gw.allow_edge_with_token(id, Arc::from("edge-a"), Some(h1)));
        let allowed = gw.allowed.as_ref().unwrap();
        assert_eq!(allowed.get(&id).unwrap().token_hash, Some(h1));
        // Same label, new token: rotation allowed.
        assert!(gw.allow_edge_with_token(id, Arc::from("edge-a"), Some(h2)));
        assert_eq!(allowed.get(&id).unwrap().token_hash, Some(h2));
        // Different label: rejected.
        assert!(!gw.allow_edge_with_token(id, Arc::from("edge-b"), Some(h2)));
    }

    fn temp_admission_path(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "meow-gateway-admission-{tag}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(&dir).unwrap();
        dir.join("admission.json")
    }

    #[test]
    fn admission_snapshot_lists_registered_edges_even_when_offline() {
        let id = SecretKey::from_bytes(&[0x91; 32]).public();
        let gw = IrohGateway::new([0x44; 32], Some(HashMap::new()), Duration::from_secs(1));
        let h = hash_token("edge-token");
        assert!(gw.allow_edge_with_token(id, Arc::from("home-pc"), Some(h)));
        let snap = gw.admission_snapshot();
        assert_eq!(snap.len(), 1);
        assert_eq!(snap[0].endpoint_id, id);
        assert_eq!(snap[0].label.as_ref(), "home-pc");
        assert!(snap[0].token_required);
        assert!(!snap[0].connected);
        // Accept-any mode exposes no admission list.
        let open = IrohGateway::new([0x45; 32], None, Duration::from_secs(1));
        assert!(open.admission_snapshot().is_empty());
    }

    #[test]
    fn runtime_admission_mutations_survive_restart_and_config_reload() {
        let path = temp_admission_path("roundtrip");
        let dir = path.parent().unwrap().to_path_buf();
        let added = SecretKey::from_bytes(&[0x92; 32]).public();
        let yaml_edge = SecretKey::from_bytes(&[0x93; 32]).public();
        let secret = "super-secret-edge-token";

        let gw = IrohGateway::new([0x46; 32], Some(HashMap::new()), Duration::from_secs(1));
        gw.attach_admission_store(path.clone()).unwrap();
        assert!(gw
            .admit_edge_persisted(added, Arc::from("console-edge"), Some(hash_token(secret)))
            .unwrap());
        // Config-declared edge registered, then revoked at runtime.
        assert!(gw.allow_edge_with_token(yaml_edge, Arc::from("yaml-edge"), None));
        assert!(gw.revoke_edge(&yaml_edge));

        let body = fs::read_to_string(&path).unwrap();
        assert!(body.contains("console-edge"));
        assert!(
            !body.contains(secret),
            "cleartext token must never reach the state file"
        );
        assert!(body.contains(&hex::encode(hash_token(secret))));

        // Restart: YAML registers the config edge again, then the overlay is
        // attached. Runtime add is restored; runtime revoke still wins.
        let gw2 = IrohGateway::new([0x46; 32], Some(HashMap::new()), Duration::from_secs(1));
        gw2.allow_edge_with_token(yaml_edge, Arc::from("yaml-edge"), None);
        gw2.attach_admission_store(path.clone()).unwrap();
        let snap = gw2.admission_snapshot();
        assert!(snap.iter().any(|info| info.endpoint_id == added
            && info.label.as_ref() == "console-edge"
            && info.token_required
            && !info.connected));
        assert!(
            !snap.iter().any(|info| info.endpoint_id == yaml_edge),
            "runtime revoke must survive restart even though YAML declares the edge"
        );

        // Config reload re-registers the YAML edge while the store is
        // attached: the recorded revoke still outranks it.
        assert!(gw2.allow_edge_with_token(yaml_edge, Arc::from("yaml-edge"), None));
        assert!(!gw2
            .admission_snapshot()
            .iter()
            .any(|info| info.endpoint_id == yaml_edge));

        // Re-admitting from the console clears the revoke and persists it.
        assert!(gw2
            .admit_edge_persisted(yaml_edge, Arc::from("yaml-edge"), None)
            .unwrap());
        let gw3 = IrohGateway::new([0x46; 32], Some(HashMap::new()), Duration::from_secs(1));
        gw3.allow_edge_with_token(yaml_edge, Arc::from("yaml-edge"), None);
        gw3.attach_admission_store(path).unwrap();
        assert!(gw3
            .admission_snapshot()
            .iter()
            .any(|info| info.endpoint_id == yaml_edge));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn persisted_admission_rejects_conflicting_label_and_corrupt_state() {
        let path = temp_admission_path("conflict");
        let dir = path.parent().unwrap().to_path_buf();
        let id = SecretKey::from_bytes(&[0x94; 32]).public();
        let gw = IrohGateway::new([0x47; 32], Some(HashMap::new()), Duration::from_secs(1));
        assert!(gw.allow_edge_with_token(id, Arc::from("edge-a"), None));
        gw.attach_admission_store(path).unwrap();
        assert!(!gw
            .admit_edge_persisted(id, Arc::from("edge-b"), None)
            .unwrap());

        let bad = dir.join("bad.json");
        fs::write(&bad, b"{not json").unwrap();
        assert!(gw.attach_admission_store(bad).is_err());
        // The previous healthy store stays attached and usable.
        assert!(gw
            .admit_edge_persisted(
                SecretKey::from_bytes(&[0x95; 32]).public(),
                Arc::from("edge-c"),
                None
            )
            .unwrap());
        let _ = fs::remove_dir_all(&dir);
    }
}
