//! Read current P1 sessions from the controller's atomic snapshot. The only
//! writable data is the separate list of directional collaboration grants.
use super::*;
use crate::{AccountState, AccountStore};
use std::{
    fs,
    io::{self, Write},
    os::unix::fs::OpenOptionsExt,
    path::{Path, PathBuf},
};

struct Pilot {
    accounts: PathBuf,
    trust: PathBuf,
    owner_hash: String,
}
impl Pilot {
    fn load(&self) -> io::Result<AccountState> {
        let mut state: AccountState = serde_json::from_slice(&fs::read(&self.accounts)?)?;
        if state.version != crate::ACCOUNT_STATE_VERSION {
            return Err(io::Error::other("unsupported account version"));
        }
        state
            .accounts
            .retain(|a| a.is_active() && hash_invite_code(&a.owner_id) == self.owner_hash);
        state.device_sessions.clear();
        state
            .sessions
            .retain(|s| state.accounts.iter().any(|a| a.account_id == s.account_id));
        state.collab_trust = match fs::read(&self.trust) {
            Ok(bytes) => serde_json::from_slice(&bytes)?,
            Err(e) if e.kind() == io::ErrorKind::NotFound => Vec::new(),
            Err(e) => return Err(e),
        };
        Ok(state)
    }
    fn persist(&self, state: &AccountState) -> io::Result<()> {
        let tmp = self.trust.with_extension("tmp");
        let mut f = fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(&tmp)?;
        f.write_all(&serde_json::to_vec(&state.collab_trust)?)?;
        f.sync_all()?;
        fs::rename(tmp, &self.trust)?;
        fs::File::open(self.trust.parent().unwrap())?.sync_all()
    }
}
impl AccountStore for Pilot {
    fn snapshot(&self) -> AccountState {
        // Unreadable snapshots authorize no sessions. Never use a cached copy.
        self.load().unwrap_or_default()
    }
    fn update(
        &self,
        f: &mut dyn FnMut(&mut AccountState) -> Result<(), String>,
    ) -> Result<(), String> {
        // All changes are serialized by the registry for this single process.
        let mut state = self.load().map_err(|e| e.to_string())?;
        f(&mut state)?;
        self.persist(&state).map_err(|e| e.to_string())
    }
}
const LEASES: &str = "/socket/leases.json";
async fn request(
    State(pilot): State<Arc<Pilot>>,
    Extension(registry): Extension<Registry>,
    headers: HeaderMap,
    Json(op): Json<Op>,
) -> Result<axum::response::Response, ApiError> {
    use axum::response::IntoResponse;
    tokio::task::spawn_blocking(move || {
        let result = handle(&*pilot, &registry, &headers, op).map(IntoResponse::into_response);
        if result.is_ok() {
            leases::save(Path::new(LEASES), &registry)
                .map_err(|_| ApiError(StatusCode::SERVICE_UNAVAILABLE, "lease_unavailable"))?;
        }
        result
    })
    .await
    .map_err(|_| invalid())?
}
pub async fn run() -> io::Result<()> {
    let owner_hash = fs::read_to_string("/owner.sha256")
        .map_err(|_| io::Error::other("cannot read owner filter"))?
        .trim()
        .to_owned();
    if owner_hash.len() != 64 || !owner_hash.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(io::Error::other("missing pilot owner"));
    }
    let pilot = Pilot {
        accounts: "/billing/accounts.json".into(),
        trust: "/state/trust.json".into(),
        owner_hash,
    };
    let snapshot = pilot
        .load()
        .map_err(|_| io::Error::other("unable to load account or trust snapshot"))?;
    let lock = fs::File::create("/state/lock")?;
    lock.try_lock().map_err(io::Error::from)?;
    let path = Path::new(LEASES);
    let registry = leases::restore(path, &snapshot).unwrap_or_default();
    leases::save(path, &registry)?;
    let sweep = Arc::clone(&registry);
    tokio::spawn(async move {
        loop {
            tokio::time::sleep(Duration::from_secs(5)).await;
            if path.exists() {
                let _ = leases::save(path, &sweep);
            }
        }
    });
    let socket = Path::new("/socket/api.sock");
    if socket.try_exists()? {
        fs::remove_file(socket)?;
    }
    let listener = tokio::net::UnixListener::bind(socket)?;
    let app = Router::new()
        .route("/api/v1/account/collab-directory", post(request))
        .layer(DefaultBodyLimit::max(1024))
        .layer(Extension(registry))
        .with_state(Arc::new(pilot));
    axum::serve(listener, app).await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pilot_is_owner_scoped_and_does_not_write_controller_snapshot() {
        let dir = tempfile::tempdir().unwrap();
        let pilot = Pilot {
            accounts: dir.path().join("accounts.json"),
            trust: dir.path().join("trust.json"),
            owner_hash: hash_invite_code("mac"),
        };
        let mut s = AccountState {
            version: crate::ACCOUNT_STATE_VERSION,
            ..Default::default()
        };
        let headers = |token: &str| {
            let mut h = HeaderMap::new();
            h.insert(
                header::AUTHORIZATION,
                format!("Bearer {token}").parse().unwrap(),
            );
            h
        };
        for owner in ["mac", "other"] {
            s.accounts.push(crate::UserAccount {
                account_id: owner.into(),
                owner_id: owner.into(),
                subject_id: owner.into(),
                contacts: vec![],
                terms_version: Some(crate::CURRENT_PLATFORM_TERMS_VERSION.into()),
                terms_accepted_ts_ms: Some(1),
                created_ts_ms: 1,
                closed_ts_ms: None,
                claimed_from_wallet_hash: None,
            });
            s.sessions.push(crate::RefreshSession {
                session_id: owner.into(),
                account_id: owner.into(),
                refresh_token_hash: String::new(),
                access_token_hash: hash_invite_code(&format!("acc-{owner}")),
                created_ts_ms: 1,
                access_expires_ts_ms: u64::MAX,
                refresh_expires_ts_ms: u64::MAX,
                revoked_ts_ms: None,
            });
        }
        let original = serde_json::to_vec(&s).unwrap();
        fs::write(&pilot.accounts, &original).unwrap();
        let registry = Registry::default();
        assert!(handle(&pilot, &registry, &headers("acc-mac"), Op::Ticket).is_ok());
        assert!(handle(&pilot, &registry, &headers("acc-other"), Op::Ticket).is_err());
        pilot
            .update(&mut |state| {
                state.collab_trust.push(crate::account::CollabGrant {
                    account: "mac".into(),
                    source: "a".into(),
                    target: "b".into(),
                    name: "test".into(),
                    epoch: "1".into(),
                });
                Ok(())
            })
            .unwrap();
        assert_eq!(fs::read(&pilot.accounts).unwrap(), original);
        assert_eq!(pilot.load().unwrap().collab_trust.len(), 1);
        let lease_path = dir.path().join("runtime.json");
        let key = hash_invite_code("temporary-grant");
        let entry = |expires| Entry {
            account: "mac".into(),
            access_hash: hash_invite_code("acc-mac"),
            expires,
            device: Some(Device {
                id: "our-device".into(),
                code: format!("{}@127.0.0.1:9000", "ab".repeat(32)),
                name: "test".into(),
            }),
        };
        registry
            .lock()
            .insert(key.clone(), entry(Instant::now() + Duration::from_secs(12)));
        registry.lock().insert(
            "expired".into(),
            entry(Instant::now() - Duration::from_secs(1)),
        );
        leases::save(&lease_path, &registry).unwrap();
        let reloaded = leases::restore(&lease_path, &pilot.load().unwrap()).unwrap();
        assert_eq!(reloaded.lock().len(), 1);
        assert!(reloaded.lock()[&key].expires <= Instant::now() + Duration::from_secs(12));
        assert!(!fs::read_to_string(&lease_path)
            .unwrap()
            .contains("temporary-grant"));
        s.sessions[0].revoked_ts_ms = Some(2);
        fs::write(&pilot.accounts, serde_json::to_vec(&s).unwrap()).unwrap();
        assert!(handle(&pilot, &registry, &headers("acc-mac"), Op::Ticket).is_err());
        assert!(leases::restore(&lease_path, &pilot.load().unwrap())
            .unwrap()
            .lock()
            .is_empty());
        fs::write(&pilot.accounts, b"broken").unwrap();
        assert!(pilot.load().is_err());
        assert!(handle(&pilot, &registry, &headers("acc-mac"), Op::Ticket).is_err());
    }
}
