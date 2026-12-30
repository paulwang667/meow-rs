//! P2-1 remote `BillingSink`: gateways deployed separately from the
//! controller settle over the controller's ingest HTTP API
//! (`/api/v1/billing/ingest/{reserve,finalize,release}`).
//!
//! `reqwest::blocking` owns an internal runtime, so every HTTP client is
//! built, used and dropped on a dedicated OS thread (never on a Tokio worker).
//! Each thread owns its own client:
//! - the reserve worker listens on a private priority channel and answers
//!   `reserve` synchronously so the authorization result is known before the
//!   tunnel opens (I6), never queuing behind settlements or maintenance work;
//! - a fixed pool of delivery workers (default 4, `MEOW_BILLING_WORKERS`)
//!   drains `finalize`/`release` from a bounded in-process queue. Those calls
//!   enqueue and return immediately; HTTP delivery, spooling and alerts happen
//!   on the pool. Delivery is at-least-once: on transport errors, timeouts,
//!   5xx, 401/403/404/408/429 the operation is appended as one newline-joined
//!   JSON record + fsync to a local spool log (serialized by the spool lock,
//!   O(1) per append) before the worker moves on, then replayed in order until
//!   the controller accepts it. Acknowledgements are appended in batches and
//!   the log is compacted when dead records outnumber live ones (or the backlog
//!   drains), so steady-state I/O is O(1) per operation. The ledger
//!   deduplicates by `trace_id` (I2), so retries never double-settle. Different
//!   traces may complete out of order across workers.
//! - the maintenance thread replays the spool and refreshes the authorized
//!   edge set on `retry_interval`.
//!
//! A full delivery queue returns `Backpressure` and raises an alert; spool
//! overflow or a failed spool write drops that settlement, increments
//! `spool_errors` and raises a `BillingUnavailable` alert; the gateway then
//! degrades (or refuses the dial when `fail_closed` is configured).

use std::collections::{HashSet, VecDeque};
use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::ErrorKind;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{self, Receiver, SyncSender};
use std::sync::{Arc, OnceLock};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use meow_common::{BillingError, BillingEvent, BillingSink};
use parking_lot::{Condvar, Mutex};
use reqwest::blocking::Client;
use reqwest::StatusCode;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::observability::{self, Alert, AlertKind};

pub const BILLING_ENDPOINT_ENV: &str = "MEOW_BILLING_ENDPOINT";
pub const BILLING_TOKEN_ENV: &str = "MEOW_BILLING_TOKEN";
pub const BILLING_TOKEN_FILE_ENV: &str = "MEOW_BILLING_TOKEN_FILE";
pub const BILLING_CA_CERT_ENV: &str = "MEOW_BILLING_CA_CERT";
pub const BILLING_SPOOL_ENV: &str = "MEOW_BILLING_SPOOL";
pub const BILLING_TIMEOUT_MS_ENV: &str = "MEOW_BILLING_TIMEOUT_MS";
pub const BILLING_RETRY_INTERVAL_SECS_ENV: &str = "MEOW_BILLING_RETRY_INTERVAL_SECS";
pub const BILLING_WORKERS_ENV: &str = "MEOW_BILLING_WORKERS";
pub const BILLING_MAX_SPOOL_ENV: &str = "MEOW_BILLING_MAX_SPOOL";
pub const BILLING_FAIL_CLOSED_ENV: &str = "MEOW_BILLING_FAIL_CLOSED";
pub const BILLING_AUTH_REFRESH_INTERVAL_MS_ENV: &str = "MEOW_BILLING_AUTH_REFRESH_INTERVAL_MS";
pub const BILLING_AUTH_FAIL_CLOSED_ENV: &str = "MEOW_BILLING_AUTH_FAIL_CLOSED";

const DEFAULT_TIMEOUT_MS: u64 = 2_000;
const DEFAULT_RETRY_INTERVAL_SECS: u64 = 5;
const DEFAULT_AUTH_REFRESH_INTERVAL_MS: u64 = 5_000;
const MIN_AUTH_REFRESH_INTERVAL_MS: u64 = 1_000;
const DEFAULT_WORKERS: usize = 4;
const DEFAULT_MAX_SPOOL: usize = 20_000;
const DEFAULT_SPOOL_PATH: &str = "billing-spool.json";
/// Compact the append-only spool log once at least this many acknowledged
/// (dead) records are still present and they outnumber the live ones. Keeps
/// amortized write cost O(1) per operation while bounding log growth. The log
/// is also compacted (truncated) whenever the backlog drains completely.
const COMPACT_MIN_DEAD_OPS: u64 = 256;
/// In-process queue between `finalize`/`release` callers and the delivery
/// worker pool. Bounded so sustained controller slowness surfaces backpressure
/// instead of growing unboundedly.
const DELIVERY_QUEUE_CAPACITY: usize = 8192;
/// Extra time granted to the worker beyond the HTTP timeout for spool fsync
/// and channel handoff before the caller treats an operation as unavailable.
const REPLY_GRACE: Duration = Duration::from_secs(2);

const RESERVE_PATH: &str = "/api/v1/billing/ingest/reserve";
const FINALIZE_PATH: &str = "/api/v1/billing/ingest/finalize";
const RELEASE_PATH: &str = "/api/v1/billing/ingest/release";
const AUTHORIZED_EDGES_PATH: &str = "/api/v1/billing/ingest/edges/authorized";
const CONSUMER_CREDENTIALS_PATH: &str = "/api/v1/billing/ingest/consumer-credentials";

/// Gateway-side remote settlement configuration. Secrets are carried only in
/// memory and redacted from `Debug`.
#[derive(Clone)]
pub struct RemoteBillingConfig {
    /// Controller base URL, e.g. `https://cp.example.com:9091`.
    pub endpoint: String,
    /// Dedicated ingest Bearer token (never an RBAC token).
    pub token: String,
    /// Optional PEM CA bundle used to verify the controller's HTTPS cert.
    pub ca_cert_pem: Option<Vec<u8>>,
    /// Per-request timeout for reserve/finalize/release.
    pub timeout: Duration,
    /// Local durable spool file for settlements that cannot be delivered.
    pub spool_path: PathBuf,
    /// How often the background worker retries spooled settlements.
    pub retry_interval: Duration,
    /// Number of parallel delivery workers for `finalize`/`release`
    /// (`MEOW_BILLING_WORKERS`, default 4).
    pub workers: usize,
    /// Maximum number of spooled operations before refusing new ones.
    pub max_spool: usize,
    /// Refuse dials when pre-dial authorization is unavailable (default
    /// false: P1 fail-open degradation with an alert).
    pub fail_closed: bool,
    /// Poll interval for the consumer credential authorization feed
    /// (`MEOW_BILLING_AUTH_REFRESH_INTERVAL_MS`, default 5000 ms, min 1000 ms).
    pub auth_refresh_interval: Duration,
    /// Refuse consumer dials when the authorization refresh fails
    /// (`MEOW_BILLING_AUTH_FAIL_CLOSED`; falls back to `fail_closed`).
    pub auth_fail_closed: bool,
}

impl fmt::Debug for RemoteBillingConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RemoteBillingConfig")
            .field("endpoint", &self.endpoint)
            .field("token", &"<redacted>")
            .field("ca_cert_pem", &self.ca_cert_pem.as_ref().map(Vec::len))
            .field("timeout", &self.timeout)
            .field("spool_path", &self.spool_path)
            .field("retry_interval", &self.retry_interval)
            .field("workers", &self.workers)
            .field("max_spool", &self.max_spool)
            .field("fail_closed", &self.fail_closed)
            .field("auth_refresh_interval", &self.auth_refresh_interval)
            .field("auth_fail_closed", &self.auth_fail_closed)
            .finish()
    }
}

impl RemoteBillingConfig {
    /// Build a config with production defaults for a given endpoint, token
    /// and spool path.
    pub fn new(endpoint: impl Into<String>, token: impl Into<String>, spool_path: PathBuf) -> Self {
        Self {
            endpoint: normalize_endpoint(&endpoint.into()),
            token: token.into(),
            ca_cert_pem: None,
            timeout: Duration::from_millis(DEFAULT_TIMEOUT_MS),
            spool_path,
            retry_interval: Duration::from_secs(DEFAULT_RETRY_INTERVAL_SECS),
            workers: DEFAULT_WORKERS,
            max_spool: DEFAULT_MAX_SPOOL,
            fail_closed: false,
            auth_refresh_interval: Duration::from_millis(DEFAULT_AUTH_REFRESH_INTERVAL_MS),
            auth_fail_closed: false,
        }
    }

    /// Read `MEOW_BILLING_*` from the process environment. Returns `Ok(None)`
    /// when `MEOW_BILLING_ENDPOINT` is unset, leaving the gateway unchanged.
    pub fn from_env() -> Result<Option<Self>, String> {
        Self::from_lookup(|key| std::env::var(key).ok())
    }

    fn from_lookup(lookup: impl Fn(&str) -> Option<String>) -> Result<Option<Self>, String> {
        let endpoint = lookup(BILLING_ENDPOINT_ENV)
            .map(|v| v.trim().to_owned())
            .filter(|v| !v.is_empty());
        let Some(endpoint) = endpoint else {
            return Ok(None);
        };
        if !(endpoint.starts_with("https://") || endpoint.starts_with("http://")) {
            return Err(format!(
                "{BILLING_ENDPOINT_ENV} must start with http:// or https://"
            ));
        }

        let token = match lookup(BILLING_TOKEN_FILE_ENV)
            .map(|v| v.trim().to_owned())
            .filter(|v| !v.is_empty())
        {
            Some(path) => {
                let raw = fs::read_to_string(&path).map_err(|_| {
                    format!("cannot read secret file from {BILLING_TOKEN_FILE_ENV}")
                })?;
                raw.trim_end_matches(['\n', '\r']).to_owned()
            }
            None => lookup(BILLING_TOKEN_ENV)
                .map(|v| v.trim().to_owned())
                .unwrap_or_default(),
        };
        if token.is_empty() {
            return Err(format!(
                "{BILLING_TOKEN_ENV} or {BILLING_TOKEN_FILE_ENV} is required when \
                 {BILLING_ENDPOINT_ENV} is set"
            ));
        }

        let ca_cert_pem =
            match lookup(BILLING_CA_CERT_ENV)
                .map(|v| v.trim().to_owned())
                .filter(|v| !v.is_empty())
            {
                Some(path) => Some(fs::read(&path).map_err(|_| {
                    format!("cannot read CA certificate from {BILLING_CA_CERT_ENV}")
                })?),
                None => None,
            };

        let timeout_ms: u64 = env_parse(&lookup, BILLING_TIMEOUT_MS_ENV, DEFAULT_TIMEOUT_MS)?;
        if timeout_ms == 0 {
            return Err(format!("{BILLING_TIMEOUT_MS_ENV} must be positive"));
        }
        let retry_secs: u64 = env_parse(
            &lookup,
            BILLING_RETRY_INTERVAL_SECS_ENV,
            DEFAULT_RETRY_INTERVAL_SECS,
        )?;
        if retry_secs == 0 {
            return Err(format!(
                "{BILLING_RETRY_INTERVAL_SECS_ENV} must be positive"
            ));
        }
        let workers: usize = env_parse(&lookup, BILLING_WORKERS_ENV, DEFAULT_WORKERS)?;
        if workers == 0 {
            return Err(format!("{BILLING_WORKERS_ENV} must be positive"));
        }
        let max_spool: usize = env_parse(&lookup, BILLING_MAX_SPOOL_ENV, DEFAULT_MAX_SPOOL)?;
        if max_spool == 0 {
            return Err(format!("{BILLING_MAX_SPOOL_ENV} must be positive"));
        }
        let spool_path = lookup(BILLING_SPOOL_ENV)
            .map(|v| v.trim().to_owned())
            .filter(|v| !v.is_empty())
            .map_or_else(|| PathBuf::from(DEFAULT_SPOOL_PATH), PathBuf::from);
        let to_bool = |v: Option<String>| {
            v.is_some_and(|v| {
                matches!(
                    v.trim().to_ascii_lowercase().as_str(),
                    "1" | "true" | "yes" | "on"
                )
            })
        };
        let fail_closed = to_bool(lookup(BILLING_FAIL_CLOSED_ENV));
        let auth_refresh_ms = env_parse(
            &lookup,
            BILLING_AUTH_REFRESH_INTERVAL_MS_ENV,
            DEFAULT_AUTH_REFRESH_INTERVAL_MS,
        )?;
        if auth_refresh_ms < MIN_AUTH_REFRESH_INTERVAL_MS {
            return Err(format!(
                "{BILLING_AUTH_REFRESH_INTERVAL_MS_ENV} must be >= {MIN_AUTH_REFRESH_INTERVAL_MS}"
            ));
        }
        let auth_fail_closed =
            lookup(BILLING_AUTH_FAIL_CLOSED_ENV).map_or(fail_closed, |v| to_bool(Some(v)));

        Ok(Some(Self {
            endpoint: normalize_endpoint(&endpoint),
            token,
            ca_cert_pem,
            timeout: Duration::from_millis(timeout_ms),
            spool_path,
            retry_interval: Duration::from_secs(retry_secs),
            workers,
            max_spool,
            fail_closed,
            auth_refresh_interval: Duration::from_millis(auth_refresh_ms),
            auth_fail_closed,
        }))
    }
}

fn normalize_endpoint(endpoint: &str) -> String {
    endpoint.trim().trim_end_matches('/').to_owned()
}

fn env_parse<T>(
    lookup: &impl Fn(&str) -> Option<String>,
    key: &str,
    default: T,
) -> Result<T, String>
where
    T: std::str::FromStr,
{
    match lookup(key)
        .map(|v| v.trim().to_owned())
        .filter(|v| !v.is_empty())
    {
        Some(raw) => raw
            .parse::<T>()
            .map_err(|_| format!("{key} is not a valid value")),
        None => Ok(default),
    }
}

/// Point-in-time worker counters for diagnostics and tests.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize)]
pub struct RemoteBillingStats {
    /// Settlements currently persisted in the spool awaiting delivery.
    pub pending: u64,
    /// Settlements that were spooled after a transient failure.
    pub spooled_total: u64,
    /// Successful HTTP deliveries (direct and replayed).
    pub delivered_total: u64,
    /// Permanently rejected operations dropped without replay (e.g. 409).
    pub dropped_permanent: u64,
    /// Spool write failures or overflow rejections.
    pub spool_errors: u64,
}

#[derive(Debug, Default)]
struct Counters {
    pending: AtomicU64,
    spooled_total: AtomicU64,
    delivered_total: AtomicU64,
    dropped_permanent: AtomicU64,
    spool_errors: AtomicU64,
}

impl Counters {
    fn snapshot(&self) -> RemoteBillingStats {
        RemoteBillingStats {
            pending: self.pending.load(Ordering::Relaxed),
            spooled_total: self.spooled_total.load(Ordering::Relaxed),
            delivered_total: self.delivered_total.load(Ordering::Relaxed),
            dropped_permanent: self.dropped_permanent.load(Ordering::Relaxed),
            spool_errors: self.spool_errors.load(Ordering::Relaxed),
        }
    }
}

/// Process-global counters for the sink installed by [`install_from_env`].
static GLOBAL_STATS: OnceLock<Arc<Counters>> = OnceLock::new();

/// Point-in-time ingest failure/backlog counters for the process-wide remote
/// billing sink (P2-6), surfaced on the data-plane Prometheus endpoint.
/// Returns `None` when remote billing is not installed in this process.
pub fn global_stats() -> Option<RemoteBillingStats> {
    GLOBAL_STATS.get().map(|c| c.snapshot())
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
enum SpoolOp {
    Finalize { event: BillingEvent },
    Release { trace_id: String },
}

impl SpoolOp {
    fn trace_id(&self) -> &str {
        match self {
            Self::Finalize { event } => &event.trace_id,
            Self::Release { trace_id } => trace_id,
        }
    }
}

/// One line of the append-only spool log. `Op` records are durable settlement
/// operations appended by delivery workers; `Ack` records retire the listed
/// sequence numbers after replay or direct delivery. Old logs migrated from the
/// former whole-file JSON array format are plain `Op` records.
#[derive(Debug, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
enum SpoolRecordRef<'a> {
    Op { seq: u64, op: &'a SpoolOp },
    Ack { seqs: &'a [u64] },
}

#[derive(Debug, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
enum SpoolRecord {
    Op { seq: u64, op: SpoolOp },
    Ack { seqs: Vec<u64> },
}

fn encode_record(record: &SpoolRecordRef<'_>) -> Result<Vec<u8>, String> {
    let mut line =
        serde_json::to_vec(record).map_err(|e| format!("spool serialization failed: {e}"))?;
    line.push(b'\n');
    Ok(line)
}

/// A spooled operation tagged with its log sequence number.
#[derive(Debug, Clone)]
struct SpoolEntry {
    seq: u64,
    op: SpoolOp,
}

struct ReserveRequest {
    trace_id: String,
    credential_hash: String,
    hold: i64,
    reply: SyncSender<Result<(), BillingError>>,
}

enum Delivery {
    Delivered,
    Permanent(String),
    Transient(String),
}

/// Bounded FIFO between the sink (producer) and the delivery worker pool
/// (consumers). Producers never block on it: a full or closed queue surfaces
/// as `Backpressure` / `Unavailable` at the enqueue site.
struct OpQueue {
    state: Mutex<OpQueueState>,
    ready: Condvar,
    capacity: usize,
}

struct OpQueueState {
    ops: VecDeque<SpoolOp>,
    closed: bool,
}

impl OpQueue {
    fn new(capacity: usize) -> Self {
        Self {
            state: Mutex::new(OpQueueState {
                ops: VecDeque::new(),
                closed: false,
            }),
            ready: Condvar::new(),
            capacity,
        }
    }

    fn try_push(&self, op: SpoolOp) -> Result<(), BillingError> {
        let mut state = self.state.lock();
        if state.closed {
            return Err(BillingError::Unavailable);
        }
        if state.ops.len() >= self.capacity {
            return Err(BillingError::Backpressure);
        }
        state.ops.push_back(op);
        self.ready.notify_one();
        Ok(())
    }

    /// Pop the next operation, blocking until one is available or the queue is
    /// closed and drained.
    fn pop(&self) -> Option<SpoolOp> {
        let mut state = self.state.lock();
        loop {
            if let Some(op) = state.ops.pop_front() {
                return Some(op);
            }
            if state.closed {
                return None;
            }
            self.ready.wait(&mut state);
        }
    }

    /// Stop accepting new operations and wake every waiting worker; workers
    /// still drain whatever was already queued before exiting.
    fn close(&self) {
        let mut state = self.state.lock();
        state.closed = true;
        self.ready.notify_all();
    }
}

/// Pick the platform-owned egress edge from the controller's authorized-edge
/// feed. The controller already filters this feed to owned + eligible edges,
/// so a `platform-datacenter` owner label is sufficient; sorting keeps the
/// choice deterministic if several platform edges are authorized.
fn select_platform_egress_edge(edges: &[SyncedEdge]) -> Option<String> {
    edges
        .iter()
        .filter(|e| e.owner_id.as_deref() == Some(meow_common::billing::PLATFORM_EGRESS_OWNER))
        .map(|e| e.edge_id.clone())
        .min()
}

#[derive(Clone, Debug, Deserialize)]
struct SyncedEdge {
    edge_id: String,
    #[serde(default)]
    owner_id: Option<String>,
}

/// Synchronous remote `BillingSink`. Wrap in
/// [`crate::billing::ChannelBillingSink`] before injecting into the gateway.
/// `reserve` blocks on the reserve worker's reply; `finalize`/`release` only
/// enqueue the operation and return.
pub struct RemoteBillingSink {
    reserve_tx: Mutex<Option<mpsc::Sender<ReserveRequest>>>,
    queue: Arc<OpQueue>,
    timeout: Duration,
    fail_closed: bool,
    workers: usize,
    counters: Arc<Counters>,
    shutdown: Arc<Shutdown>,
    handles: Vec<JoinHandle<()>>,
}

impl Drop for RemoteBillingSink {
    fn drop(&mut self) {
        self.shutdown.trigger();
        self.queue.close();
        self.reserve_tx.lock().take();
        for handle in self.handles.drain(..) {
            let _ = handle.join();
        }
    }
}

impl fmt::Debug for RemoteBillingSink {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RemoteBillingSink")
            .field("timeout", &self.timeout)
            .field("fail_closed", &self.fail_closed)
            .field("workers", &self.workers)
            .field("stats", &self.counters.snapshot())
            .finish()
    }
}

impl RemoteBillingSink {
    /// Start the reserve worker, the delivery worker pool and the maintenance
    /// thread, then return the sink. All threads exit when the sink is dropped.
    pub fn spawn(config: RemoteBillingConfig) -> Result<Arc<Self>, String> {
        if config.workers == 0 {
            return Err(format!("{BILLING_WORKERS_ENV} must be positive"));
        }
        let timeout = config.timeout;
        let fail_closed = config.fail_closed;
        let workers = config.workers;
        let counters = Arc::new(Counters::default());
        let shutdown = Arc::new(Shutdown::new());
        let core = Arc::new(RemoteCore::new(
            config,
            Arc::clone(&counters),
            Arc::clone(&shutdown),
        ));
        let queue = Arc::new(OpQueue::new(DELIVERY_QUEUE_CAPACITY));
        let (reserve_tx, reserve_rx) = mpsc::channel::<ReserveRequest>();
        let (ready_tx, ready_rx) = mpsc::channel::<Result<(), String>>();

        let mut spawned = Vec::with_capacity(workers + 2);
        {
            let core = Arc::clone(&core);
            let ready = ready_tx.clone();
            spawned.push(spawn_named("meow-billing-reserve", move || {
                reserve_loop(&core, &reserve_rx, &ready);
            }));
        }
        for index in 0..workers {
            let core = Arc::clone(&core);
            let queue = Arc::clone(&queue);
            let ready = ready_tx.clone();
            spawned.push(spawn_named(
                &format!("meow-billing-worker-{index}"),
                move || worker_loop(&core, &queue, &ready),
            ));
        }
        {
            let core = Arc::clone(&core);
            let ready = ready_tx.clone();
            spawned.push(spawn_named("meow-billing-maint", move || {
                maintenance_loop(&core, &ready);
            }));
        }
        drop(ready_tx);

        let mut handles = Vec::with_capacity(spawned.len());
        let mut spawn_error = None;
        for result in spawned {
            match result {
                Ok(handle) => handles.push(handle),
                Err(e) => {
                    if spawn_error.is_none() {
                        spawn_error = Some(e);
                    }
                }
            }
        }
        if let Some(err) = spawn_error {
            abort_startup(&shutdown, &queue, reserve_tx, handles);
            return Err(err);
        }

        let mut startup_error = None;
        for _ in 0..(workers + 2) {
            let result = ready_rx
                .recv()
                .unwrap_or_else(|_| Err("remote billing worker exited during startup".into()));
            if let Err(e) = result {
                if startup_error.is_none() {
                    startup_error = Some(e);
                }
            }
        }
        if let Some(err) = startup_error {
            abort_startup(&shutdown, &queue, reserve_tx, handles);
            return Err(err);
        }

        Ok(Arc::new(Self {
            reserve_tx: Mutex::new(Some(reserve_tx)),
            queue,
            timeout,
            fail_closed,
            workers,
            counters,
            shutdown,
            handles,
        }))
    }

    /// Diagnostic counters snapshot.
    pub fn stats(&self) -> RemoteBillingStats {
        self.counters.snapshot()
    }

    fn dispatch(&self, request: ReserveRequest) -> Result<(), BillingError> {
        let guard = self.reserve_tx.lock();
        let Some(tx) = guard.as_ref() else {
            return Err(BillingError::Unavailable);
        };
        tx.send(request).map_err(|_| BillingError::Unavailable)
    }

    /// Enqueue a settlement without blocking. A full or closed queue surfaces
    /// here as `Backpressure` / `Unavailable` (the caller still sees the error).
    fn enqueue(&self, op: SpoolOp, trace_id: &str) -> Result<(), BillingError> {
        match self.queue.try_push(op) {
            Ok(()) => Ok(()),
            Err(BillingError::Backpressure) => {
                tracing::warn!(
                    trace_id,
                    "remote billing delivery queue is full; dropping settlement"
                );
                observability::observability().emit(Alert {
                    ts_ms: observability::observability_now_ms(),
                    trace_id: Some(trace_id.to_owned()),
                    kind: AlertKind::BillingBackpressure {
                        trace_id: trace_id.to_owned(),
                    },
                });
                Err(BillingError::Backpressure)
            }
            Err(err) => Err(err),
        }
    }
}

impl BillingSink for RemoteBillingSink {
    fn reserve(
        &self,
        trace_id: &str,
        credential_hash: &str,
        hold: i64,
    ) -> Result<(), BillingError> {
        let (reply_tx, reply_rx) = mpsc::sync_channel(1);
        self.dispatch(ReserveRequest {
            trace_id: trace_id.to_owned(),
            credential_hash: credential_hash.to_owned(),
            hold,
            reply: reply_tx,
        })?;
        reply_rx
            .recv_timeout(self.timeout + REPLY_GRACE)
            .map_err(|_| BillingError::Unavailable)?
    }

    fn finalize(&self, event: BillingEvent) -> Result<(), BillingError> {
        let trace_id = event.trace_id.clone();
        self.enqueue(SpoolOp::Finalize { event }, &trace_id)
    }

    fn release(&self, trace_id: &str) -> Result<(), BillingError> {
        self.enqueue(
            SpoolOp::Release {
                trace_id: trace_id.to_owned(),
            },
            trace_id,
        )
    }

    fn fail_closed(&self) -> bool {
        self.fail_closed
    }
}

/// Shutdown signal shared between the sink and the maintenance thread so a
/// dropped sink wakes the maintenance thread out of its retry-interval wait.
struct Shutdown {
    flag: AtomicBool,
    lock: Mutex<()>,
    wake: Condvar,
}

impl Shutdown {
    fn new() -> Self {
        Self {
            flag: AtomicBool::new(false),
            lock: Mutex::new(()),
            wake: Condvar::new(),
        }
    }

    fn is_set(&self) -> bool {
        self.flag.load(Ordering::Acquire)
    }

    fn trigger(&self) {
        self.flag.store(true, Ordering::Release);
        let _guard = self.lock.lock();
        self.wake.notify_all();
    }

    /// Sleep for `interval`, waking early when shutdown is triggered.
    fn wait(&self, interval: Duration) {
        if self.is_set() {
            return;
        }
        let mut guard = self.lock.lock();
        if self.is_set() {
            return;
        }
        let _ = self.wake.wait_for(&mut guard, interval);
    }
}

/// Durable spool shared by the delivery workers (which append new transient
/// failures) and the maintenance thread (which replays the backlog and appends
/// acknowledgements). All fields and the append handle are guarded by the
/// spool mutex in [`RemoteCore`].
///
/// On-disk format is a newline-delimited append log (`SpoolRecord`), created
/// 0600 inside a 0700 directory. Every mutation is a single append + fsync, so
/// spooling or acknowledging an operation is O(1) regardless of backlog size.
/// Compaction rewrites only the live entries through a temp file + rename; it
/// runs when enough dead records accumulate or the backlog empties.
struct SpoolState {
    path: PathBuf,
    file: Option<File>,
    pending: Vec<SpoolEntry>,
    next_seq: u64,
    offline: bool,
    /// Acknowledged entries still physically present in the log.
    dead_ops: u64,
    /// Minimum dead entries before a non-empty log is compacted.
    compact_after_dead: u64,
    /// Set when the log tail is uncertain (failed append rollback, failed
    /// legacy migration or tail truncation); the next append rewrites the log
    /// from `pending` first so new records never follow garbage.
    needs_rewrite: bool,
}

impl SpoolState {
    fn open(path: PathBuf, compact_after_dead: u64) -> Self {
        let mut state = Self {
            path,
            file: None,
            pending: Vec::new(),
            next_seq: 0,
            offline: false,
            dead_ops: 0,
            compact_after_dead,
            needs_rewrite: false,
        };
        state.recover();
        state.offline = !state.pending.is_empty();
        state
    }

    /// Load the spool file, migrating a legacy JSON array or truncating a torn
    /// append tail. Corrupt files are moved aside as `.corrupt` like before.
    fn recover(&mut self) {
        let bytes = match fs::read(&self.path) {
            Ok(bytes) => bytes,
            Err(e) if e.kind() == ErrorKind::NotFound => return,
            Err(e) => {
                tracing::warn!(path = %self.path.display(), error = %e, "cannot read billing spool");
                return;
            }
        };
        let Some(first) = bytes.iter().position(|b| !b.is_ascii_whitespace()) else {
            // Whitespace-only file: clear it so the next record starts cleanly.
            let cleared = OpenOptions::new()
                .write(true)
                .open(&self.path)
                .and_then(|file| {
                    file.set_len(0)?;
                    file.sync_all()
                });
            if cleared.is_err() {
                self.needs_rewrite = true;
            }
            return;
        };
        if bytes[first] == b'[' {
            self.recover_legacy(&bytes);
        } else {
            self.recover_log(&bytes);
        }
    }

    fn recover_legacy(&mut self, bytes: &[u8]) {
        match serde_json::from_slice::<Vec<SpoolOp>>(bytes) {
            Ok(ops) => {
                tracing::info!(
                    path = %self.path.display(),
                    pending = ops.len(),
                    "migrating legacy billing spool to append log"
                );
                self.pending = ops
                    .into_iter()
                    .enumerate()
                    .map(|(index, op)| SpoolEntry {
                        seq: index as u64,
                        op,
                    })
                    .collect();
                self.next_seq = self.pending.len() as u64;
                if let Err(e) = self.compact() {
                    tracing::warn!(
                        path = %self.path.display(),
                        error = %e,
                        "legacy billing spool migration failed; will retry before next append"
                    );
                    self.needs_rewrite = true;
                }
            }
            Err(e) => self.move_corrupt_aside(&e.to_string()),
        }
    }

    fn recover_log(&mut self, bytes: &[u8]) {
        let mut valid_records = 0usize;
        let mut offset = 0usize;
        let mut torn_at = None;
        for chunk in bytes.split_inclusive(|b| *b == b'\n') {
            let line = chunk.strip_suffix(b"\n").unwrap_or(chunk);
            let line = line.strip_suffix(b"\r").unwrap_or(line);
            if line.is_empty() {
                offset += chunk.len();
                continue;
            }
            match serde_json::from_slice::<SpoolRecord>(line) {
                Ok(record) => {
                    self.apply_record(record);
                    valid_records += 1;
                    offset += chunk.len();
                }
                Err(_) => {
                    torn_at = Some(offset);
                    break;
                }
            }
        }
        let Some(cut) = torn_at else {
            return;
        };
        if valid_records == 0 {
            self.pending.clear();
            self.next_seq = 0;
            self.dead_ops = 0;
            self.move_corrupt_aside("unparseable spool log");
            return;
        }
        let dropped = bytes.len().saturating_sub(cut);
        tracing::warn!(
            path = %self.path.display(),
            offset = cut,
            dropped_bytes = dropped,
            "billing spool has a torn or corrupt tail; truncating to the last complete record"
        );
        let truncated = OpenOptions::new()
            .write(true)
            .open(&self.path)
            .and_then(|file| {
                file.set_len(cut as u64)?;
                file.sync_all()
            });
        if let Err(e) = truncated {
            tracing::warn!(
                path = %self.path.display(),
                error = %e,
                "cannot truncate billing spool tail; will rewrite before next append"
            );
            self.needs_rewrite = true;
        }
    }

    fn move_corrupt_aside(&mut self, reason: &str) {
        tracing::warn!(
            path = %self.path.display(),
            error = %reason,
            "corrupt billing spool; moving aside and starting empty"
        );
        let corrupt = self.path.with_extension("corrupt");
        let _ = fs::rename(&self.path, &corrupt);
    }

    fn apply_record(&mut self, record: SpoolRecord) {
        match record {
            SpoolRecord::Op { seq, op } => {
                self.next_seq = self.next_seq.max(seq + 1);
                self.pending.push(SpoolEntry { seq, op });
            }
            SpoolRecord::Ack { seqs } => {
                let acked: HashSet<u64> = seqs.into_iter().collect();
                let before = self.pending.len();
                self.pending.retain(|entry| !acked.contains(&entry.seq));
                self.dead_ops = self
                    .dead_ops
                    .saturating_add((before - self.pending.len()) as u64);
            }
        }
    }

    /// Append one operation to the log (single write + fsync) and publish it to
    /// `pending` only after the record is durable.
    fn append_op(&mut self, op: SpoolOp) -> Result<(), String> {
        let seq = self.next_seq;
        let line = encode_record(&SpoolRecordRef::Op { seq, op: &op })?;
        self.append_line(&line)?;
        self.next_seq = seq + 1;
        self.pending.push(SpoolEntry { seq, op });
        Ok(())
    }

    /// Durably acknowledge the leading entries with one ack record, then drop
    /// them from the in-memory backlog. On append failure nothing is removed so
    /// a later replay retries idempotently.
    fn ack(&mut self, seqs: &[u64]) -> Result<(), String> {
        let line = encode_record(&SpoolRecordRef::Ack { seqs })?;
        self.append_line(&line)?;
        let acked: HashSet<u64> = seqs.iter().copied().collect();
        let before = self.pending.len();
        self.pending.retain(|entry| !acked.contains(&entry.seq));
        self.dead_ops = self
            .dead_ops
            .saturating_add((before - self.pending.len()) as u64);
        self.maybe_compact();
        Ok(())
    }

    fn maybe_compact(&mut self) {
        let should_compact = if self.pending.is_empty() {
            self.dead_ops > 0
        } else {
            self.dead_ops >= self.compact_after_dead && self.dead_ops >= self.pending.len() as u64
        };
        if !should_compact {
            return;
        }
        if let Err(e) = self.compact() {
            tracing::warn!(
                path = %self.path.display(),
                error = %e,
                "billing spool compaction failed; will retry"
            );
        }
    }

    /// Atomically rewrite the spool with only the live operations. Updates
    /// `dead_ops`/`needs_rewrite` only after the rename succeeds.
    fn compact(&mut self) -> Result<(), String> {
        ensure_parent_dir(&self.path)?;
        let mut body = Vec::new();
        for entry in &self.pending {
            body.extend_from_slice(&encode_record(&SpoolRecordRef::Op {
                seq: entry.seq,
                op: &entry.op,
            })?);
        }
        let tmp = self.path.with_extension("tmp");
        {
            let mut file = open_private(&tmp)?;
            file.write_all(&body)
                .map_err(|e| format!("spool write failed: {e}"))?;
            file.sync_all()
                .map_err(|e| format!("spool fsync failed: {e}"))?;
        }
        fs::rename(&tmp, &self.path).map_err(|e| format!("spool rename failed: {e}"))?;
        // The previous append handle still points at the replaced inode.
        self.file = None;
        self.dead_ops = 0;
        self.needs_rewrite = false;
        restrict_mode(&self.path, 0o600);
        sync_parent_dir(&self.path);
        Ok(())
    }

    fn append_line(&mut self, line: &[u8]) -> Result<(), String> {
        if self.needs_rewrite {
            self.compact()?;
        }
        let file = self.ensure_file()?;
        let start = file.metadata().map_or(0, |m| m.len());
        let result = file.write_all(line).and_then(|()| file.sync_all());
        let rolled_back = if result.is_err() {
            file.set_len(start).is_ok() && file.sync_all().is_ok()
        } else {
            true
        };
        if let Err(e) = result {
            if !rolled_back {
                // Tail length is uncertain; rewrite from memory next time.
                self.needs_rewrite = true;
            }
            return Err(format!("spool append failed: {e}"));
        }
        Ok(())
    }

    fn ensure_file(&mut self) -> Result<&mut File, String> {
        if self.file.is_none() {
            ensure_parent_dir(&self.path)?;
            let mut options = OpenOptions::new();
            options.create(true).append(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt as _;
                options.mode(0o600);
            }
            let file = options
                .open(&self.path)
                .map_err(|e| format!("cannot open {}: {e}", self.path.display()))?;
            restrict_mode(&self.path, 0o600);
            sync_parent_dir(&self.path);
            self.file = Some(file);
        }
        Ok(self.file.as_mut().expect("spool log file was just opened"))
    }
}

/// Shared state used by every billing thread. Each thread builds and owns its
/// own blocking HTTP client via [`Self::build_client`], so clients are only
/// ever dropped on the OS thread that created them.
struct RemoteCore {
    base: String,
    token: String,
    timeout: Duration,
    ca_cert_pem: Option<Vec<u8>>,
    retry_interval: Duration,
    auth_refresh_interval: Duration,
    auth_fail_closed: bool,
    max_spool: usize,
    spool: Mutex<SpoolState>,
    shutdown: Arc<Shutdown>,
    counters: Arc<Counters>,
}

impl RemoteCore {
    fn new(config: RemoteBillingConfig, counters: Arc<Counters>, shutdown: Arc<Shutdown>) -> Self {
        let spool = SpoolState::open(config.spool_path.clone(), COMPACT_MIN_DEAD_OPS);
        let pending = spool.pending.len();
        counters.pending.store(pending as u64, Ordering::Relaxed);
        if pending > 0 {
            tracing::warn!(
                pending,
                spool = %config.spool_path.display(),
                "loaded spooled billing events; replaying"
            );
        }
        Self {
            base: normalize_endpoint(&config.endpoint),
            token: config.token,
            timeout: config.timeout,
            ca_cert_pem: config.ca_cert_pem,
            retry_interval: config.retry_interval,
            auth_refresh_interval: config.auth_refresh_interval,
            auth_fail_closed: config.auth_fail_closed,
            max_spool: config.max_spool,
            spool: Mutex::new(spool),
            shutdown,
            counters,
        }
    }

    /// Build a blocking HTTP client; must be called (and its result dropped)
    /// on the dedicated billing thread that uses it.
    fn build_client(&self) -> Result<Client, String> {
        let mut builder = Client::builder()
            .timeout(self.timeout)
            .connect_timeout(self.timeout);
        if let Some(pem) = &self.ca_cert_pem {
            let cert = reqwest::Certificate::from_pem(pem)
                .map_err(|e| format!("invalid remote billing CA certificate: {e}"))?;
            builder = builder.add_root_certificate(cert);
        }
        builder
            .build()
            .map_err(|e| format!("cannot build remote billing HTTP client: {e}"))
    }

    /// Poll the controller's dispatchable edge set (P2-2). Once installed,
    /// the pool refuses any edge outside the last known set; a poll failure
    /// keeps the previous set rather than silently re-admitting revoked edges.
    /// `synced` records whether the feed has been synced at least once so a
    /// cold start with an unreachable controller stays permissive (enforcement
    /// off) until the first successful sync.
    fn refresh_authorized_edges(&self, client: &Client, synced: &mut bool) {
        #[derive(Deserialize)]
        struct Body {
            #[serde(default)]
            edges: Vec<SyncedEdge>,
            #[serde(default)]
            blocked_domains: Option<Vec<String>>,
        }
        let url = format!("{}{}", self.base, AUTHORIZED_EDGES_PATH);
        let result = client
            .get(url)
            .bearer_auth(&self.token)
            .send()
            .and_then(reqwest::blocking::Response::error_for_status)
            .and_then(reqwest::blocking::Response::json::<Body>);
        match result {
            Ok(body) => {
                let egress_edge = select_platform_egress_edge(&body.edges);
                let edges: std::collections::HashSet<String> =
                    body.edges.into_iter().map(|e| e.edge_id).collect();
                let count = edges.len();
                crate::authorization::set_authorized_edges(Some(edges));
                meow_common::billing::set_synced_egress_edge_id(egress_edge.clone());
                if let Some(domains) = body.blocked_domains {
                    let blocked: std::collections::HashSet<String> = domains.into_iter().collect();
                    crate::compliance::set_blocked_domains(Some(blocked));
                }
                if !*synced {
                    tracing::info!(
                        authorized_edges = count,
                        egress_edge_id = egress_edge.as_deref().unwrap_or(""),
                        "billing edge authorization synced"
                    );
                }
                *synced = true;
            }
            Err(e) => {
                if *synced {
                    tracing::debug!(error = %e, "billing edge authorization refresh failed; keeping last known set");
                } else {
                    tracing::warn!(
                        error = %e,
                        "billing edge authorization feed unavailable; enforcement stays off until first sync"
                    );
                }
            }
        }
    }

    /// Poll the controller's consumer credential authorization feed (P0-1).
    /// On success atomically replaces the process-wide snapshot; on failure
    /// keeps the last known set by default, or refuses consumer dials when
    /// `auth_fail_closed` is set. The controller's C6 reserve check still
    /// rejects revoked credentials even with a stale gateway snapshot.
    fn refresh_consumer_credentials(&self, client: &Client, synced: &mut bool) {
        let url = format!("{}{}", self.base, CONSUMER_CREDENTIALS_PATH);
        let result =
            client
                .get(url)
                .bearer_auth(&self.token)
                .send()
                .and_then(reqwest::blocking::Response::error_for_status)
                .and_then(
                    reqwest::blocking::Response::json::<
                        meow_common::consumer_auth::ConsumerAuthSnapshot,
                    >,
                );
        match result {
            Ok(snapshot) => {
                let count = snapshot.entries.len();
                meow_common::consumer_auth::set_consumer_auth(Some(snapshot));
                if !*synced {
                    tracing::info!(credentials = count, "billing consumer authorization synced");
                }
                *synced = true;
            }
            Err(e) => {
                meow_common::consumer_auth::set_consumer_auth_failed(self.auth_fail_closed);
                if *synced || self.auth_fail_closed {
                    tracing::warn!(
                        error = %e,
                        fail_closed = self.auth_fail_closed,
                        "billing consumer authorization refresh failed; keeping last known set"
                    );
                } else {
                    tracing::debug!(
                        error = %e,
                        "billing consumer authorization feed unavailable"
                    );
                }
            }
        }
    }

    fn reserve_remote(
        &self,
        client: &Client,
        trace_id: &str,
        credential_hash: &str,
        hold: i64,
    ) -> Result<(), BillingError> {
        #[derive(Serialize)]
        struct Body<'a> {
            trace_id: &'a str,
            credential_hash: &'a str,
            hold: i64,
        }
        let url = format!("{}{}", self.base, RESERVE_PATH);
        let response = client
            .post(url)
            .bearer_auth(&self.token)
            .json(&Body {
                trace_id,
                credential_hash,
                hold,
            })
            .send();
        let response = match response {
            Ok(r) => r,
            Err(e) => {
                tracing::debug!(error = %e, "billing reserve transport error");
                return Err(BillingError::Unavailable);
            }
        };
        if response.status().is_success() {
            let mut spool = self.spool.lock();
            if spool.offline && spool.pending.is_empty() {
                spool.offline = false;
                tracing::info!("billing controller reachable again");
            }
            return Ok(());
        }
        let status = response.status();
        let code = response
            .json::<Value>()
            .ok()
            .and_then(|v| v.get("error").and_then(Value::as_str).map(str::to_owned))
            .unwrap_or_default();
        match code.as_str() {
            "insufficient_points" => Err(BillingError::InsufficientPoints),
            "account_suspended" => Err(BillingError::Suspended("remote".into())),
            "risk_rejected" => Err(BillingError::RiskRejected("remote".into())),
            "duplicate_billing_event" => Err(BillingError::Duplicate(trace_id.to_owned())),
            "reservation_conflict" => Err(BillingError::ReservationConflict(trace_id.to_owned())),
            "invalid_amount"
            | "invalid_credential_hash"
            | "invalid_trace_id"
            | "invariant_violation" => Err(BillingError::InvalidAmount(code)),
            _ => {
                tracing::warn!(
                    status = status.as_u16(),
                    "billing controller refused reserve without a known error code"
                );
                Err(BillingError::Unavailable)
            }
        }
    }

    fn deliver_once(&self, client: &Client, op: &SpoolOp) -> Delivery {
        let response = match op {
            SpoolOp::Finalize { event } => client
                .post(format!("{}{}", self.base, FINALIZE_PATH))
                .bearer_auth(&self.token)
                .json(event)
                .send(),
            SpoolOp::Release { trace_id } => client
                .post(format!("{}{}", self.base, RELEASE_PATH))
                .bearer_auth(&self.token)
                .json(&serde_json::json!({ "trace_id": trace_id }))
                .send(),
        };
        classify_response(response)
    }

    fn deliver_or_spool(&self, client: &Client, op: SpoolOp) -> Result<(), BillingError> {
        let trace_id = op.trace_id().to_owned();
        match self.deliver_once(client, &op) {
            Delivery::Delivered => {
                self.counters
                    .delivered_total
                    .fetch_add(1, Ordering::Relaxed);
                let mut spool = self.spool.lock();
                if spool.offline {
                    spool.offline = false;
                    tracing::info!("billing controller reachable again; resuming settlement");
                }
                Ok(())
            }
            Delivery::Permanent(reason) => {
                self.counters
                    .dropped_permanent
                    .fetch_add(1, Ordering::Relaxed);
                tracing::warn!(
                    trace_id = %trace_id,
                    reason = %reason,
                    "billing event rejected permanently; dropping"
                );
                Ok(())
            }
            Delivery::Transient(reason) => {
                let mut spool = self.spool.lock();
                if spool.pending.len() >= self.max_spool {
                    self.counters.spool_errors.fetch_add(1, Ordering::Relaxed);
                    tracing::error!(
                        trace_id = %trace_id,
                        pending = spool.pending.len(),
                        "billing spool is full; event dropped"
                    );
                    return Err(BillingError::Unavailable);
                }
                if let Err(e) = spool.append_op(op) {
                    self.counters.spool_errors.fetch_add(1, Ordering::Relaxed);
                    tracing::error!(trace_id = %trace_id, error = %e, "billing spool write failed");
                    return Err(BillingError::Unavailable);
                }
                self.counters
                    .pending
                    .store(spool.pending.len() as u64, Ordering::Relaxed);
                self.counters.spooled_total.fetch_add(1, Ordering::Relaxed);
                if spool.offline {
                    tracing::debug!(
                        trace_id = %trace_id,
                        reason = %reason,
                        "billing event spooled while controller is offline"
                    );
                } else {
                    spool.offline = true;
                    tracing::warn!(
                        trace_id = %trace_id,
                        reason = %reason,
                        "billing controller unavailable; spooling settlement locally"
                    );
                    observability::observability().emit(Alert {
                        ts_ms: observability::observability_now_ms(),
                        trace_id: Some(trace_id.clone()),
                        kind: AlertKind::BillingUnavailable { trace_id },
                    });
                }
                Ok(())
            }
        }
    }

    /// Replay spooled operations in order, stopping at the first transient
    /// failure. Runs on the maintenance thread; delivery workers may append
    /// new operations at the tail of the spool concurrently, and the spool
    /// mutex keeps every append/ack and counter update serialized.
    fn flush_pending(&self, client: &Client) {
        let ops: Vec<SpoolOp> = {
            let spool = self.spool.lock();
            if spool.pending.is_empty() {
                return;
            }
            spool.pending.iter().map(|entry| entry.op.clone()).collect()
        };
        let mut resolved = 0usize;
        let mut delivered = 0usize;
        for op in &ops {
            if self.shutdown.is_set() {
                break;
            }
            match self.deliver_once(client, op) {
                Delivery::Delivered => {
                    delivered += 1;
                    resolved += 1;
                    self.counters
                        .delivered_total
                        .fetch_add(1, Ordering::Relaxed);
                }
                Delivery::Permanent(reason) => {
                    resolved += 1;
                    self.counters
                        .dropped_permanent
                        .fetch_add(1, Ordering::Relaxed);
                    tracing::warn!(
                        trace_id = %op.trace_id(),
                        reason = %reason,
                        "spooled billing event rejected permanently; dropping"
                    );
                }
                Delivery::Transient(reason) => {
                    tracing::debug!(reason = %reason, "billing spool replay still failing");
                    break;
                }
            }
        }
        let mut spool = self.spool.lock();
        if resolved > 0 {
            // New operations are only appended at the tail, so the resolved
            // operations are still the prefix of the shared backlog.
            let acked: Vec<u64> = spool
                .pending
                .iter()
                .take(resolved)
                .map(|entry| entry.seq)
                .collect();
            match spool.ack(&acked) {
                Ok(()) => {
                    self.counters
                        .pending
                        .store(spool.pending.len() as u64, Ordering::Relaxed);
                }
                Err(e) => {
                    self.counters.spool_errors.fetch_add(1, Ordering::Relaxed);
                    tracing::error!(
                        error = %e,
                        "billing spool ack append failed; events will be replayed again"
                    );
                }
            }
        }
        if spool.pending.is_empty() {
            if spool.offline {
                spool.offline = false;
                tracing::info!(delivered, "billing spool drained; controller reachable");
            }
        } else {
            spool.offline = true;
        }
    }
}

/// Reserve worker: owns the priority channel for pre-dial reservations so
/// they never queue behind settlements or maintenance work.
fn reserve_loop(
    core: &RemoteCore,
    rx: &Receiver<ReserveRequest>,
    ready: &mpsc::Sender<Result<(), String>>,
) {
    let client = match core.build_client() {
        Ok(client) => {
            let _ = ready.send(Ok(()));
            client
        }
        Err(e) => {
            let _ = ready.send(Err(e));
            return;
        }
    };
    while let Ok(request) = rx.recv() {
        let result = core.reserve_remote(
            &client,
            &request.trace_id,
            &request.credential_hash,
            request.hold,
        );
        let _ = request.reply.send(result);
    }
}

/// Delivery worker: drains the in-process settlement queue. Each worker owns
/// its own blocking HTTP client so deliveries proceed in parallel.
fn worker_loop(core: &RemoteCore, queue: &OpQueue, ready: &mpsc::Sender<Result<(), String>>) {
    let client = match core.build_client() {
        Ok(client) => {
            let _ = ready.send(Ok(()));
            client
        }
        Err(e) => {
            let _ = ready.send(Err(e));
            return;
        }
    };
    while let Some(op) = queue.pop() {
        let trace_id = op.trace_id().to_owned();
        if let Err(err) = core.deliver_or_spool(&client, op) {
            crate::billing::emit_billing_error(&trace_id, &err);
        }
    }
}

/// Maintenance thread: replays the spool and refreshes the authorized edge
/// set every `retry_interval`, independently of the online billing loops.
fn maintenance_loop(core: &RemoteCore, ready: &mpsc::Sender<Result<(), String>>) {
    let client = match core.build_client() {
        Ok(client) => {
            let _ = ready.send(Ok(()));
            client
        }
        Err(e) => {
            let _ = ready.send(Err(e));
            return;
        }
    };
    let mut authorization_synced = false;
    let mut consumer_auth_synced = false;
    let mut next_auth_refresh = Instant::now();
    if !core.shutdown.is_set() {
        core.flush_pending(&client);
        core.refresh_authorized_edges(&client, &mut authorization_synced);
        core.refresh_consumer_credentials(&client, &mut consumer_auth_synced);
        next_auth_refresh = Instant::now() + core.auth_refresh_interval;
    }
    while !core.shutdown.is_set() {
        core.shutdown.wait(core.retry_interval);
        if core.shutdown.is_set() {
            break;
        }
        core.flush_pending(&client);
        core.refresh_authorized_edges(&client, &mut authorization_synced);
        if Instant::now() >= next_auth_refresh {
            core.refresh_consumer_credentials(&client, &mut consumer_auth_synced);
            next_auth_refresh = Instant::now() + core.auth_refresh_interval;
        }
    }
}

fn spawn_named(name: &str, body: impl FnOnce() + Send + 'static) -> Result<JoinHandle<()>, String> {
    thread::Builder::new()
        .name(name.to_owned())
        .spawn(body)
        .map_err(|e| format!("failed to spawn {name}: {e}"))
}

fn abort_startup(
    shutdown: &Shutdown,
    queue: &OpQueue,
    reserve_tx: mpsc::Sender<ReserveRequest>,
    handles: Vec<JoinHandle<()>>,
) {
    shutdown.trigger();
    queue.close();
    drop(reserve_tx);
    for handle in handles {
        let _ = handle.join();
    }
}

fn classify_response(response: Result<reqwest::blocking::Response, reqwest::Error>) -> Delivery {
    let response = match response {
        Ok(r) => r,
        Err(e) => return Delivery::Transient(format!("transport: {e}")),
    };
    let status = response.status();
    if status.is_success() {
        return Delivery::Delivered;
    }
    if matches!(
        status,
        StatusCode::BAD_REQUEST | StatusCode::CONFLICT | StatusCode::UNPROCESSABLE_ENTITY
    ) {
        let code = response
            .json::<Value>()
            .ok()
            .and_then(|v| v.get("error").and_then(Value::as_str).map(str::to_owned))
            .unwrap_or_default();
        Delivery::Permanent(format!("HTTP {} {code}", status.as_u16()))
    } else {
        Delivery::Transient(format!("HTTP {}", status.as_u16()))
    }
}

fn ensure_parent_dir(path: &Path) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)
                .map_err(|e| format!("cannot create spool directory: {e}"))?;
            restrict_mode(parent, 0o700);
        }
    }
    Ok(())
}

fn sync_parent_dir(path: &Path) {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            if let Ok(dir) = File::open(parent) {
                let _ = dir.sync_all();
            }
        }
    }
}

fn open_private(path: &Path) -> Result<File, String> {
    let mut options = OpenOptions::new();
    options.create(true).truncate(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.mode(0o600);
    }
    options
        .open(path)
        .map_err(|e| format!("cannot open {}: {e}", path.display()))
}

fn restrict_mode(path: &Path, mode: u32) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let _ = fs::set_permissions(path, fs::Permissions::from_mode(mode));
    }
    #[cfg(not(unix))]
    let _ = (path, mode);
}

/// Install a [`RemoteBillingSink`] (wrapped in `ChannelBillingSink`) from the
/// `MEOW_BILLING_*` environment variables. Must be called inside a Tokio
/// runtime (the channel wrapper uses `spawn_blocking`). Returns `Ok(true)`
/// when installed, `Ok(false)` when `MEOW_BILLING_ENDPOINT` is unset.
pub fn install_from_env() -> Result<bool, String> {
    let Some(config) = RemoteBillingConfig::from_env()? else {
        return Ok(false);
    };
    let endpoint = config.endpoint.clone();
    let spool_path = config.spool_path.clone();
    let workers = config.workers;
    let remote = RemoteBillingSink::spawn(config)?;
    let _ = GLOBAL_STATS.set(Arc::clone(&remote.counters));
    let inner: Arc<dyn BillingSink> = remote;
    let (sink, _worker) =
        crate::billing::ChannelBillingSink::spawn(inner, crate::billing::BILLING_CHANNEL_CAPACITY);
    observability::set_billing_sink(Some(sink));
    tracing::info!(
        endpoint = %endpoint,
        spool = %spool_path.display(),
        workers,
        "remote billing sink installed"
    );
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    fn lookup_from(pairs: &[(&str, &str)]) -> impl Fn(&str) -> Option<String> {
        let map: HashMap<String, String> = pairs
            .iter()
            .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
            .collect();
        move |key: &str| map.get(key).cloned()
    }

    #[test]
    fn select_platform_egress_edge_prefers_platform_owner_deterministically() {
        let edges = vec![
            SyncedEdge {
                edge_id: "bb".into(),
                owner_id: Some("owner-residential".into()),
            },
            SyncedEdge {
                edge_id: "cc".into(),
                owner_id: Some(meow_common::billing::PLATFORM_EGRESS_OWNER.into()),
            },
            SyncedEdge {
                edge_id: "aa".into(),
                owner_id: Some(meow_common::billing::PLATFORM_EGRESS_OWNER.into()),
            },
            SyncedEdge {
                edge_id: "dd".into(),
                owner_id: None,
            },
        ];
        assert_eq!(select_platform_egress_edge(&edges), Some("aa".into()));
        assert_eq!(select_platform_egress_edge(&edges[..1]), None);
    }

    #[test]
    fn from_lookup_is_disabled_without_endpoint() {
        let none = lookup_from(&[]);
        assert!(RemoteBillingConfig::from_lookup(none).unwrap().is_none());
        let empty = lookup_from(&[(BILLING_ENDPOINT_ENV, "  ")]);
        assert!(RemoteBillingConfig::from_lookup(empty).unwrap().is_none());
    }

    #[test]
    fn from_lookup_parses_defaults_and_overrides() {
        let lookup = lookup_from(&[
            (BILLING_ENDPOINT_ENV, "https://cp.example.com:9091/"),
            (BILLING_TOKEN_ENV, "ingest-hex-token"),
            (BILLING_FAIL_CLOSED_ENV, "true"),
            (BILLING_TIMEOUT_MS_ENV, "750"),
            (BILLING_WORKERS_ENV, "6"),
            (BILLING_MAX_SPOOL_ENV, "42"),
            (BILLING_SPOOL_ENV, "/var/lib/meow/spool.json"),
        ]);
        let cfg = RemoteBillingConfig::from_lookup(lookup)
            .unwrap()
            .expect("enabled");
        assert_eq!(cfg.endpoint, "https://cp.example.com:9091");
        assert_eq!(cfg.token, "ingest-hex-token");
        assert_eq!(cfg.timeout, Duration::from_millis(750));
        assert_eq!(cfg.workers, 6);
        assert_eq!(cfg.max_spool, 42);
        assert_eq!(cfg.spool_path, PathBuf::from("/var/lib/meow/spool.json"));
        assert!(cfg.fail_closed);

        let minimal = lookup_from(&[
            (BILLING_ENDPOINT_ENV, "https://cp.example.com"),
            (BILLING_TOKEN_ENV, "t"),
        ]);
        let cfg = RemoteBillingConfig::from_lookup(minimal).unwrap().unwrap();
        assert_eq!(cfg.timeout, Duration::from_millis(DEFAULT_TIMEOUT_MS));
        assert_eq!(
            cfg.retry_interval,
            Duration::from_secs(DEFAULT_RETRY_INTERVAL_SECS)
        );
        assert_eq!(cfg.workers, DEFAULT_WORKERS);
        assert_eq!(cfg.max_spool, DEFAULT_MAX_SPOOL);
        assert_eq!(cfg.spool_path, PathBuf::from(DEFAULT_SPOOL_PATH));
        assert!(!cfg.fail_closed);
    }

    #[test]
    fn from_lookup_reads_token_file_and_rejects_bad_config() {
        let dir = tempfile::tempdir().unwrap();
        let token_file = dir.path().join("ingest.token");
        fs::write(&token_file, "file-token\n").unwrap();
        let lookup = lookup_from(&[
            (BILLING_ENDPOINT_ENV, "https://cp.example.com"),
            (BILLING_TOKEN_FILE_ENV, token_file.to_str().unwrap()),
        ]);
        let cfg = RemoteBillingConfig::from_lookup(lookup).unwrap().unwrap();
        assert_eq!(cfg.token, "file-token");

        for (pairs, needle) in [
            (
                vec![(BILLING_ENDPOINT_ENV, "ftp://cp.example.com")],
                "must start with http",
            ),
            (
                vec![(BILLING_ENDPOINT_ENV, "https://cp.example.com")],
                "TOKEN",
            ),
            (
                vec![
                    (BILLING_ENDPOINT_ENV, "https://cp.example.com"),
                    (BILLING_TOKEN_ENV, "t"),
                    (BILLING_TIMEOUT_MS_ENV, "0"),
                ],
                "must be positive",
            ),
            (
                vec![
                    (BILLING_ENDPOINT_ENV, "https://cp.example.com"),
                    (BILLING_TOKEN_ENV, "t"),
                    (BILLING_TIMEOUT_MS_ENV, "abc"),
                ],
                "not a valid value",
            ),
            (
                vec![
                    (BILLING_ENDPOINT_ENV, "https://cp.example.com"),
                    (BILLING_TOKEN_ENV, "t"),
                    (BILLING_WORKERS_ENV, "0"),
                ],
                "must be positive",
            ),
        ] {
            let err = RemoteBillingConfig::from_lookup(lookup_from(&pairs)).unwrap_err();
            assert!(err.contains(needle), "unexpected error: {err}");
        }
    }

    #[test]
    fn debug_redacts_token() {
        let cfg =
            RemoteBillingConfig::new("https://cp.example.com", "super-secret", "s.json".into());
        let rendered = format!("{cfg:?}");
        assert!(!rendered.contains("super-secret"));
        assert!(rendered.contains("<redacted>"));
    }

    #[test]
    fn spool_migrates_legacy_file_and_recovers_from_corruption() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("spool.json");
        let event = BillingEvent {
            trace_id: "t-spool".into(),
            start_ts_ms: 1,
            end_ts_ms: 2,
            credential_hash: "cred_12345678".into(),
            edge_id: "ab".repeat(32),
            outcome: "established".into(),
            bytes_out: 8192,
            bytes_in: 0,
            billable_bytes: 8192,
        };
        let ops = vec![
            SpoolOp::Finalize { event },
            SpoolOp::Release {
                trace_id: "t-release".into(),
            },
        ];
        // Legacy gateways wrote one JSON array; loading migrates it to the
        // append log in place.
        fs::write(&path, serde_json::to_vec(&ops).unwrap()).unwrap();
        let loaded = SpoolState::open(path.clone(), COMPACT_MIN_DEAD_OPS);
        assert_eq!(loaded.pending.len(), 2);
        assert_eq!(loaded.pending[0].op.trace_id(), "t-spool");
        assert_eq!(loaded.pending[1].op.trace_id(), "t-release");
        let migrated = fs::read_to_string(&path).unwrap();
        assert!(!migrated.trim_start().starts_with('['));
        assert_eq!(migrated.lines().count(), 2);
        let reopened = SpoolState::open(path.clone(), COMPACT_MIN_DEAD_OPS);
        assert_eq!(reopened.pending.len(), 2);
        assert_eq!(reopened.pending[1].op.trace_id(), "t-release");

        fs::write(&path, b"{not json").unwrap();
        let corrupt = SpoolState::open(path.clone(), COMPACT_MIN_DEAD_OPS);
        assert!(corrupt.pending.is_empty());
        assert!(!path.exists(), "corrupt spool moved aside");
        assert!(path.with_extension("corrupt").exists());
    }

    #[test]
    fn spool_append_is_incremental_and_survives_torn_tail() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("spool.json");
        let mut state = SpoolState::open(path.clone(), 8);
        state
            .append_op(SpoolOp::Release {
                trace_id: "a".into(),
            })
            .unwrap();
        let after_first = fs::read_to_string(&path).unwrap();
        state
            .append_op(SpoolOp::Release {
                trace_id: "b".into(),
            })
            .unwrap();
        let after_second = fs::read_to_string(&path).unwrap();
        assert!(
            after_second.starts_with(&after_first),
            "appending must not rewrite earlier records"
        );
        assert_eq!(after_second.lines().count(), 2);
        assert_eq!(state.pending.len(), 2);
        assert_eq!(state.next_seq, 2);

        // Crash mid-append leaves a partial trailing line.
        let mut file = OpenOptions::new().append(true).open(&path).unwrap();
        file.write_all(br#"{"kind":"op","seq":7,"op":{"op":"release","trace_id":"torn""#)
            .unwrap();
        file.sync_all().unwrap();
        drop(file);

        let reloaded = SpoolState::open(path.clone(), 8);
        assert_eq!(reloaded.pending.len(), 2);
        assert_eq!(reloaded.pending[0].op.trace_id(), "a");
        assert_eq!(reloaded.pending[1].op.trace_id(), "b");
        assert_eq!(reloaded.next_seq, 2);
        assert_eq!(
            fs::read_to_string(&path).unwrap(),
            after_second,
            "torn tail is truncated back to the last complete record"
        );
    }

    #[test]
    fn spool_acks_are_durable_and_compaction_is_bounded() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("spool.json");
        let mut state = SpoolState::open(path.clone(), 3);
        for index in 0..4 {
            state
                .append_op(SpoolOp::Release {
                    trace_id: format!("t{index}"),
                })
                .unwrap();
        }
        assert_eq!(state.pending.len(), 4);

        // Two acks stay below the threshold: the log keeps both ops + ack.
        let seqs: Vec<u64> = state.pending.iter().take(2).map(|e| e.seq).collect();
        state.ack(&seqs).unwrap();
        assert_eq!(state.pending.len(), 2);
        assert_eq!(state.pending[0].op.trace_id(), "t2");
        assert_eq!(state.dead_ops, 2);
        let reloaded = SpoolState::open(path.clone(), 3);
        assert_eq!(reloaded.pending.len(), 2);
        assert_eq!(reloaded.pending[0].op.trace_id(), "t2");
        assert_eq!(reloaded.pending[1].op.trace_id(), "t3");

        // Third ack reaches the dead threshold and exceeds the live count:
        // compaction rewrites the log with only t3.
        let seqs: Vec<u64> = state.pending.iter().take(1).map(|e| e.seq).collect();
        state.ack(&seqs).unwrap();
        assert_eq!(state.pending.len(), 1);
        assert_eq!(state.dead_ops, 0);
        let compacted = fs::read_to_string(&path).unwrap();
        assert_eq!(compacted.lines().count(), 1);
        assert!(compacted.contains("t3"));
        assert!(!compacted.contains("t0"));

        // Draining the backlog truncates the log to an empty file.
        let seqs: Vec<u64> = state.pending.iter().map(|e| e.seq).collect();
        state.ack(&seqs).unwrap();
        assert!(state.pending.is_empty());
        assert_eq!(fs::read_to_string(&path).unwrap(), "");
    }

    #[test]
    fn spool_append_failure_keeps_pending_intact() {
        let dir = tempfile::tempdir().unwrap();
        let blocker = dir.path().join("not-a-dir");
        fs::write(&blocker, b"x").unwrap();
        let mut state = SpoolState::open(blocker.join("spool.json"), COMPACT_MIN_DEAD_OPS);
        assert!(state
            .append_op(SpoolOp::Release {
                trace_id: "t-fail".into(),
            })
            .is_err());
        assert!(state.pending.is_empty());
        assert_eq!(state.next_seq, 0);
    }

    #[test]
    fn spawn_rejects_zero_workers() {
        let dir = tempfile::tempdir().unwrap();
        let mut cfg =
            RemoteBillingConfig::new("http://127.0.0.1:1", "t", dir.path().join("spool.json"));
        cfg.workers = 0;
        let err = RemoteBillingSink::spawn(cfg).unwrap_err();
        assert!(err.contains(BILLING_WORKERS_ENV), "unexpected error: {err}");
    }

    #[test]
    fn op_queue_bounds_and_drains_after_close() {
        let queue = OpQueue::new(2);
        let op = |id: &str| SpoolOp::Release {
            trace_id: id.into(),
        };
        assert!(queue.try_push(op("a")).is_ok());
        assert!(queue.try_push(op("b")).is_ok());
        assert!(matches!(
            queue.try_push(op("c")),
            Err(BillingError::Backpressure)
        ));
        queue.close();
        assert!(matches!(
            queue.try_push(op("d")),
            Err(BillingError::Unavailable)
        ));
        assert_eq!(queue.pop().unwrap().trace_id(), "a");
        assert_eq!(queue.pop().unwrap().trace_id(), "b");
        assert!(queue.pop().is_none());
    }

    #[test]
    fn op_queue_close_wakes_blocked_worker() {
        let queue = Arc::new(OpQueue::new(4));
        let (done_tx, done_rx) = mpsc::channel();
        let worker_queue = Arc::clone(&queue);
        let handle = thread::spawn(move || {
            let _ = done_tx.send(worker_queue.pop().is_none());
        });
        queue.close();
        assert_eq!(
            done_rx.recv_timeout(Duration::from_secs(2)),
            Ok(true),
            "close must wake a blocked pop"
        );
        handle.join().unwrap();
    }
}
