//! Local-only operations rehearsal. The journal is the sole durable source.
//! Rebuild an isolated MemoryLedger, never open or mutate a live wallet.
pub(super) mod http;
#[cfg(test)]
use super::DAY;
use super::{valid_id, Result};
use hmac::{Hmac, Mac};
use meow_billing::{consumer_account, AccountStatus, Ledger, MemoryLedger};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    fs::{self, File},
    io::{BufRead, BufReader, Write},
    path::Path,
};
#[cfg(test)]
mod tests;

const ACCOUNTS: [&str; 4] = ["sg-01", "jp-01", "sg-02", "jp-02"];
const TERMS:&str="geo-lab-v1 · 仅限地区出口隔离演练。单账户 1000 测试积分，预扣最长 30 秒，到期全额释放。不转发流量，不产生积分收益。可随时撤回。";
const MAX_EVENTS: u64 = 20000;
fn terms_digest() -> String {
    hex::encode(Sha256::digest(TERMS))
}
fn random_key() -> String {
    hex::encode(rand::random::<[u8; 32]>())
}

#[derive(Deserialize, Serialize, Clone)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
enum Command {
    Consent {
        digest: String,
    },
    Approve {
        consent: u64,
    },
    Revoke,
    Freeze {
        case_id: String,
    },
    Thaw {
        case_id: String,
    },
    Reserve {
        trace: String,
        points: i64,
        approval: u64,
    },
    Release {
        trace: String,
    },
    Expire {
        trace: String,
    },
}
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Event {
    seq: u64,
    at: u64,
    actor: String,
    account: String,
    command: Command,
    prev: String,
}
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Record {
    event: Event,
    mac: String,
}
#[derive(Default)]
struct Permission {
    consent: Option<u64>,
    approval: Option<u64>,
    frozen: Option<String>,
}
#[derive(Serialize)]
struct Hold {
    account: String,
    trace: String,
    points: i64,
    approval: u64,
    start: u64,
    expires: u64,
    status: &'static str,
    closed: Option<u64>,
}
struct Book {
    file: File,
    root: std::path::PathBuf,
    key: Vec<u8>,
    head: String,
    events: Vec<Record>,
    failed: bool,
    ledger: Ledger,
    accounts: BTreeMap<String, Permission>,
    holds: BTreeMap<String, Hold>,
}

fn private_file(path: &Path, create: bool) -> Result<File> {
    let mut opts = File::options();
    opts.read(true).append(true).create_new(create);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    if !create {
        let meta = fs::symlink_metadata(path).map_err(|_| "missing_state")?;
        if !meta.is_file() {
            return Err("invalid_file");
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            if meta.mode() & 0o077 != 0 || meta.nlink() != 1 {
                return Err("unsafe_state");
            }
        }
    }
    opts.open(path).map_err(|_| "open_failed")
}

impl Book {
    fn open(root: &Path) -> Result<Self> {
        let meta = fs::symlink_metadata(root).map_err(|_| "missing_directory")?;
        if !root.is_absolute() || !meta.is_dir() {
            return Err("private_directory_required");
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            if meta.mode() & 0o077 != 0 {
                return Err("private_directory_required");
            }
        }
        let new = fs::read_dir(root).map_err(|_| "read_dir")?.next().is_none();
        let file = private_file(&root.join("events.jsonl"), new)?;
        file.try_lock().map_err(|_| "busy")?;
        let seal = root.join("seal.key");
        let mut secret = private_file(&seal, new)?;
        if new {
            secret
                .write_all(random_key().as_bytes())
                .and_then(|()| secret.sync_all())
                .map_err(|_| "write_key")?;
        }
        let key =
            hex::decode(fs::read(seal).map_err(|_| "read_key")?).map_err(|_| "invalid_key")?;
        if key.len() != 32 {
            return Err("invalid_key");
        }
        let ledger = Ledger::with_store(Box::<MemoryLedger>::default()).map_err(|_| "ledger")?;
        let mut accounts = BTreeMap::new();
        for name in ACCOUNTS {
            ledger
                .adjust(&consumer_account(name), 1000, "isolated fixture", 0)
                .map_err(|_| "seed")?;
            accounts.insert(name.into(), Permission::default());
        }
        let reader = BufReader::new(file.try_clone().map_err(|_| "read_state")?);
        let mut b = Self {
            file,
            root: root.to_owned(),
            key,
            head: "geo-lab-v1".into(),
            events: vec![],
            failed: false,
            ledger,
            accounts,
            holds: BTreeMap::new(),
        };
        let mut line = String::new();
        let mut reader = reader;
        while reader.read_line(&mut line).map_err(|_| "read_state")? > 0 {
            if !line.ends_with('\n') || line.len() > 4096 {
                return Err("truncated_state");
            }
            let record: Record = serde_json::from_str(&line).map_err(|_| "corrupt_state")?;
            let e = &record.event;
            b.sign(e)?
                .verify_slice(&hex::decode(&record.mac).map_err(|_| "invalid_mac")?)
                .map_err(|_| "invalid_mac")?;
            if e.prev != b.head || e.seq != b.next() || !b.transition(e)? {
                return Err("invalid_history");
            }
            b.head.clone_from(&record.mac);
            b.events.push(record);
            line.clear();
        }
        if new {
            b.checkpoint(&b.head)?;
        } else {
            let head = root.join("head");
            private_file(&head, false)?;
            if fs::read_to_string(head).map_err(|_| "read_head")? != b.head {
                return Err("inconsistent_head");
            }
        }
        Ok(b)
    }
    fn checkpoint(&self, head: &str) -> Result<()> {
        let tmp = self.root.join(format!(".head-{}", random_key()));
        let mut out = private_file(&tmp, true)?;
        out.write_all(head.as_bytes())
            .and_then(|()| out.sync_all())
            .map_err(|_| "write_state")?;
        fs::rename(tmp, self.root.join("head")).map_err(|_| "write_state")?;
        #[cfg(unix)]
        File::open(&self.root)
            .and_then(|f| f.sync_all())
            .map_err(|_| "write_state")?;
        Ok(())
    }
    fn next(&self) -> u64 {
        self.events.len() as u64 + 1
    }
    fn sign(&self, event: &Event) -> Result<Hmac<Sha256>> {
        let mut mac = Hmac::<Sha256>::new_from_slice(&self.key).map_err(|_| "invalid_key")?;
        mac.update(&serde_json::to_vec(event).map_err(|_| "encode")?);
        Ok(mac)
    }
    fn balance(&self, id: &str) -> Result<Value> {
        let a = self.accounts.get(id).ok_or("account")?;
        let (_, s) = self
            .ledger
            .account(&consumer_account(id))
            .ok_or("account")?;
        Ok(
            json!({"account":id,"balance":s.balance,"available":if a.frozen.is_some(){0}else{s.available},
            "hold":s.hold,"pending":s.pending,"frozen":a.frozen,"approval":a.approval,"consent":a.consent,
            "credit_enabled":false,"dispatch_enabled":false}),
        )
    }
    fn close(ledger: &Ledger, h: &mut Hold, at: u64, status: &'static str) -> Result<()> {
        if !ledger.release(&h.trace, at).map_err(|_| "ledger")? {
            return Err("ledger");
        }
        h.status = status;
        h.closed = Some(at);
        Ok(())
    }
    // false denotes an exact retry. Commands are serialized before ledger access.
    fn transition(&mut self, e: &Event) -> Result<bool> {
        let id = e.account.as_str();
        let actor = e.actor.as_str();
        let at = e.at;
        if self.events.last().is_some_and(|r| r.event.at > at) {
            return Err("clock_regression");
        }
        let account = self.accounts.get_mut(id).ok_or("account")?;
        match &e.command {
            Command::Consent { digest } if actor == id => {
                if digest != &terms_digest()
                    || account.frozen.is_some()
                    || account.consent.is_some()
                {
                    return Err("invalid_consent");
                }
                account.consent = Some(e.seq);
            }
            Command::Approve { consent } if actor == "approver" => {
                if account.frozen.is_some()
                    || account.consent != Some(*consent)
                    || account.approval.is_some()
                {
                    return Err("invalid_approval");
                }
                account.approval = Some(e.seq);
            }
            Command::Revoke | Command::Freeze { .. } => {
                let status = match &e.command {
                    Command::Freeze { case_id }
                        if actor == "risk" && valid_id(case_id) && account.frozen.is_none() =>
                    {
                        account.frozen = Some(case_id.clone());
                        self.ledger
                            .set_account_status(&consumer_account(id), AccountStatus::Suspended);
                        "frozen"
                    }
                    Command::Revoke if actor == id => "revoked",
                    _ => return Err("forbidden"),
                };
                account.consent = None;
                account.approval = None;
                for h in self
                    .holds
                    .values_mut()
                    .filter(|h| h.account == id && h.closed.is_none())
                {
                    Self::close(&self.ledger, h, at, status)?;
                }
            }
            Command::Thaw { case_id }
                if actor == "risk" && account.frozen.as_ref() == Some(case_id) =>
            {
                self.ledger
                    .set_account_status(&consumer_account(id), AccountStatus::Active);
                account.frozen = None;
            }
            Command::Reserve {
                trace,
                points,
                approval,
            } if actor == "gateway" => {
                if !valid_id(trace) || *points <= 0 || *points > 1000 {
                    return Err("invalid_hold");
                }
                if account.frozen.is_some() || account.approval != Some(*approval) {
                    return Err("not_approved");
                }
                if let Some(old) = self.holds.get(trace) {
                    return if old.account == id
                        && old.points == *points
                        && old.approval == *approval
                        && old.closed.is_none()
                    {
                        Ok(false)
                    } else {
                        Err("trace_conflict")
                    };
                }
                let expires = at
                    .checked_add(meow_common::geo::TTL_MS)
                    .ok_or("invalid_clock")?;
                self.ledger
                    .reserve(trace, id, *points, at)
                    .map_err(|err| match err {
                        meow_billing::BillingError::InsufficientPoints => "insufficient_balance",
                        meow_billing::BillingError::RiskRejected(_) => "risk_limit",
                        _ => "ledger",
                    })?;
                self.holds.insert(
                    trace.clone(),
                    Hold {
                        account: id.into(),
                        trace: trace.clone(),
                        points: *points,
                        approval: *approval,
                        start: at,
                        expires,
                        status: "open",
                        closed: None,
                    },
                );
            }
            Command::Release { trace } | Command::Expire { trace } => {
                let h = self
                    .holds
                    .get_mut(trace)
                    .filter(|h| h.account == id)
                    .ok_or("unknown_trace")?;
                let status = match e.command {
                    Command::Release { .. } if actor == "gateway" => "released",
                    Command::Expire { .. } if actor == "clock" && at >= h.expires => "expired",
                    _ => return Err("forbidden"),
                };
                if h.closed.is_some() {
                    return Ok(false);
                }
                Self::close(&self.ledger, h, at, status)?;
            }
            _ => return Err("forbidden"),
        }
        Ok(true)
    }
    fn apply(&mut self, at: u64, actor: &str, account: &str, command: Command) -> Result<()> {
        if self.failed || self.next() > MAX_EVENTS {
            return Err("journal_unavailable");
        }
        let event = Event {
            seq: self.next(),
            at,
            actor: actor.into(),
            account: account.into(),
            command,
            prev: self.head.clone(),
        };
        let mac = hex::encode(self.sign(&event)?.finalize().into_bytes());
        match self.transition(&event) {
            Ok(false) => return Ok(()),
            Err(err) => {
                if err == "ledger" {
                    self.failed = true;
                }
                return Err(err);
            }
            Ok(true) => {}
        }
        let record = Record { event, mac };
        // Never answer another request against memory after uncertain durability.
        self.failed = true;
        let row = serde_json::to_string(&record).map_err(|_| "encode")?;
        writeln!(self.file, "{row}")
            .and_then(|()| self.file.sync_all())
            .map_err(|_| "write_state")?;
        self.checkpoint(&record.mac)?;
        self.head.clone_from(&record.mac);
        self.events.push(record);
        self.failed = false;
        Ok(())
    }
    fn advance(&mut self, now: u64) -> Result<()> {
        if self.failed {
            return Err("journal_unavailable");
        }
        if self.events.last().is_some_and(|r| r.event.at > now) {
            return Err("clock_regression");
        }
        let due: Vec<_> = self
            .holds
            .values()
            .filter(|h| h.closed.is_none() && h.expires <= now)
            .map(|h| (h.account.clone(), h.trace.clone()))
            .collect();
        for (account, trace) in due {
            self.apply(now, "clock", &account, Command::Expire { trace })?;
        }
        Ok(())
    }
}
