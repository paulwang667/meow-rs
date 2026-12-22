//! `BillingSink` implementation for the durable double-entry [`Ledger`].
//!
//! The trait lives in `meow-common` so the gateway data plane can accept an
//! injected ledger without depending on this crate. Production wiring usually
//! wraps the ledger in `meow_iroh::billing::ChannelBillingSink` to keep WAL
//! fsync off the data path.

use std::time::{SystemTime, UNIX_EPOCH};

use meow_common::{BillingError, BillingEvent, BillingSink};

use crate::ledger::Ledger;

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

impl BillingSink for Ledger {
    fn reserve(
        &self,
        trace_id: &str,
        credential_hash: &str,
        hold: i64,
    ) -> Result<(), BillingError> {
        Ledger::reserve(self, trace_id, credential_hash, hold, now_ms())
    }

    fn finalize(&self, event: BillingEvent) -> Result<(), BillingError> {
        Ledger::finalize(self, &event).map(|_| ())
    }

    fn release(&self, trace_id: &str) -> Result<(), BillingError> {
        Ledger::release(self, trace_id, now_ms()).map(|_| ())
    }
}
