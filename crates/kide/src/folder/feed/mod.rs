//! The folder's change feed (§5.9): its publications in order, for a
//! follower that replays them read-only.

pub mod log;

use crate::error::Result;
use crate::hash::Hash;
use log::Log;
use std::sync::{Arc, Mutex, MutexGuard};

/// The feed of a writable folder, shared between its owner, which records
/// each publication, and the readers that serve it.
#[derive(Clone)]
pub struct Shared(Arc<Mutex<Log>>);

impl Shared {
    pub(super) fn new(log: Log) -> Shared {
        Shared(Arc::new(Mutex::new(log)))
    }

    pub fn log(&self) -> MutexGuard<'_, Log> {
        self.0.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Records `root` as published unless it is already the last record.
    pub(super) fn record(&self, root: Hash) -> Result<u64> {
        self.log().record(root)
    }
}
