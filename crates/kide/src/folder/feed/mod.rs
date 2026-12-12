//! The folder's change feed (§5.9): its publications in order, for a
//! follower that replays them read-only. The owner of the writable folder
//! records every publication; `Feed` serves them to followers.

mod bounded;
mod closure;
pub mod cursor;
pub(crate) mod fault;
mod ledger;
pub(crate) mod log;
pub mod notify;
pub mod page;
pub mod patch;
pub mod source;

pub use cursor::Cursor;
pub use log::Epoch;
pub use notify::{Notice, Subscription};
pub use page::{FEED_VERSION, Header, MAX_PART_BYTES, MAX_PART_EFFECTS, Page, PinId};
pub use patch::{Patch, WitnessedMove};
pub use source::{Changes, Clock, Feed, FeedError, FeedResult, GapReason, Limits};

use crate::error::Result;
use crate::hash::Hash;
use log::Log;
use notify::Subscribers;
use std::sync::{Arc, Mutex, MutexGuard};

/// The feed of a writable folder, shared between its owner, which alone
/// records publications, and the readers that serve it.
#[derive(Clone)]
pub struct Shared(Arc<Inner>);

struct Inner {
    log: Mutex<Log>,
    subscribers: Subscribers,
    /// Why the log may be behind `HEAD`: a publication's settling failed.
    /// Nothing is served until a record catches up (§5.9).
    behind: Mutex<Option<String>>,
}

/// A copy of the feed's position.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct State {
    pub epoch: Epoch,
    /// The sequence number of the oldest retained record.
    pub first: u64,
    /// The last record: its sequence number and root.
    pub last: Option<(u64, Hash)>,
}

impl Shared {
    pub(super) fn new(log: Log) -> Shared {
        Shared(Arc::new(Inner {
            log: Mutex::new(log),
            subscribers: Subscribers::default(),
            behind: Mutex::new(None),
        }))
    }

    pub fn state(&self) -> State {
        let log = self.log();
        State {
            epoch: log.epoch,
            first: log.first,
            last: log.last(),
        }
    }

    pub(crate) fn log(&self) -> MutexGuard<'_, Log> {
        // A poisoned lock only means another thread panicked: the log
        // changes memory only after its file.
        self.0.log.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn subscribers(&self) -> &Subscribers {
        &self.0.subscribers
    }

    /// Why the log may be behind `HEAD`, if it may.
    pub(crate) fn behind(&self) -> Option<String> {
        self.0
            .behind
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    /// Stops serving: `HEAD` may have moved on without its record. Every
    /// subscriber is cut off, so it replays and learns of it.
    pub(super) fn fence(&self, why: String) {
        *self.0.behind.lock().unwrap_or_else(|e| e.into_inner()) = Some(why);
        self.subscribers().end();
    }

    /// Serves again: the last record is `HEAD`, durable.
    pub(super) fn unfence(&self) {
        *self.0.behind.lock().unwrap_or_else(|e| e.into_inner()) = None;
    }

    /// Records `root` as published unless it is already the last record,
    /// then tells the subscribers of a new record.
    pub(super) fn record(&self, root: Hash) -> Result<u64> {
        let mut log = self.log();
        let before = log.last();
        let seq = log.record(root)?;
        drop(log);
        if before.map(|b| b.0) != Some(seq) {
            self.subscribers().notify(seq);
        }
        Ok(seq)
    }
}
