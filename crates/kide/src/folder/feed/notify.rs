//! Hints of new publications (§5.9): bounded, never the durable log. A
//! subscriber that falls behind is cut off and told to replay.

use std::sync::mpsc::{Receiver, RecvTimeoutError, SyncSender, TrySendError, sync_channel};
use std::sync::{Arc, Mutex, Weak};
use std::time::Duration;

/// The subscribers of one feed.
#[derive(Default)]
pub(super) struct Subscribers(Mutex<Vec<(Weak<()>, SyncSender<u64>)>>);

/// One follower's hints. Subscribe first, then replay from the durable
/// cursor: a publication after subscribing is never missed.
pub struct Subscription {
    rx: Receiver<u64>,
    _alive: Arc<()>,
}

/// What a subscriber hears.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Notice {
    /// A record with this sequence number was published.
    Published(u64),
    /// Nothing within the wait.
    Quiet,
    /// The subscription ended, after overflowing or with its feed: replay
    /// from the durable cursor and subscribe again.
    Resync,
}

impl Subscribers {
    /// A new subscription holding up to `notices`, unless `max` are open.
    pub(super) fn subscribe(&self, notices: usize, max: usize) -> Option<Subscription> {
        let mut subs = self.0.lock().unwrap_or_else(|e| e.into_inner());
        subs.retain(|(alive, _)| alive.strong_count() > 0);
        if subs.len() >= max {
            return None;
        }
        let (tx, rx) = sync_channel(notices);
        let alive = Arc::new(());
        subs.push((Arc::downgrade(&alive), tx));
        Some(Subscription { rx, _alive: alive })
    }

    /// Hints `seq` to every subscriber; one that is full is cut off.
    pub(super) fn notify(&self, seq: u64) {
        let mut subs = self.0.lock().unwrap_or_else(|e| e.into_inner());
        subs.retain(|(_, tx)| match tx.try_send(seq) {
            Ok(()) => true,
            Err(TrySendError::Full(_) | TrySendError::Disconnected(_)) => false,
        });
    }
}

impl Subscription {
    /// The next notice, waiting up to `timeout`.
    pub fn wait(&self, timeout: Duration) -> Notice {
        match self.rx.recv_timeout(timeout) {
            Ok(seq) => Notice::Published(seq),
            Err(RecvTimeoutError::Timeout) => Notice::Quiet,
            Err(RecvTimeoutError::Disconnected) => Notice::Resync,
        }
    }
}
