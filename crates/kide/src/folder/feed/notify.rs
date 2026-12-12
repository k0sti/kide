//! Hints of new publications (§5.9): bounded, never the durable log. A
//! subscriber that falls behind is cut off and told to replay.

use std::sync::mpsc::{Receiver, RecvTimeoutError, SyncSender, TrySendError, sync_channel};
use std::sync::{Arc, Mutex, Weak};
use std::time::Duration;

/// The subscribers of one feed, and whether it is fenced: one lock, so a
/// subscription is either refused by a fence or ended by it, never missed.
#[derive(Default)]
pub(super) struct Subscribers(Mutex<State>);

#[derive(Default)]
struct State {
    subs: Vec<Subscriber>,
    /// Why the feed may be behind `HEAD`, while it is fenced.
    behind: Option<String>,
}

/// Why no subscription was made.
pub(super) enum Refused {
    Behind(String),
    Full,
}

struct Subscriber {
    peer: String,
    alive: Weak<()>,
    tx: SyncSender<u64>,
}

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
    fn state(&self) -> std::sync::MutexGuard<'_, State> {
        self.0.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// A new subscription of `peer` holding up to `notices`, unless the
    /// feed is fenced, `max` are open, or `per_peer` of `peer`'s.
    pub(super) fn subscribe(
        &self,
        peer: &str,
        notices: usize,
        (max, per_peer): (usize, usize),
    ) -> Result<Subscription, Refused> {
        let mut state = self.state();
        if let Some(why) = &state.behind {
            return Err(Refused::Behind(why.clone()));
        }
        let subs = &mut state.subs;
        subs.retain(|s| s.alive.strong_count() > 0);
        if subs.len() >= max || subs.iter().filter(|s| s.peer == peer).count() >= per_peer {
            return Err(Refused::Full);
        }
        let (tx, rx) = sync_channel(notices);
        let alive = Arc::new(());
        subs.push(Subscriber {
            peer: peer.into(),
            alive: Arc::downgrade(&alive),
            tx,
        });
        Ok(Subscription { rx, _alive: alive })
    }

    /// Fences the feed, ending every subscription, or lifts the fence.
    pub(super) fn set_behind(&self, behind: Option<String>) {
        let mut state = self.state();
        if behind.is_some() {
            state.subs.clear();
        }
        state.behind = behind;
    }

    pub(super) fn behind(&self) -> Option<String> {
        self.state().behind.clone()
    }

    /// Hints `seq` to every subscriber; one that is full is cut off.
    pub(super) fn notify(&self, seq: u64) {
        self.state().subs.retain(|s| match s.tx.try_send(seq) {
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
