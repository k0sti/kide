//! What pins hold, charged against finite byte quotas (§5.9). A view is
//! charged its backing bytes before it is captured; a closure charges each
//! object once across all pins as it is walked. Each charge is released
//! only when the last owner of the view or closure drops it.

use super::source::{FeedError, FeedResult};
use crate::error::Result;
use crate::hash::Hash;
use crate::iface::ObjectStore;
use std::collections::HashMap;
use std::sync::{Arc, Mutex, MutexGuard};

pub(super) struct Ledger {
    state: Mutex<State>,
    /// Caps on the objects and metadata pins hold, and on views' backing.
    pin_bytes: u64,
    segment_bytes: u64,
    closure_ids: usize,
}

#[derive(Default)]
struct State {
    /// Every object some closure holds: its bytes and how many hold it.
    held: HashMap<Hash, (u64, usize)>,
    pin_bytes: u64,
    segment_bytes: u64,
    views: usize,
}

/// What a closure's bookkeeping costs per object, charged to its pin
/// whether or not another pin holds the object too.
const ID_COST: u64 = 96;

/// A captured view of the store, charged until its last owner drops it.
/// Only `drop` takes the store out, before releasing the charge.
pub(super) struct View {
    store: Option<Arc<dyn ObjectStore>>,
    ledger: Arc<Ledger>,
    bytes: u64,
}

/// The objects one pin may serve, with their bytes, and its metadata.
pub(super) struct Closure {
    pub ids: HashMap<Hash, u64>,
    ledger: Arc<Ledger>,
    /// Bytes of all `ids`, shared or not, and of the metadata charged.
    total: u64,
    meta: u64,
}

impl Ledger {
    pub fn new(pin_bytes: u64, segment_bytes: u64, closure_ids: usize) -> Arc<Ledger> {
        Arc::new(Ledger {
            state: Mutex::new(State::default()),
            pin_bytes,
            segment_bytes,
            closure_ids,
        })
    }

    fn lock(&self) -> MutexGuard<'_, State> {
        // Every change completes under the lock; a panic leaves it whole.
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// A view of `store`, if its backing fits the bytes left and fewer
    /// than `views` are held. The store measures and captures under its
    /// own lock while this one is held, and the charge is made before it
    /// is released: concurrent captures never pass the cap.
    pub fn capture(
        self: &Arc<Self>,
        store: &dyn ObjectStore,
        views: usize,
    ) -> Result<Option<Arc<View>>> {
        let mut st = self.lock();
        if st.views >= views {
            return Ok(None);
        }
        let left = self.segment_bytes - st.segment_bytes;
        let Some((view, bytes)) = store.read_view_within(left)? else {
            return Ok(None);
        };
        st.segment_bytes += bytes;
        st.views += 1;
        drop(st);
        Ok(Some(Arc::new(View {
            store: Some(view),
            ledger: self.clone(),
            bytes,
        })))
    }

    pub fn closure(self: &Arc<Self>) -> Closure {
        Closure {
            ids: HashMap::new(),
            ledger: self.clone(),
            total: 0,
            meta: 0,
        }
    }

    /// Bytes charged to pins and to views' backing, and views held.
    #[cfg(test)]
    pub fn charged(&self) -> (u64, u64, usize) {
        let st = self.lock();
        (st.pin_bytes, st.segment_bytes, st.views)
    }
}

impl View {
    pub fn store(&self) -> &dyn ObjectStore {
        // Present until `drop`.
        self.store
            .as_deref()
            .expect("a view's store until it is dropped")
    }
}

impl Drop for View {
    fn drop(&mut self) {
        // The backing goes first: the bytes are free before they are
        // offered to another capture.
        drop(self.store.take());
        let mut st = self.ledger.lock();
        st.segment_bytes -= self.bytes;
        st.views -= 1;
    }
}

impl Closure {
    /// Adds an object of `bytes`, charged unless another closure holds
    /// it, and its bookkeeping. `TooLarge` if this pin alone passes a cap,
    /// `Busy` if all pins do.
    pub fn add(&mut self, id: Hash, bytes: u64) -> FeedResult<()> {
        if self.ids.contains_key(&id) {
            return Ok(());
        }
        if self.ids.len() >= self.ledger.closure_ids {
            return too_large(format!("more than {} objects", self.ledger.closure_ids));
        }
        let mut st = self.ledger.lock();
        let shared = st.held.contains_key(&id);
        let new = if shared { ID_COST } else { ID_COST + bytes };
        self.fits(&st, new)?;
        st.pin_bytes += new;
        st.held.entry(id).or_insert((bytes, 0)).1 += 1;
        drop(st);
        self.ids.insert(id, bytes);
        self.meta += ID_COST;
        self.total += ID_COST + bytes;
        Ok(())
    }

    /// Charges `bytes` of metadata.
    pub fn charge(&mut self, bytes: u64) -> FeedResult<()> {
        let mut st = self.ledger.lock();
        self.fits(&st, bytes)?;
        st.pin_bytes += bytes;
        drop(st);
        self.meta += bytes;
        self.total += bytes;
        Ok(())
    }

    fn fits(&self, st: &State, bytes: u64) -> FeedResult<()> {
        let cap = self.ledger.pin_bytes;
        if self.total.saturating_add(bytes) > cap {
            return too_large(format!("more than {cap} pinned bytes"));
        }
        if st.pin_bytes.saturating_add(bytes) > cap {
            return Err(FeedError::Busy("pinned bytes".into()));
        }
        Ok(())
    }
}

impl Drop for Closure {
    fn drop(&mut self) {
        let mut st = self.ledger.lock();
        st.pin_bytes -= self.meta;
        for id in self.ids.keys() {
            let last = st.held.get_mut(id).is_some_and(|h| {
                h.1 -= 1;
                h.1 == 0
            });
            if last && let Some((bytes, _)) = st.held.remove(id) {
                st.pin_bytes -= bytes;
            }
        }
    }
}

fn too_large<T>(why: String) -> FeedResult<T> {
    Err(FeedError::TooLarge(why))
}
