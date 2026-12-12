//! A pinned view read within an acquisition's bounds (§5.9): each object's
//! size is checked before it is read, and all reads draw on one budget, so
//! diffing and walking a generation allocate nothing beyond the limits.

use super::source::{FeedError, FeedResult};
use crate::error::{Error, Result};
use crate::hash::Hash;
use crate::iface::ObjectStore;
use std::sync::{Arc, Mutex};

pub(super) struct Bounded<'a> {
    store: &'a dyn ObjectStore,
    max: u64,
    /// Bytes still to be read, and why a read was refused, if one was.
    left: Mutex<(u64, Option<String>)>,
    /// Bytes the acquisition may still hold while it works.
    scratch: Mutex<u64>,
}

impl<'a> Bounded<'a> {
    pub fn new(store: &'a dyn ObjectStore, max: u64, budget: u64, scratch: u64) -> Bounded<'a> {
        Bounded {
            store,
            max,
            left: Mutex::new((budget, None)),
            scratch: Mutex::new(scratch),
        }
    }

    /// Reserves `n` bytes of working memory before it is allocated.
    pub fn scratch(&self, n: u64) -> FeedResult<()> {
        let mut left = self.scratch.lock().unwrap_or_else(|e| e.into_inner());
        if *left < n {
            return Err(FeedError::TooLarge(
                "the working bytes of an acquisition".into(),
            ));
        }
        *left -= n;
        Ok(())
    }

    /// `e` as the feed reports it: `TooLarge` if a bound refused a read.
    pub fn error(&self, e: Error) -> FeedError {
        let left = self.left.lock().unwrap_or_else(|e| e.into_inner());
        match &left.1 {
            Some(why) => FeedError::TooLarge(why.clone()),
            None => FeedError::Failed(e),
        }
    }

    /// Refuses an object larger than an object may be.
    pub fn check(&self, id: &Hash, size: u64) -> Result<()> {
        if size > self.max {
            return self.refuse(format!("object {id} of {size} bytes"));
        }
        Ok(())
    }

    fn refuse<T>(&self, why: String) -> Result<T> {
        let mut left = self.left.lock().unwrap_or_else(|e| e.into_inner());
        left.1 = Some(why.clone());
        Err(Error::Invalid(why))
    }

    fn read_only<T>(&self) -> Result<T> {
        Err(Error::Invalid("a bounded view is read-only".into()))
    }
}

impl ObjectStore for Bounded<'_> {
    fn read_view_within(&self, _: u64) -> Result<Option<(Arc<dyn ObjectStore>, u64)>> {
        self.read_only()
    }
    fn has(&self, id: &Hash) -> Result<bool> {
        self.store.has(id)
    }
    fn size(&self, id: &Hash) -> Result<u64> {
        self.store.size(id)
    }
    fn get(&self, id: &Hash) -> Result<Vec<u8>> {
        let size = self.store.size(id)?;
        self.check(id, size)?;
        {
            let mut left = self.left.lock().unwrap_or_else(|e| e.into_inner());
            if left.0 < size {
                drop(left);
                return self.refuse("the bytes an acquisition may read".into());
            }
            left.0 -= size;
        }
        let bytes = self.store.get(id)?;
        if bytes.len() as u64 != size {
            return Err(Error::Corrupt(*id));
        }
        Ok(bytes)
    }
    fn put(&self, _: &[u8]) -> Result<Hash> {
        self.read_only()
    }
    fn put_known(&self, _: &Hash, _: &[u8]) -> Result<()> {
        self.read_only()
    }
    fn remove(&self, _: &Hash) -> Result<()> {
        self.read_only()
    }
    fn ids(&self) -> Result<Vec<Hash>> {
        self.read_only()
    }
}
