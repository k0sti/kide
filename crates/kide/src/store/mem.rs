//! An in-memory object store: for tests, and the staging of a pull in the
//! browser.

use crate::error::{Error, Result, invalid};
use crate::hash::{Hash, h};
use crate::iface::ObjectStore;
use std::collections::HashMap;
use std::sync::{Arc, Mutex, MutexGuard};

#[derive(Default)]
pub struct MemStore {
    objects: Mutex<HashMap<Hash, Vec<u8>>>,
    read_only: bool,
}

impl MemStore {
    pub fn new() -> MemStore {
        MemStore::default()
    }

    fn map(&self) -> MutexGuard<'_, HashMap<Hash, Vec<u8>>> {
        // A poisoned lock only means another thread panicked; the map is intact.
        self.objects.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn writable(&self) -> Result<()> {
        if self.read_only {
            invalid("the object view is read-only")
        } else {
            Ok(())
        }
    }
}

impl ObjectStore for MemStore {
    fn read_view_within(&self, max: u64) -> Result<Option<(Arc<dyn ObjectStore>, u64)>> {
        let map = self.map();
        let bytes: u64 = map.values().map(|b| b.len() as u64).sum();
        if bytes > max {
            return Ok(None);
        }
        let view = Arc::new(Self {
            objects: Mutex::new(map.clone()),
            read_only: true,
        });
        Ok(Some((view, bytes)))
    }
    fn size(&self, id: &Hash) -> Result<u64> {
        let map = self.map();
        map.get(id)
            .map(|b| b.len() as u64)
            .ok_or(Error::NotFound(*id))
    }
    fn has(&self, id: &Hash) -> Result<bool> {
        Ok(self.map().contains_key(id))
    }

    fn get(&self, id: &Hash) -> Result<Vec<u8>> {
        self.map().get(id).cloned().ok_or(Error::NotFound(*id))
    }

    fn put(&self, bytes: &[u8]) -> Result<Hash> {
        self.writable()?;
        let id = h(bytes);
        self.map().entry(id).or_insert_with(|| bytes.to_vec());
        Ok(id)
    }

    fn put_known(&self, id: &Hash, bytes: &[u8]) -> Result<()> {
        self.writable()?;
        if h(bytes) != *id {
            return Err(Error::Corrupt(*id));
        }
        self.map().entry(*id).or_insert_with(|| bytes.to_vec());
        Ok(())
    }

    fn remove(&self, id: &Hash) -> Result<()> {
        self.writable()?;
        self.map().remove(id);
        Ok(())
    }

    fn ids(&self) -> Result<Vec<Hash>> {
        Ok(self.map().keys().copied().collect())
    }

    fn clear(&self) -> Result<()> {
        self.writable()?;
        self.map().clear();
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn conformance() {
        crate::conformance::object_store(&|| Box::new(MemStore::new()));
    }
}
