//! Mirroring a Space's signed files to its Kide folder, and loading them.

use super::{KideSpaces, Registry};
use crate::devices::DeviceRecord;
use crate::error::{Error, Result, corrupt};
use crate::format::{AccessEvent, CreateEvent};
use crate::types::{ACCESS_DIR, CREATE_PATH, DEVICES_DIR, SNAPSHOTS_DIR, SpaceId};
use kide::hash::{Hash, h, to_hex};
use std::path::{Path, PathBuf};

impl KideSpaces {
    /// Mirrors a Space's `.kide-space/` metadata files into `dir` and binds `dir`
    /// so future rule/snapshot mutations write directly to disk.
    pub fn attach_folder(&self, space: &SpaceId, dir: &Path) -> Result<()> {
        let mut reg = self.write_reg();
        reg.get_mut(space)?.dir = Some(dir.to_path_buf());
        self.persist(&mut reg, space)
    }

    /// Writes what the folder of `space` lacks.
    pub(super) fn persist(&self, reg: &mut Registry, space: &SpaceId) -> Result<()> {
        let s = reg.get(space)?;
        let Some(dir) = &s.dir else { return Ok(()) };
        write_new(&dir.join(CREATE_PATH), &s.create_bytes)?;
        for (id, bytes) in &s.event_bytes {
            write_new(&file(dir, ACCESS_DIR, id, "event"), bytes)?;
        }
        for (id, bytes) in &s.snapshot_bytes {
            write_new(&file(dir, SNAPSHOTS_DIR, id, "sig"), bytes)?;
        }
        let people = reg.devices.persons();
        for p in people.filter(|p| self.concerns_in(reg, space, p)) {
            let list = format!("{DEVICES_DIR}/{}", to_hex(p));
            for (id, bytes) in &reg.devices.export(p) {
                write_new(&file(dir, &list, id, "event"), bytes)?;
            }
        }
        Ok(())
    }

    pub(super) fn persist_all(&self, reg: &mut Registry) -> Result<()> {
        let ids: Vec<SpaceId> = reg.spaces.keys().copied().collect();
        ids.iter().try_for_each(|id| self.persist(reg, id))
    }

    /// Loads or reloads `.kide-space/` metadata from `dir` on disk, and binds
    /// it. Spaces may be loaded in any order: until what it depends on is
    /// here, a Space is `Unavailable`. All or nothing: a folder that cannot
    /// be read whole leaves no Space with only part of its rules.
    pub fn load_folder(&self, dir: &Path) -> Result<SpaceId> {
        let create_bytes = std::fs::read(dir.join(CREATE_PATH)).map_err(|e| match e.kind() {
            std::io::ErrorKind::NotFound => Error::NotFound(format!("{CREATE_PATH}: {e}")),
            _ => Error::Unavailable(format!("read {CREATE_PATH}: {e}")),
        })?;
        let mut lists = Vec::new();
        for person in entries(&dir.join(DEVICES_DIR))? {
            for (_, bytes) in signed_files(&person, "event")? {
                lists.push((h(&bytes), DeviceRecord::decode_verified(&bytes)?));
            }
        }
        lists.sort_by_key(|(id, r)| (r.seq, *id));
        let mut events = Vec::new();
        for (x, bytes) in signed_files(&dir.join(ACCESS_DIR), "event")? {
            events.push((x, AccessEvent::decode_verified(&bytes)?, bytes));
        }
        let snapshots = signed_files(&dir.join(SNAPSHOTS_DIR), "sig")?;

        let create = CreateEvent::decode_verified(&create_bytes)?;
        let mut reg = self.write_reg();
        let id = self.add_create(&mut reg, create, &create_bytes)?;
        for (x, r) in lists {
            // One that does not fit its list says nothing; the rest stands.
            let _ = reg.devices.insert_or_wait(x, r);
        }
        let s = reg.get_mut(&id)?;
        for (x, ev, bytes) in events {
            s.events.insert(x, ev);
            s.event_bytes.insert(x, bytes);
        }
        let known = &s.snapshots;
        let new = snapshots
            .into_iter()
            .filter(|(x, _)| !known.contains_key(x));
        s.waiting = new.collect();
        s.dir = Some(dir.to_path_buf());
        self.outdate(); // `add_create` may have cached policies
        self.retry_waiting(&mut reg);
        Ok(id)
    }
}

fn file(dir: &Path, sub: &str, id: &Hash, ext: &str) -> PathBuf {
    dir.join(sub).join(format!("{}.{ext}", id.to_hex()))
}

/// The paths in `dir`; none if it does not exist.
fn entries(dir: &Path) -> Result<Vec<PathBuf>> {
    let failed = |e: std::io::Error| Error::Unavailable(format!("read {}: {e}", dir.display()));
    if !dir.is_dir() {
        return Ok(Vec::new());
    }
    let list = std::fs::read_dir(dir).map_err(failed)?;
    list.map(|e| e.map(|e| e.path()).map_err(failed)).collect()
}

/// The files `<hash>.<ext>` in `dir`, each checked against its name.
fn signed_files(dir: &Path, ext: &str) -> Result<Vec<(Hash, Vec<u8>)>> {
    let mut out = Vec::new();
    for path in entries(dir)? {
        if path.extension().and_then(|s| s.to_str()) != Some(ext) {
            continue;
        }
        let stem = path.file_stem().and_then(|s| s.to_str());
        let id = Hash::from_hex(stem.unwrap_or_default())?;
        let bytes = std::fs::read(&path)
            .map_err(|e| Error::Unavailable(format!("read {}: {e}", path.display())))?;
        if h(&bytes) != id {
            return corrupt(format!("{} does not match its name", path.display()));
        }
        out.push((id, bytes));
    }
    Ok(out)
}

/// Writes a file named by its content, unless it is there.
fn write_new(path: &Path, bytes: &[u8]) -> Result<()> {
    if path.exists() {
        return Ok(());
    }
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)
            .map_err(|e| Error::Unavailable(format!("create {}: {e}", parent.display())))?;
    }
    let tmp = path.with_extension("kide-space-tmp");
    std::fs::write(&tmp, bytes)
        .map_err(|e| Error::Unavailable(format!("write {}: {e}", tmp.display())))?;
    std::fs::rename(&tmp, path)
        .map_err(|e| Error::Unavailable(format!("rename {}: {e}", path.display())))
}
