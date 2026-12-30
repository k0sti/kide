//! A Kide folder (§5.4): the user's directory and its local state in
//! `.kide/`, beside it or, with `folder` in the configuration, apart from
//! it; with the engines of the folder profile: scanning, checkout,
//! verification, pulling from another device (compare, plan, apply) and
//! garbage collection. The daemon is the `kide` program's (`kide-cli`).

pub mod apply;
pub mod checkout;
mod closed;
pub mod compare;
pub mod config;
pub mod feed;
pub mod gc;
pub mod guard;
pub mod index;
pub mod moves;
pub mod net;
pub mod npub;
pub mod plan;
pub mod pull;
pub mod repair;
pub mod restore;
pub mod roots;
pub mod rules;
pub mod scan;
pub mod snapshots;
pub mod verify;
#[cfg(all(feature = "watch", not(target_arch = "wasm32")))]
pub mod watch;

use crate::error::{Error, Result, invalid};
use crate::file::{sync_dir, write_atomic};
use crate::format::FORMAT;
use crate::format::content::write_content;
use crate::hash::Hash;
use crate::iface::ObjectStore;
use crate::store::{DAMAGED, PackStore};
use crate::time::now_secs;
use crate::workspace::PlainFolder;
use config::{Config, Mode, TEMPLATE};
use feed::log::Log;
use index::Index;
use std::fs::{self, File, TryLockError};
use std::path::{Path, PathBuf};
use std::sync::Arc;

/// An open folder. A writable one holds the lock on `.kide/lock` until it
/// is dropped.
pub struct Folder {
    /// The synchronised directory.
    pub root: PathBuf,
    /// The local state: `.kide/` of the directory the folder was opened at.
    state: PathBuf,
    pub config: Config,
    pub index: Index,
    pub head: Hash,
    pub store: Arc<dyn ObjectStore>,
    /// What a scan does with files gone from the disk (§5.5): guarded
    /// unless `guard = off`.
    pub deletions: guard::Deletions,
    fsync: bool,
    lock: Option<File>,
    /// The change feed, if enabled and readable: a writable folder's only.
    feed: Option<feed::Shared>,
    /// Why an enabled feed is not in use: it could not be read or
    /// recorded. Never a reason to refuse the folder (§5.9).
    feed_problem: Option<String>,
    /// Whether `HEAD` is known durable and recorded in the feed (§5.9).
    settled: bool,
}

impl Drop for Folder {
    fn drop(&mut self) {
        if let Some(lock) = &self.lock {
            // A child between fork and exec can still hold this open file
            // description, so closing our descriptor alone may keep it locked.
            if let Err(e) = lock.unlock() {
                crate::log!("unlock {}: {e}", self.state.display());
            }
        }
    }
}

impl Folder {
    /// Creates `.kide/`: a configuration template, an empty index, `HEAD`
    /// at the root of empty content, no retained roots, and the stores.
    pub fn init(root: &Path) -> Result<()> {
        let kide = root.join(".kide");
        if fs::symlink_metadata(&kide).is_ok() {
            return invalid(format!("{} is already a Kide folder", root.display()));
        }
        for d in ["objects", "staging", "trash"] {
            fs::create_dir_all(kide.join(d))?;
        }
        fs::write(kide.join("config"), TEMPLATE)?;
        fs::write(kide.join("format"), format!("{FORMAT}\n"))?;
        for f in ["index", "roots", "lock"] {
            File::create(kide.join(f))?;
        }
        let store = PackStore::open(kide.join("objects"))?;
        let empty = write_content(b"", &mut |id, b| store.put_known(id, b))?;
        store.sync()?;
        write_atomic(&kide.join("HEAD"), head_line(&empty.id).as_bytes(), true)
    }

    /// Opens the initialised folder at `dir` for changes, taking the lock:
    /// `Unavailable` while another process holds it.
    pub fn open(dir: &Path) -> Result<Folder> {
        Folder::open_with(dir, true)
    }

    /// `open` without forcing anything to disk: for tests (`conformance`).
    #[cfg(any(test, feature = "conformance"))]
    pub fn open_unsynced(dir: &Path) -> Result<Folder> {
        Folder::open_with(dir, false)
    }

    /// Opens a folder to read, without the lock: a running daemon may
    /// change it meanwhile.
    pub fn open_read_only(dir: &Path) -> Result<Folder> {
        let kide = kide_dir(dir)?;
        let store = PackStore::open_read_only(kide.join("objects"))?;
        Folder::load(kide, Arc::new(store), true, None)
    }

    fn open_with(dir: &Path, fsync: bool) -> Result<Folder> {
        let kide = kide_dir(dir)?;
        let lock = take_lock(&kide, dir)?;
        let store = PackStore::open(kide.join("objects"))?;
        let store = if fsync { store } else { store.without_fsync() };
        Folder::load(kide, Arc::new(store), fsync, Some(lock))
    }

    fn load(
        kide: PathBuf,
        store: Arc<dyn ObjectStore>,
        fsync: bool,
        lock: Option<File>,
    ) -> Result<Self> {
        check_format(&kide)?;
        let head = Hash::from_hex(fs::read_to_string(kide.join("HEAD"))?.trim())?;
        let config = Config::parse(&fs::read_to_string(kide.join("config"))?)?;
        // `kide` is `<dir>/.kide`, so it has a parent.
        let dir = kide.parent().unwrap_or(&kide);
        let deletions = match !config.guard {
            true => guard::Deletions::Allowed,
            false => guard::Deletions::Guarded,
        };
        let mut folder = Folder {
            root: config.folder.as_ref().map_or(dir.into(), |f| dir.join(f)),
            state: kide.clone(),
            config,
            index: Index::load(&kide.join("index"))?,
            head,
            store,
            deletions,
            fsync,
            lock,
            feed: None,
            feed_problem: None,
            settled: false,
        };
        if folder.lock.is_some() {
            folder.open_feed();
            let ws = folder.workspace();
            moves::recover(&mut folder, &ws)?;
            // A crash after writing HEAD may have left its record out.
            folder.settle();
        }
        Ok(folder)
    }

    pub fn kide(&self) -> PathBuf {
        self.state.clone()
    }

    /// The synchronised directory as a workspace: read-only in a send folder.
    pub fn workspace(&self) -> PlainFolder {
        match self.config.mode {
            Mode::Send => PlainFolder::read_only(&self.root),
            Mode::Sync => PlainFolder::with_trash(&self.root, self.kide().join("trash")),
        }
    }

    /// The staging store of an unfinished pull (§4.3): a pack store of its
    /// own, so an interrupted pull keeps what it fetched.
    pub fn staging(&self) -> Result<PackStore> {
        self.writable()?;
        let s = PackStore::open(self.kide().join("staging"))?;
        Ok(if self.fsync { s } else { s.without_fsync() })
    }

    fn writable(&self) -> Result<()> {
        if self.lock.is_none() {
            return invalid("the folder is open read-only");
        }
        if self.kide().join("move-intent").try_exists()? {
            return invalid("a move is pending; close and reopen the folder before further writes");
        }
        Ok(())
    }

    /// Rewrites the index whole.
    pub fn save_index(&self) -> Result<()> {
        self.writable()?;
        self.index.save(&self.kide().join("index"), self.fsync)
    }

    /// Syncs the store, retains the old root in `roots`, then rewrites
    /// `HEAD` whole (§4.1: a root is written only once its objects are
    /// durable).
    pub fn set_head(&mut self, head: Hash) -> Result<()> {
        self.writable()?;
        self.publish_head(head)
    }

    /// The move recovery path also publishes, while its intent is present.
    /// `HEAD` and its feed record (§5.9) are one publication: the record
    /// follows a durable `HEAD`, and a publication left unsettled by a
    /// failure is settled before the next `HEAD` and on opening.
    fn publish_head(&mut self, head: Hash) -> Result<()> {
        if self.lock.is_none() {
            return invalid("the folder is open read-only");
        }
        self.settle();
        self.store.sync()?;
        let roots = self.kide().join("roots");
        roots::append(&roots, now_secs(), &self.head, self.fsync)?;
        write_atomic(
            &self.kide().join("HEAD"),
            head_line(&head).as_bytes(),
            self.fsync,
        )?;
        // The file holds it now, durable or not.
        self.head = head;
        self.settled = false;
        self.settle();
        Ok(())
    }

    /// Opens an enabled feed: one whose file exists. One that cannot be
    /// read or is malformed is left as it is, as evidence, and only noted.
    fn open_feed(&mut self) {
        let path = self.kide().join("feed");
        let opened = match path.symlink_metadata() {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return,
            Err(e) => Err(e.into()),
            Ok(_) => Log::open(&path, self.fsync),
        };
        match opened {
            Ok(log) => self.feed = Some(feed::Shared::new(log)),
            Err(e) => self.feed_failed(&e),
        }
    }

    fn feed_failed(&mut self, e: &Error) {
        crate::log!("{}: change feed not in use: {e}", self.kide().display());
        self.feed_problem = Some(e.to_string());
    }

    /// Makes `HEAD` durable with its directory entry, then records it. A
    /// failure leaves the publication unrecorded and the folder working:
    /// the next publication or opening records the `HEAD` of then (§5.9).
    fn settle(&mut self) {
        let Some(feed) = self.feed.clone().filter(|_| !self.settled) else {
            return;
        };
        let recorded = feed::fault::at("head-dir")
            .and_then(|()| match self.fsync {
                true => sync_dir(&self.kide()),
                false => Ok(()),
            })
            .and_then(|()| feed.record(self.head));
        match recorded {
            Ok(_) => {
                self.settled = true;
                self.feed_problem = None;
                feed.unfence();
            }
            Err(e) => {
                feed.fence(e.to_string());
                self.feed_failed(&e);
            }
        }
    }

    /// Enables the change feed (§5.9): a new epoch, starting with `HEAD`.
    /// An enabled feed is opened with the folder from then on. `Refused`
    /// for a feed that exists but is not in use: reset it first.
    pub fn enable_feed(&mut self) -> Result<()> {
        self.writable()?;
        if self.feed.is_some() {
            return Ok(());
        }
        let path = self.kide().join("feed");
        if path.symlink_metadata().is_ok() {
            let why = self.feed_problem.clone().unwrap_or_default();
            return Err(Error::Refused(format!(
                "the feed is not in use ({why}); reset it first"
            )));
        }
        let log = Log::open(&path, self.fsync)?;
        self.feed = Some(feed::Shared::new(log));
        self.feed_problem = None;
        self.settled = false;
        self.settle();
        match &self.feed_problem {
            Some(why) => Err(Error::Unavailable(why.clone())),
            None => Ok(()),
        }
    }

    /// Moves the change feed of the folder at `dir` aside as evidence,
    /// disabling it (§5.9): for a feed not in use, before `enable_feed`
    /// starts a new epoch. Takes the lock. Returns the evidence's path,
    /// `None` if there was no feed.
    pub fn reset_feed(dir: &Path) -> Result<Option<PathBuf>> {
        let kide = kide_dir(dir)?;
        let lock = take_lock(&kide, dir)?;
        let r = feed::log::reset(&kide.join("feed"));
        lock.unlock()?;
        r
    }

    /// The change feed (§5.9): `None` unless it is enabled, readable and
    /// the folder writable.
    pub fn feed(&self) -> Option<&feed::Shared> {
        self.feed.as_ref()
    }

    /// Why the enabled feed is not in use, or its last record failed.
    pub fn feed_problem(&self) -> Option<&str> {
        self.feed_problem.as_deref()
    }

    /// Whether the store dropped a corrupt object (§4.1) since the last
    /// repair: objects in it may then lack part of their closure.
    pub fn damaged(&self) -> bool {
        self.kide().join("objects").join(DAMAGED).exists()
    }

    /// Clears the damage mark once a repair found every closure whole.
    pub fn repaired(&self) -> Result<()> {
        self.writable()?;
        match fs::remove_file(self.kide().join("objects").join(DAMAGED)) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e.into()),
            _ => Ok(()),
        }
    }

    /// The retained earlier roots (§5.4, §5.7): unix time and root.
    pub fn roots(&self) -> Result<Vec<(u64, Hash)>> {
        roots::read(&self.kide().join("roots"))
    }
}

/// Takes `.kide/lock`: `Unavailable` while another process holds it.
fn take_lock(kide: &Path, dir: &Path) -> Result<File> {
    let lock = File::options()
        .create(true)
        .truncate(false)
        .write(true)
        .open(kide.join("lock"))?;
    match lock.try_lock() {
        Ok(()) => Ok(lock),
        Err(TryLockError::WouldBlock) => {
            let m = format!("{} is locked by another process", dir.display());
            Err(Error::Unavailable(m))
        }
        Err(TryLockError::Error(e)) => Err(e.into()),
    }
}

fn kide_dir(dir: &Path) -> Result<PathBuf> {
    let kide = dir.join(".kide");
    match kide.join("HEAD").is_file() {
        true => Ok(kide),
        false => invalid(format!(
            "{} is not a Kide folder (run kide init)",
            dir.display()
        )),
    }
}

/// `.kide/format` (§5.4): `Incompatible` unless it names `FORMAT`.
fn check_format(kide: &Path) -> Result<()> {
    let path = kide.join("format");
    let text = match fs::read_to_string(&path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Err(Error::Incompatible(
                "folder has no format marker; create a fresh folder".into(),
            ));
        }
        r => r?,
    };
    match text.trim().parse::<u16>() {
        Ok(FORMAT) => Ok(()),
        Ok(f) => Err(Error::Incompatible(format!(
            "{} is folder format {f}; this program reads format {FORMAT}",
            kide.display()
        ))),
        Err(_) => invalid(format!("{}: not a format number", path.display())),
    }
}

fn head_line(head: &Hash) -> String {
    format!("{head}\n")
}

#[cfg(test)]
mod tests;
