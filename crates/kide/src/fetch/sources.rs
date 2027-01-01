//! Source selection for a single authorized folder. The original peer
//! determines the root. Mirrors never supply a different manifest.
use super::{FetchReport, Request, Walk, answers};
use crate::error::{Error, Result, invalid};
use crate::hash::{Hash, h};
use crate::iface::{Session, Transport};
use crate::walk::Kind;
use std::sync::{Arc, mpsc};
use std::thread;
use std::time::{Duration, Instant};

const MAX_MIRRORS: usize = 3;

mod quality;
pub use quality::Quality;

/// A distinct endpoint the caller has authorized for this entire folder.
#[derive(Clone)]
pub struct Source {
    pub transport: Arc<dyn Transport>,
    pub peer: String,
    pub quality: Quality,
}

type Connected = (Box<dyn Session>, Quality);

/// Do not let a sleeping mirror delay a healthy origin by a TCP timeout.
/// One outstanding probe per route, at most three helpers per pull.
fn probe(sources: &[Source], root: Hash, wait: Duration) -> Vec<Connected> {
    let (tx, rx) = mpsc::channel();
    let mut candidates: Vec<_> = sources.iter().collect();
    candidates.sort_by_cached_key(|s| s.quality.estimate(256 << 10).to_bits());
    let mut started = 0;
    for source in candidates {
        let Some(probe) = source.quality.begin_probe() else {
            continue;
        };
        let source = source.clone();
        let tx = tx.clone();
        let worker = thread::Builder::new().spawn(move || {
            let _probe = probe;
            let quality = source.quality;
            match quality.connect(&*source.transport, &source.peer, &Hash::ZERO) {
                Ok((session, remote)) if remote == root => {
                    let _ = tx.send((session, quality));
                }
                Ok((mut session, _)) => {
                    let _ = session.bye();
                }
                Err(e) => crate::log!("mirror {}: {e}", source.peer),
            }
        });
        if worker.is_err() {
            continue;
        }
        started += 1;
        if started == MAX_MIRRORS {
            break;
        }
    }
    drop(tx);
    let deadline = Instant::now() + wait;
    let mut ready = Vec::new();
    while let Ok(s) = rx.recv_timeout(deadline.saturating_duration_since(Instant::now())) {
        ready.push(s);
    }
    ready
}

pub(crate) fn fetch(
    session: &mut dyn Session,
    quality: &Quality,
    mirrors: &[Source],
    walk: Walk<'_>,
    have: &[Hash],
) -> Result<FetchReport> {
    let mut others = if mirrors.is_empty() {
        Vec::new()
    } else {
        probe(mirrors, walk.root, quality.probe_wait())
    };
    if others.is_empty() {
        let start = Instant::now();
        let result = super::single(session, walk, have);
        match &result {
            Ok(report) => quality.received(report.bytes, start.elapsed(), report.rounds == 1),
            Err(Error::Unavailable(_) | Error::Corrupt(_)) => quality.failure(),
            _ => {}
        }
        return result;
    }
    let mut lanes = vec![Lane::new(session, quality.clone())];
    for (s, q) in &mut others {
        lanes.push(Lane::new(&mut **s, q.clone()));
    }
    let result = download(&mut lanes, walk, have);
    for (mut session, _) in others {
        let _ = session.bye();
    }
    result
}

pub(super) struct Lane<'a> {
    session: &'a mut dyn Session,
    quality: Quality,
    failure: Option<Error>,
}

type Reply = Result<Vec<u8>>;

impl<'a> Lane<'a> {
    pub(super) fn new(session: &'a mut dyn Session, quality: Quality) -> Self {
        Self {
            session,
            quality,
            failure: None,
        }
    }

    fn get(&mut self, ids: &[Hash]) -> Result<Vec<Reply>> {
        let start = Instant::now();
        let results = match self.session.get(ids) {
            Ok(r) => r,
            Err(e @ Error::Unavailable(_)) => vec![Err(e); ids.len()],
            Err(e) => return Err(e),
        };
        let elapsed = start.elapsed();
        answers(ids.len(), results.len())?;
        let mut bytes = 0;
        for (id, r) in ids.iter().zip(&results) {
            match r {
                Ok(b) if h(b) == *id => bytes += b.len(),
                Ok(_) => {
                    self.quality.failure();
                    return Err(Error::Corrupt(*id));
                }
                Err(Error::NotFound(missing)) if missing == id => {}
                Err(Error::NotFound(_)) => return Err(Error::Protocol("wrong missing id".into())),
                Err(e @ Error::Unavailable(_)) => {
                    self.failure.get_or_insert_with(|| e.clone());
                }
                Err(e) => return Err(e.clone()),
            }
        }
        if self.failure.is_some() {
            self.quality.failure();
        } else {
            self.quality.received(bytes as u64, elapsed, true);
        }
        crate::log!(
            "source batch: {} ids, {bytes} bytes in {elapsed:?}",
            ids.len()
        );
        Ok(results)
    }
}

/// Size-aware greedy assignment. A retry never asks the same source twice
/// for an id. Keep a transport failure if the remaining sources lack it.
pub(super) fn retrieve(lanes: &mut [Lane<'_>], ids: &[Hash], sizes: &[u64]) -> Result<Vec<Reply>> {
    let mut out: Vec<Option<Reply>> = vec![None; ids.len()];
    let mut tried = vec![0u8; ids.len()];
    for _ in 0..lanes.len() {
        let stats: Vec<_> = lanes.iter().map(|l| l.quality.snapshot()).collect();
        let mut loads = vec![0u64; lanes.len()];
        let mut groups = vec![Vec::new(); lanes.len()];
        for (i, &size) in sizes.iter().enumerate() {
            if matches!(out[i], Some(Ok(_))) {
                continue;
            }
            let best = (0..lanes.len())
                .filter(|&j| lanes[j].failure.is_none() && tried[i] & (1 << j) == 0)
                .min_by_key(|&j| stats[j].cost(loads[j] + size).to_bits());
            if let Some(j) = best {
                loads[j] += size;
                groups[j].push(i);
                tried[i] |= 1 << j;
            }
        }
        if !request_groups(lanes, ids, groups, &mut out)? {
            break;
        }
    }
    // A disconnected lane may have answered Missing for this particular
    // id before it failed. Only untried lanes can change that verdict.
    for (reply, mask) in out.iter_mut().zip(tried) {
        if matches!(reply, Some(Ok(_) | Err(Error::Unavailable(_)))) {
            continue;
        }
        if let Some(e) = lanes
            .iter()
            .enumerate()
            .filter(|(j, _)| mask & (1 << j) == 0)
            .find_map(|(_, l)| l.failure.as_ref())
        {
            *reply = Some(Err(e.clone()));
        }
    }
    out.into_iter()
        .map(|r| r.ok_or_else(|| Error::Unavailable("no source left".into())))
        .collect()
}

/// Execute one round, keeping one nonempty group on the caller's thread.
/// An empty round means there is no eligible source left for any id.
fn request_groups(
    lanes: &mut [Lane<'_>],
    ids: &[Hash],
    groups: Vec<Vec<usize>>,
    out: &mut [Option<Reply>],
) -> Result<bool> {
    let count = groups.iter().filter(|g| !g.is_empty()).count();
    if count == 0 {
        return Ok(false);
    }
    thread::scope(|scope| -> Result<()> {
        let mut jobs = Vec::new();
        for (lane, group) in lanes.iter_mut().zip(groups).filter(|(_, g)| !g.is_empty()) {
            let batch: Vec<_> = group.iter().map(|&i| ids[i]).collect();
            let mut task = move || lane.get(&batch);
            if jobs.len() + 1 < count {
                jobs.push((group, thread::Builder::new().spawn_scoped(scope, task)?));
            } else {
                record(out, group, task()?);
            }
        }
        for (group, job) in jobs {
            let results = job
                .join()
                .map_err(|_| Error::Io(std::io::Error::other("source worker panicked")))??;
            record(out, group, results);
        }
        Ok(())
    })?;
    Ok(true)
}

fn record(out: &mut [Option<Reply>], group: Vec<usize>, results: Vec<Reply>) {
    for (i, r) in group.into_iter().zip(results) {
        if matches!(out[i], Some(Err(Error::Unavailable(_))))
            && matches!(r, Err(Error::NotFound(_)))
        {
            continue;
        }
        out[i] = Some(r);
    }
}

pub(super) fn download(
    lanes: &mut [Lane<'_>],
    mut walk: Walk<'_>,
    have: &[Hash],
) -> Result<FetchReport> {
    walk.individual = true;
    loop {
        while let Some(request) = walk.request()? {
            let Request::Get(ids) = request else {
                return invalid("expected individual objects");
            };
            let sizes: Vec<_> = ids
                .iter()
                .map(|id| match walk.wanted[id][0].0 {
                    Kind::Chunk { len, .. } => len,
                    _ => 1024,
                })
                .collect();
            walk.answer(retrieve(lanes, &ids, &sizes)?)?;
        }
        if walk.through || walk.check(have)? {
            return walk.commit();
        }
        walk = walk.again();
    }
}
