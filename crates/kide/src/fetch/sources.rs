//! Source selection for a single authorized folder. The original peer
//! determines the root. Mirrors never supply a different manifest.
use super::{FetchReport, Request, Walk, answers};
use crate::error::{Error, Result, invalid};
use crate::hash::{Hash, h};
use crate::iface::{Session, Transport};
use crate::walk::Kind;
use std::sync::{Arc, Mutex, mpsc};
use std::thread;
use std::time::{Duration, Instant};

const MAX_MIRRORS: usize = 3;

/// Keep one per route between pulls. Clones share measurements.
#[derive(Clone, Default)]
pub struct Quality(Arc<Mutex<Stats>>);

#[derive(Clone, Copy)]
struct Stats {
    rtt: f64,
    rate: f64,
    loss: f64,
    probing: bool,
    retry: Option<Instant>,
}

impl Default for Stats {
    fn default() -> Self {
        Self {
            rtt: 0.02,
            rate: 4.0 * 1024.0 * 1024.0,
            loss: 0.0,
            probing: false,
            retry: None,
        }
    }
}

impl Stats {
    fn cost(self, bytes: u64) -> f64 {
        (self.rtt + bytes as f64 / self.rate) / (1.0 - self.loss).max(0.01)
    }
}

impl Quality {
    fn stats(&self) -> std::sync::MutexGuard<'_, Stats> {
        self.0.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Seed with a recent link measurement. Loss is a fraction in 0..=1.
    pub fn measured(rtt: Duration, bytes_per_second: u64, loss: f64) -> Self {
        let q = Self::default();
        {
            let mut s = q.stats();
            s.rtt = rtt.as_secs_f64();
            s.rate = bytes_per_second.max(1) as f64;
            s.loss = if loss.is_finite() {
                loss.clamp(0.0, 1.0)
            } else {
                1.0
            };
        }
        q
    }

    /// Estimated seconds for another batch on this route.
    pub fn estimate(&self, bytes: u64) -> f64 {
        self.stats().cost(bytes)
    }

    pub(crate) fn hello(&self, time: Duration) {
        let mut s = self.stats();
        s.rtt = time.as_secs_f64();
        s.retry = None;
    }

    fn failure(&self) {
        let mut s = self.stats();
        s.loss = 0.75 * s.loss + 0.25;
        s.retry = Some(Instant::now() + Duration::from_secs(30));
    }
}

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
        let mut stats = source.quality.stats();
        if stats.probing || stats.retry.is_some_and(|t| t > Instant::now()) {
            continue;
        }
        stats.probing = true;
        drop(stats);
        let source = source.clone();
        let tx = tx.clone();
        let quality = source.quality.clone();
        let worker = thread::Builder::new().spawn(move || {
            let begin = Instant::now();
            let result = source.transport.connect(&source.peer).and_then(|mut s| {
                let remote = s.hello(&Hash::ZERO)?;
                quality.hello(begin.elapsed());
                if remote == root {
                    Ok(Some(s))
                } else {
                    let _ = s.bye();
                    Ok(None)
                }
            });
            if let Err(e) = &result {
                crate::log!("mirror {}: {e}", source.peer);
                quality.failure();
            }
            quality.stats().probing = false;
            if let Ok(Some(s)) = result {
                let _ = tx.send((s, quality));
            }
        });
        if worker.is_err() {
            source.quality.stats().probing = false;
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
    if mirrors.is_empty() {
        return super::single(session, walk, have);
    }
    let wait = Duration::from_secs_f64(quality.stats().rtt.clamp(0.01, 0.2));
    let mut others = probe(mirrors, walk.root, wait);
    if others.is_empty() {
        return super::single(session, walk, have);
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
    failed: bool,
}

type Reply = Result<Vec<u8>>;

impl<'a> Lane<'a> {
    pub(super) fn new(session: &'a mut dyn Session, quality: Quality) -> Self {
        Self {
            session,
            quality,
            failed: false,
        }
    }
    fn get(&mut self, ids: &[Hash]) -> Result<Vec<Reply>> {
        let start = Instant::now();
        let results = match self.session.get(ids) {
            Ok(r) => r,
            Err(e @ Error::Unavailable(_)) => vec![Err(e); ids.len()],
            Err(e) => return Err(e),
        };
        let elapsed = start.elapsed().as_secs_f64();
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
                Err(Error::Unavailable(_)) => self.failed = true,
                Err(e) => return Err(e.clone()),
            }
        }
        if self.failed {
            self.quality.failure();
        } else {
            let mut s = self.quality.stats();
            s.loss *= 0.75;
            // Tiny replies are latency samples, not evidence of bulk bandwidth.
            if bytes >= 64 << 10 {
                let rate = bytes as f64 / (elapsed - s.rtt).max(elapsed * 0.25).max(0.000001);
                s.rate = 0.7 * s.rate + 0.3 * rate.min(s.rate * 4.0);
            } else if bytes > 0 {
                s.rtt = 0.7 * s.rtt + 0.3 * elapsed;
            }
        }
        crate::log!(
            "source batch: {} ids, {bytes} bytes in {elapsed:.4}s",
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
        let stats: Vec<_> = lanes.iter().map(|l| *l.quality.stats()).collect();
        let mut loads = vec![0u64; lanes.len()];
        let mut groups = vec![Vec::new(); lanes.len()];
        for (i, &size) in sizes.iter().enumerate() {
            if matches!(out[i], Some(Ok(_))) {
                continue;
            }
            let best = (0..lanes.len())
                .filter(|&j| !lanes[j].failed && tried[i] & (1 << j) == 0)
                .min_by_key(|&j| stats[j].cost(loads[j] + size).to_bits());
            if let Some(j) = best {
                loads[j] += size;
                groups[j].push(i);
                tried[i] |= 1 << j;
            }
        }
        let count = groups.iter().filter(|g| !g.is_empty()).count();
        if count == 0 {
            break;
        }
        thread::scope(|scope| -> Result<()> {
            let mut jobs = Vec::new();
            for (lane, group) in lanes.iter_mut().zip(groups).filter(|(_, g)| !g.is_empty()) {
                let batch: Vec<_> = group.iter().map(|&i| ids[i]).collect();
                let mut task = move || lane.get(&batch);
                if jobs.len() + 1 < count {
                    jobs.push((group, thread::Builder::new().spawn_scoped(scope, task)?));
                } else {
                    record(&mut out, group, task()?);
                }
            }
            for (group, job) in jobs {
                let results = job
                    .join()
                    .map_err(|_| Error::Io(std::io::Error::other("source worker panicked")))??;
                record(&mut out, group, results);
            }
            Ok(())
        })?;
    }
    out.into_iter()
        .map(|r| r.ok_or_else(|| Error::Unavailable("no source left".into())))
        .collect()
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
