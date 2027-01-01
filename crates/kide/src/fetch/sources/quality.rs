//! Measurements shared between the primary and mirror roles of a route.
use crate::error::Result;
use crate::hash::Hash;
use crate::iface::{Session, Transport};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// Keep one per route between pulls. Clones share measurements.
#[derive(Clone, Default)]
pub struct Quality(Arc<Mutex<Stats>>);

#[derive(Clone, Copy)]
pub(super) struct Stats {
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
    pub(super) fn cost(self, bytes: u64) -> f64 {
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

    pub(super) fn snapshot(&self) -> Stats {
        *self.stats()
    }

    pub(super) fn probe_wait(&self) -> Duration {
        Duration::from_secs_f64(self.stats().rtt.clamp(0.01, 0.2))
    }

    pub(super) fn begin_probe(&self) -> Option<Probe> {
        let mut s = self.stats();
        if s.probing || s.retry.is_some_and(|t| t > Instant::now()) {
            return None;
        }
        s.probing = true;
        Some(Probe(self.clone()))
    }

    pub(crate) fn connect(
        &self,
        transport: &dyn Transport,
        peer: &str,
        head: &Hash,
    ) -> Result<(Box<dyn Session>, Hash)> {
        let start = Instant::now();
        let mut session = transport.connect(peer).inspect_err(|_| self.failure())?;
        let root = session.hello(head).inspect_err(|_| self.failure())?;
        let time = start.elapsed();
        let mut s = self.stats();
        s.rtt = time.as_secs_f64();
        s.retry = None;
        Ok((session, root))
    }

    pub(super) fn failure(&self) {
        let mut s = self.stats();
        s.loss = 0.75 * s.loss + 0.25;
        s.retry = Some(Instant::now() + Duration::from_secs(30));
    }

    /// Small replies measure latency only if they came from one request.
    pub(super) fn received(&self, bytes: u64, elapsed: Duration, one_request: bool) {
        if bytes == 0 {
            return;
        }
        let seconds = elapsed.as_secs_f64();
        let mut s = self.stats();
        s.loss *= 0.75;
        if bytes >= 64 << 10 {
            let rate = bytes as f64 / (seconds - s.rtt).max(seconds * 0.25).max(0.000001);
            s.rate = 0.7 * s.rate + 0.3 * rate.min(s.rate * 4.0);
        } else if one_request {
            s.rtt = 0.7 * s.rtt + 0.3 * seconds;
        }
    }
}

/// Release the probe slot even if the worker fails to spawn or unwinds.
pub(super) struct Probe(Quality);

impl Drop for Probe {
    fn drop(&mut self) {
        self.0.stats().probing = false;
    }
}
