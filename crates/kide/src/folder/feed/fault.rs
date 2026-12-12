//! Deterministic failure injection at the feed's boundaries, for tests: a
//! test arms a named point on its own thread, and the next pass through it
//! fails as an I/O error would, or runs a hook there first.

use crate::error::Result;

#[cfg(test)]
type Hook = Box<dyn FnOnce()>;

#[cfg(test)]
thread_local! {
    static ARMED: std::cell::RefCell<Vec<(&'static str, usize)>> =
        const { std::cell::RefCell::new(Vec::new()) };
    static HOOKS: std::cell::RefCell<Vec<(&'static str, Hook)>> =
        const { std::cell::RefCell::new(Vec::new()) };
}

/// Fails the next `times` passes through `point` on this thread.
#[cfg(test)]
pub fn arm(point: &'static str, times: usize) {
    ARMED.with(|a| a.borrow_mut().push((point, times)));
}

/// Runs `hook` at the next pass through `point` on this thread.
#[cfg(test)]
pub fn hook(point: &'static str, hook: impl FnOnce() + 'static) {
    HOOKS.with(|h| h.borrow_mut().push((point, Box::new(hook))));
}

/// Runs a hook a test set at `point`, then fails if it armed it.
pub fn at(point: &'static str) -> Result<()> {
    #[cfg(test)]
    {
        let hook = HOOKS.with(|h| {
            let mut h = h.borrow_mut();
            let i = h.iter().position(|(p, _)| *p == point)?;
            Some(h.remove(i).1)
        });
        if let Some(hook) = hook {
            hook();
        }
        let fire = ARMED.with(|a| {
            let mut a = a.borrow_mut();
            let hit = a.iter_mut().find(|(p, n)| *p == point && *n > 0);
            hit.map(|(_, n)| *n -= 1).is_some()
        });
        if fire {
            return Err(std::io::Error::other(format!("injected failure at {point}")).into());
        }
    }
    let _ = point;
    Ok(())
}
