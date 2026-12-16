//! Bounded, process-local gateway admission budgets. Not an application
//! grant, forwarding operation, or distributed production rate limit.
use std::collections::VecDeque;

const WINDOW_MS: u64 = 60_000;
const MAX_PER_MINUTE: u16 = 10_000;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    Clock,
    Configuration,
    Rate,
    Busy,
    Capacity,
    WrongRevision,
    Policy,
    Unavailable,
}

#[derive(Default)]
pub struct RateWindow {
    recent: VecDeque<u64>,
    latest_ms: u64,
}

impl RateWindow {
    /// Record a locally admitted attempt. At the precise 60s boundary
    /// an old admission expires; a rewound clock cannot refill the queue.
    pub fn admit(&mut self, now_ms: u64, limit: u16) -> Result<(), Error> {
        if !(1..=MAX_PER_MINUTE).contains(&limit) {
            return Err(Error::Configuration);
        }
        if now_ms == 0 || now_ms < self.latest_ms {
            return Err(Error::Clock);
        }
        self.latest_ms = now_ms;
        while self
            .recent
            .front()
            .is_some_and(|old| now_ms - old >= WINDOW_MS)
        {
            self.recent.pop_front();
        }
        if self.recent.len() >= usize::from(limit) {
            return Err(Error::Rate);
        }
        self.recent.push_back(now_ms);
        Ok(())
    }
}
