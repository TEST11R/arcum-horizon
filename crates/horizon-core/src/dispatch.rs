//! ANP attempt policy. This does not open a socket.
//!
//! An unknown outcome is never retried. A repeated attempt id is a replay.
//! The budget is a small cap, not permission to deliver.
use std::collections::BTreeSet;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Report {
    Connected,
    TimedOut,
    Refused,
    Unknown,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Limits {
    pub max_attempts: u8,
    pub timeout_ms: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Attempt {
    pub id: u64,
    pub timeout_ms: u64,
    pub report: Report,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Step {
    Send,
    Retry,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DispatchError {
    Budget,
    Replay,
    Timeout,
    Unknown,
    Closed,
}

#[derive(Clone, Debug, Default)]
pub struct Dispatcher {
    seen: BTreeSet<u64>,
    used: u8,
    closed: bool,
}

impl Dispatcher {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn step(&mut self, limits: Limits, attempt: Attempt) -> Result<Step, DispatchError> {
        if self.closed {
            return Err(DispatchError::Closed);
        }
        if limits.max_attempts == 0 || limits.max_attempts > 3 || limits.timeout_ms == 0 {
            return Err(DispatchError::Budget);
        }
        if attempt.id == 0 || !self.seen.insert(attempt.id) {
            return Err(DispatchError::Replay);
        }
        if attempt.timeout_ms == 0 || attempt.timeout_ms > limits.timeout_ms {
            return Err(DispatchError::Timeout);
        }
        self.used = self.used.saturating_add(1);
        match attempt.report {
            Report::Unknown => {
                self.closed = true;
                Err(DispatchError::Unknown)
            }
            Report::Connected => {
                self.closed = true;
                Ok(Step::Send)
            }
            Report::TimedOut | Report::Refused => {
                if self.used >= limits.max_attempts {
                    self.closed = true;
                    Err(DispatchError::Budget)
                } else {
                    Ok(Step::Retry)
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn limits() -> Limits {
        Limits {
            max_attempts: 2,
            timeout_ms: 500,
        }
    }

    fn attempt(id: u64, report: Report) -> Attempt {
        Attempt {
            id,
            timeout_ms: 100,
            report,
        }
    }

    #[test]
    fn unknown_closes_and_replay_is_not_a_retry() {
        let mut gate = Dispatcher::new();
        assert_eq!(
            gate.step(limits(), attempt(1, Report::Unknown)),
            Err(DispatchError::Unknown)
        );
        assert_eq!(
            gate.step(limits(), attempt(2, Report::Connected)),
            Err(DispatchError::Closed)
        );
        let mut gate = Dispatcher::new();
        gate.step(limits(), attempt(7, Report::TimedOut)).unwrap();
        assert_eq!(
            gate.step(limits(), attempt(7, Report::Refused)),
            Err(DispatchError::Replay)
        );
    }

    #[test]
    fn budget_and_timeout_fail_closed() {
        let mut gate = Dispatcher::new();
        assert_eq!(
            gate.step(limits(), attempt(1, Report::TimedOut)),
            Ok(Step::Retry)
        );
        assert_eq!(
            gate.step(limits(), attempt(2, Report::Refused)),
            Err(DispatchError::Budget)
        );
        let mut gate = Dispatcher::new();
        assert_eq!(
            gate.step(
                limits(),
                Attempt {
                    id: 1,
                    timeout_ms: 0,
                    report: Report::Connected,
                }
            ),
            Err(DispatchError::Timeout)
        );
        assert_eq!(
            gate.step(
                Limits {
                    max_attempts: 0,
                    timeout_ms: 500,
                },
                attempt(1, Report::Connected)
            ),
            Err(DispatchError::Budget)
        );
    }
}
