//! Expiration bounds for a command that owns issued credentials.
use crate::config::IssuancePolicy;
use std::io;
use std::process::ExitStatus;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::process::Child;

// Leave time for the OS to act on a forced termination request.
const KILL_MARGIN: Duration = Duration::from_millis(100);

#[derive(Clone, Copy)]
pub(crate) struct Timestamp {
    unix_ms: u64,
    tick: Instant,
}

impl Timestamp {
    pub fn now() -> io::Result<Self> {
        let tick = Instant::now();
        let unix_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| io::Error::other("invalid system clock"))?
            .as_millis();
        Ok(Self {
            unix_ms: unix_ms
                .try_into()
                .map_err(|_| io::Error::other("invalid system clock"))?,
            tick,
        })
    }
}

/// A relative TTL starts before dispatch, including all time waiting for the reply.
#[cfg_attr(not(test), allow(dead_code, reason = "constructed by issuers"))]
pub(crate) enum Expiration {
    At(u64),
    After(Duration),
    Unknown,
}

impl Expiration {
    pub fn resolve(
        self,
        request: Timestamp,
        invalidating_parent_ms: Option<u64>,
    ) -> io::Result<Deadline> {
        let expires = match self {
            Self::At(ms) => ms,
            Self::After(ttl) => request
                .unix_ms
                .checked_add(
                    ttl.as_millis()
                        .try_into()
                        .map_err(|_| invalid_expiration())?,
                )
                .ok_or_else(invalid_expiration)?,
            Self::Unknown => {
                return Err(io::Error::other(
                    "supervised acquisition requires a known expiration",
                ));
            }
        };
        Deadline::at(
            request,
            invalidating_parent_ms.map_or(expires, |parent| expires.min(parent)),
        )
    }
}

fn invalid_expiration() -> io::Error {
    io::Error::other("credential expiration is outside the supported clock range")
}

/// Retain both bounds. Moving the wall clock back cannot extend a credential,
/// and a forward adjustment (including suspend) can shorten its lifetime.
#[derive(Clone, Copy)]
pub(crate) struct Deadline {
    unix_ms: u64,
    tick: Instant,
}

impl Deadline {
    fn at(start: Timestamp, unix_ms: u64) -> io::Result<Self> {
        let lifetime = Duration::from_millis(unix_ms.saturating_sub(start.unix_ms));
        let tick = start
            .tick
            .checked_add(lifetime)
            .ok_or_else(invalid_expiration)?;
        Ok(Self { unix_ms, tick })
    }

    pub fn unix_ms(self) -> u64 {
        self.unix_ms
    }

    fn earliest(self, other: Self) -> Self {
        Self {
            unix_ms: self.unix_ms.min(other.unix_ms),
            tick: self.tick.min(other.tick),
        }
    }

    fn remaining(self, now: Timestamp) -> Duration {
        self.tick
            .saturating_duration_since(now.tick)
            .min(Duration::from_millis(
                self.unix_ms.saturating_sub(now.unix_ms),
            ))
    }
}

#[derive(Clone, Copy)]
pub(crate) struct RunDeadline {
    expiry: Deadline,
    startup: Duration,
    grace: Duration,
}

impl RunDeadline {
    pub fn new(expiry: Deadline, policy: &IssuancePolicy) -> Self {
        Self {
            expiry,
            startup: Duration::from_millis(policy.startup_reserve_ms.into()),
            grace: Duration::from_millis(policy.shutdown_grace_ms.into()),
        }
    }

    pub fn combine(self, other: Self) -> Self {
        Self {
            expiry: self.expiry.earliest(other.expiry),
            startup: self.startup.max(other.startup),
            grace: self.grace.max(other.grace),
        }
    }

    pub fn limit_to(&mut self, unix_ms: u64) -> io::Result<()> {
        if unix_ms < self.expiry.unix_ms {
            self.expiry = self
                .expiry
                .earliest(Deadline::at(Timestamp::now()?, unix_ms)?);
        }
        Ok(())
    }

    fn check_at(self, now: Timestamp) -> io::Result<()> {
        if self.expiry.remaining(now) <= self.startup + self.grace + KILL_MARGIN {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "credential lifetime cannot cover startup and shutdown reserves",
            ));
        }
        Ok(())
    }

    pub fn check_start(self) -> io::Result<()> {
        self.check_at(Timestamp::now()?)
    }

    async fn wait_until(self, reserve: Duration) {
        loop {
            let Ok(now) = Timestamp::now() else { return };
            let remaining = self.expiry.remaining(now).saturating_sub(reserve);
            if remaining.is_zero() {
                return;
            }
            // Recheck the wall clock periodically even during a long lease.
            tokio::time::sleep(remaining.min(Duration::from_secs(1))).await;
        }
    }

    pub async fn shutdown_due(self) {
        self.wait_until(self.grace + KILL_MARGIN).await;
    }

    pub async fn wait(self, child: &mut Child) -> io::Result<ExitStatus> {
        tokio::select! {
            biased;
            status = child.wait() => status,
            () = self.shutdown_due() => self.shutdown(child).await,
        }
    }

    pub async fn shutdown(self, child: &mut Child) -> io::Result<ExitStatus> {
        if let Some(status) = child.try_wait()? {
            return Ok(status);
        }
        #[cfg(unix)]
        if !self.grace.is_zero()
            && let Some(pid) = child.id()
        {
            // SAFETY: this task exclusively owns the unreaped direct child.
            if unsafe { libc::kill(pid as libc::pid_t, libc::SIGTERM) } == 0 {
                // Once shutdown begins a clock adjustment cannot extend grace.
                tokio::select! {
                    status = child.wait() => { status?; }
                    _ = tokio::time::timeout(self.grace, self.wait_until(KILL_MARGIN)) => {
                        child.kill().await?;
                    }
                }
                return Err(expiry_shutdown());
            }
        }
        child.kill().await?;
        Err(expiry_shutdown())
    }
}

fn expiry_shutdown() -> io::Error {
    io::Error::new(
        io::ErrorKind::TimedOut,
        "command stopped because a credential reached its shutdown deadline",
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn policy() -> IssuancePolicy {
        toml::from_str("targets = ['orders']").unwrap()
    }

    #[test]
    fn request_latency_and_the_exact_reserve_boundary_count_against_ttl() {
        let start = Timestamp {
            unix_ms: 20_000,
            tick: Instant::now(),
        };
        let expiry = Expiration::After(Duration::from_secs(10))
            .resolve(start, None)
            .unwrap();
        assert_eq!(expiry.unix_ms(), 30_000);
        let limit = RunDeadline::new(expiry, &policy());
        let after = |ms| Timestamp {
            unix_ms: start.unix_ms + ms,
            tick: start.tick + Duration::from_millis(ms),
        };
        assert!(limit.check_at(after(3_899)).is_ok());
        assert!(limit.check_at(after(3_900)).is_err());
        assert!(
            limit
                .check_at(Timestamp {
                    unix_ms: 1,
                    ..after(4_000)
                })
                .is_err()
        );
        assert!(
            limit
                .check_at(Timestamp {
                    unix_ms: 29_000,
                    ..start
                })
                .is_err()
        );
        assert!(Expiration::Unknown.resolve(start, Some(30_000)).is_err());
        assert!(
            Expiration::After(Duration::MAX)
                .resolve(start, None)
                .is_err()
        );
    }

    #[test]
    fn multiple_issuers_use_the_earliest_deadline_and_largest_reserves() {
        let start = Timestamp::now().unwrap();
        let parent = start.unix_ms + 15_000;
        let short = Expiration::After(Duration::from_secs(20))
            .resolve(start, Some(parent))
            .unwrap();
        assert_eq!(short.unix_ms(), parent);
        let long = Expiration::At(start.unix_ms + 40_000)
            .resolve(start, None)
            .unwrap();
        let first = RunDeadline::new(short, &policy());
        let larger = IssuancePolicy {
            startup_reserve_ms: 12_000,
            shutdown_grace_ms: 1_000,
            ..policy()
        };
        let second = RunDeadline::new(long, &larger);
        assert!(first.check_at(start).is_ok());
        assert!(second.check_at(start).is_ok());
        assert!(first.combine(second).check_at(start).is_err());
        let mut mixed = second;
        mixed.limit_to(start.unix_ms + 2_000).unwrap();
        assert!(mixed.check_at(start).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn forced_shutdown_also_covers_inherited_stdio_and_slow_initialization() {
        use std::process::Command;
        let _lock = crate::tests::scrub_resolution_env();
        for slow_init in [false, true] {
            let mut command = Command::new("sh");
            command.args(["-c", "trap '' TERM; exec sleep 15"]);
            let policy = IssuancePolicy {
                startup_reserve_ms: 0,
                shutdown_grace_ms: 200,
                ..policy()
            };
            let expiry = Expiration::After(Duration::from_millis(900))
                .resolve(Timestamp::now().unwrap(), None)
                .unwrap();
            let limit = RunDeadline::new(expiry, &policy);
            let error = crate::redaction::run(command, None, Some(limit), |spawned| {
                let pid = spawned?;
                if slow_init {
                    std::thread::sleep(Duration::from_millis(1600));
                    // SAFETY: signal zero checks existence without delivering a signal.
                    assert_eq!(unsafe { libc::kill(pid as libc::pid_t, 0) }, -1);
                }
                Ok(())
            })
            .unwrap_err();
            assert!(error.to_string().contains("shutdown deadline"), "{error}");
        }
    }
}
