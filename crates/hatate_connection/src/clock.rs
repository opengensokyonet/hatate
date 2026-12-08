//! The clock of a connection, which keeps no time yet.
use core::time::Duration;

use nitori_clock::MonotonicClock;

/// A clock that never advances: the connection keeps no time yet.
#[derive(Clone, Copy, Debug)]
pub(crate) struct StoppedClock;

impl MonotonicClock for StoppedClock {
    type Instant = Duration;
    type Sleep = core::future::Pending<()>;

    fn now(&self) -> Duration {
        Duration::ZERO
    }

    fn checked_add(&self, at: Duration, by: Duration) -> Option<Duration> {
        at.checked_add(by)
    }

    fn sleep_until(&self, _: Duration) -> Self::Sleep {
        core::future::pending()
    }

    fn timer_granularity(&self) -> Duration {
        Duration::ZERO
    }
}
