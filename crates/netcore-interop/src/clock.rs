//! The drivers' clocks: one monotonic reading per endpoint call, from an arbitrary origin
//! (C2 `Time`), and Unix milliseconds for the server's token time (C2 `UnixMs`). Only the
//! drivers read clocks; the endpoints take what they are given.

use std::time::{Instant, SystemTime, UNIX_EPOCH};

use netcore_proto::{Time, UnixMs};

use crate::error::InteropError;

/// A monotonic clock from the moment it is created.
#[derive(Clone, Copy, Debug)]
pub struct Clock {
    origin: Instant,
}

impl Clock {
    /// A clock reading zero now.
    #[must_use]
    pub fn start() -> Self {
        Self {
            origin: Instant::now(),
        }
    }

    /// Microseconds since the origin.
    ///
    /// # Errors
    /// [`InteropError::Clock`] past 2⁶⁴ µs (half a million years).
    pub fn now(&self) -> Result<Time, InteropError> {
        let us =
            u64::try_from(self.origin.elapsed().as_micros()).map_err(|_| InteropError::Clock)?;
        Ok(Time::from_micros(us))
    }

    /// The origin, for wall-time reports.
    #[must_use]
    pub const fn origin(&self) -> Instant {
        self.origin
    }
}

/// The system's Unix time in milliseconds.
///
/// # Errors
/// [`InteropError::Clock`] for a clock before the epoch.
pub fn unix_now() -> Result<UnixMs, InteropError> {
    let since = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| InteropError::Clock)?;
    let ms = u64::try_from(since.as_millis()).map_err(|_| InteropError::Clock)?;
    Ok(UnixMs::from_millis(ms))
}
