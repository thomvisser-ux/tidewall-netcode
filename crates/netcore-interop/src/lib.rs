//! netcore-interop: the interop driver on a std UDP socket (non-blocking, polled every
//! millisecond, so pacing is not left to a socket timeout's coarse Windows timer) and the
//! seeded impairment relay (CONTRACTS.md C10; SPEC M1 exit 2). Test only. Owned by WP11.
//!
//! - [`driver`]: the C10 transcript's client and server over the sans-IO endpoints (C7),
//!   with the call log ([`calllog`]); [`replay`] re-executes a log through the same cores.
//! - [`relay`]: the seeded UDP relay between the endpoints. It decrypts with the test keys,
//!   asserts S1–S6 ([`check`]), logs S7–S9, and impairs each direction with C10's
//!   parameters, every per-datagram decision a pure function of (seed, direction, key, copy
//!   index) ([`decide`]).
//! - [`run`]: one pair on one leg — keys and tokens in temp files, the negative cases
//!   ([`negative`]), the TS endpoint as a child process ([`ts`]), the verdict.
//!
//! IPv4 loopback only (C10).

pub mod calllog;
pub mod check;
pub mod clock;
pub mod decide;
pub mod driver;
pub mod error;
pub mod json;
pub mod negative;
pub mod rand;
pub mod relay;
pub mod replay;
pub mod run;
pub mod transcript;
pub mod ts;

pub use error::{Failure, InteropError, LogError};
