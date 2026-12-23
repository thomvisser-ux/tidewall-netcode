//! netcore-io's tests (C18). The driver tests open real loopback sockets on whichever OS runs
//! them: tools/check.sh runs them on Windows and the WSL leg on Linux. A case one OS cannot
//! produce says so where it stands, and has its test on the OS that can.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    reason = "test code: a failed expectation is the test's verdict"
)]

mod codes;
mod paced;
mod pacer;
mod recv;
mod send;
mod start;
mod support;
