//! Stable error codes (CONTRACTS.md C2). Owned by WP0.
//!
//! Every netcore error enum implements [`ErrorCode`]. Each module owns a disjoint range of
//! 256 codes, so parallel work packages never share a code range. A code, once assigned,
//! is never reused or renumbered; after the WP0 freeze, changing one is an erratum.
//!
//! | Range | Module |
//! |---|---|
//! | `0x0100..=0x01FF` | `netcore_base::codec` |
//! | `0x0200..=0x02FF` | `netcore_base::fixed` |
//! | `0x0300..=0x03FF` | `netcore_base::runs` |
//! | `0x1000..=0x10FF` | `netcore_proto::types` |
//! | `0x1100..=0x11FF` | `netcore_proto::entropy` |
//! | `0x1200..=0x12FF` | `netcore_proto::wire` |
//! | `0x1300..=0x13FF` | `netcore_proto::token` |
//! | `0x1400..=0x14FF` | `netcore_proto::replay` (reserved; the window has no error) |
//! | `0x1500..=0x15FF` | `netcore_proto::reliable` |
//! | `0x1600..=0x16FF` | `netcore_proto::conn` |
//! | `0x1700..=0x17FF` | `netcore_proto::keys` (M2-WP13) |
//! | `0x2000..=0x20FF` | `netcore-vectors` |
//! | `0x2100..=0x21FF` | `netcore-difftest` |
//! | `0x2200..=0x22FF` | `netcore-interop` |
//! | `0x2300..=0x23FF` | `netcore-dst` |
//! | `0x3000..=0x30FF` | `netcore_sim::wire` |
//! | `0x3100..=0x31FF` | `netcore_sim::simulation` |
//! | `0x3200..=0x32FF` | `netcore_sim::wire` (slicing; M2-WP17) |
//! | `0x3300..=0x33FF` | `netcore_sim::kit` (M2-WP17) |
//! | `0x3400..=0x34FF` | `netcore_lockstep::wire` |
//! | `0x3500..=0x35FF` | `netcore_lockstep::server` |
//! | `0x3600..=0x36FF` | `netcore_lockstep::client` |
//! | `0x3800..=0x38FF` | `netcore_replication::wire` |
//! | `0x3900..=0x39FF` | `netcore_replication::server` |
//! | `0x3A00..=0x3AFF` | `netcore_replication::client` |
//! | `0x3C00..=0x3CFF` | `netcore_async::wire` |
//! | `0x3D00..=0x3DFF` | `netcore_async::chain` |
//! | `0x3E00..=0x3EFF` | `netcore_async::session` |
//! | `0x4000..=0x40FF` | `netcore_io::socket` |
//! | `0x4100..=0x41FF` | `netcore_io::send` |
//! | `0x4200..=0x42FF` | `netcore_io::pacer` (M2-WP18) |
//! | `0x4400..=0x447F` | `netcore_server::shard` |
//! | `0x4480..=0x44FF` | `netcore_server::budget` (M2-WP19 fix round 1: the top half of the shard's range, which used `0x4400..=0x4403`) |
//! | `0x4500..=0x45FF` | `netcore_server::alloc_agent` |
//! | `0x4600..=0x46FF` | `netcore_server::config` |
//! | `0x4700..=0x47FF` | `netcore_server::runtime` |
//!
//! The test-only crates' enums are created by the work package that owns the crate
//! (WP9, WP10, WP11), inside these ranges.
//!
//! **M2** (docs/m2/CONTRACTS.md › Error codes; registered by M2-WP0). The T0 model crates
//! take the `0x3000` block, a 1024-code sub-block per crate, so each crate can add modules
//! without leaving its sub-block: `netcore-sim` `0x3000..=0x33FF`, `netcore-lockstep`
//! `0x3400..=0x37FF`, `netcore-replication` `0x3800..=0x3BFF`, and `0x3C00..=0x3FFF` for
//! `netcore-async` (M2-WP9's stage 2 skeleton). The T1 crates take the `0x4000` block, 1024
//! codes per crate: `netcore-io` `0x4000..=0x43FF`, `netcore-server` `0x4400..=0x47FF`.
//! `netcore-dst` is test-only, so it joins the
//! `0x2000` block. The unlisted ranges inside a sub-block are reserved for that crate.

/// A typed, enumerated error with a stable numeric code.
pub trait ErrorCode {
    /// The variant's stable code, inside its module's range.
    fn code(&self) -> u16;
}
