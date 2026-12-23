//! Review P1: the receive path's sort of a packet's window fragments allocates nothing,
//! however many fragments a body holds. Rust's stable sort takes a heap scratch once the
//! slice outgrows its 4 KiB stack buffer (above 170 of the core's 24-byte entries), which a
//! body of empty fragments reaches (up to 389), so before 5da2e80 every such receive
//! allocated. It is the only test in its binary, because dhat counts process-wide.

#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    reason = "test harness: a failed expectation is the test failing"
)]

use netcore_proto::Disposition;
use netcore_proto::reliable::{Config, ConfigParams, Core, MAX_MESSAGE, MAX_PLAINTEXT};

#[global_allocator]
static ALLOC: dhat::Alloc = dhat::Alloc;

/// A Data plaintext of `count` empty final fragments, ids `first..first + count`.
fn packet(seq: u16, first: u32, count: u32) -> Vec<u8> {
    let mut p = Vec::new();
    p.extend_from_slice(&seq.to_le_bytes());
    p.extend_from_slice(&0u16.to_le_bytes());
    p.extend_from_slice(&0u32.to_le_bytes());
    for id in first..first + count {
        p.push(2);
        let mut v = id;
        loop {
            let b = (v & 0x7F) as u8;
            v >>= 7;
            if v == 0 {
                p.push(b);
                break;
            }
            p.push(b | 0x80);
        }
        p.push(0);
    }
    p
}

#[test]
fn sorting_many_fragments_allocates_nothing() {
    let _profiler = dhat::Profiler::builder().testing().build();
    let config = Config::new(ConfigParams {
        max_send: MAX_MESSAGE,
        max_receive: MAX_MESSAGE,
        send_history: 256,
        reliable_queue_bytes: 2 << 20,
        unreliable_queue_bytes: 1 << 16,
    })
    .unwrap();
    let mut c = Core::new(config).unwrap();
    // Fragment 0 never arrives, so every fragment below is stored out of order and the whole
    // packet is sorted; the counts straddle the stable sort's 170-entry stack scratch.
    let mut first = 1u32;
    let mut blocks = Vec::new();
    for (seq, count) in [(1u16, 150u32), (2, 200), (3, 290)] {
        let p = packet(seq, first, count);
        first += count;
        assert!(p.len() <= MAX_PLAINTEXT, "{}", p.len());
        let before = dhat::HeapStats::get().total_blocks;
        let r = c.receive(&p).unwrap();
        let after = dhat::HeapStats::get().total_blocks;
        assert_eq!(r.disposition(), Disposition::Accept);
        assert!(c.poll_delivery().is_none());
        blocks.push((count, after - before));
    }
    assert_eq!(blocks, vec![(150, 0), (200, 0), (290, 0)]);
}
