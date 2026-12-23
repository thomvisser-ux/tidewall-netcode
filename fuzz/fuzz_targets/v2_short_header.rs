//! M2-WP13's fuzz target for the short header, reconstruction and open (docs/m2/CONTRACTS.md
//! C3v2). Only the typed error escapes, reconstruction keeps the wire's low bits, and a refused
//! open changes nothing. Its tag cannot be recomputed without the key, so only what authenticates
//! under the fixed key (the seeds) re-seals; "accepted" means that. Not differential: C9v2's
//! differential targets are M2-WP21's, against the TS oracle.

#![no_main]

use libfuzzer_sys::fuzz_target;

#[path = "v2_common.rs"]
mod v2_common;

use netcore_proto::Counter;
use netcore_proto::wire::Key;
use netcore_proto::wire::v2::{
    PacketTypeV2, Profile, ShortKind, open_short_in_place, read_short_header, reconstruct,
    seal_short,
};

fuzz_target!(|data: &[u8]| {
    let key = Key::from_bytes([1; 32]);
    let mut accepted = false;
    let _ = read_short_header(data, Profile::TransportSecured);
    if let Ok(h) = read_short_header(data, Profile::Sealed) {
        // The CID's bytes pick H, so reconstruction sees the whole range.
        let highest = u64::from_le_bytes(*h.cid().as_bytes()) >> 11;
        let Ok(highest) = Counter::new(highest) else {
            v2_common::report(false);
            return;
        };
        if let Ok(c) = reconstruct(h.counter_low(), highest) {
            assert_eq!(c.low(), h.counter_low());
            let mut d = data.to_vec();
            match open_short_in_place(&mut d, c, &key) {
                Ok(range) => {
                    let (kind, bit) = match h.packet_type() {
                        Some(PacketTypeV2::Data(bit)) => (ShortKind::Data, bit),
                        Some(PacketTypeV2::Disconnect(bit)) => (ShortKind::Disconnect, bit),
                        _ => {
                            v2_common::report(false);
                            return;
                        }
                    };
                    accepted = true;
                    let len = range.len();
                    let n = {
                        let mut out = vec![0u8; data.len()];
                        out[11..11 + len].copy_from_slice(&d[range]);
                        let n = seal_short(kind, bit, h.cid(), c, &key, &mut out, len)
                            .expect("an authenticated packet re-seals");
                        assert_eq!(&out[..n], data);
                        n
                    };
                    assert_eq!(n, data.len());
                }
                Err(_) => assert_eq!(&d[..], data, "a refused open changes nothing"),
            }
        }
    }
    v2_common::report(accepted);
});
