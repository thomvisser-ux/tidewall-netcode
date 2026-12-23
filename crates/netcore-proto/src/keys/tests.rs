//! The key schedule's separations (handshake.md T9, T10), wipe on drop per key type, the draws,
//! the epoch, cookie and blob key stores, key update (H.8) and the 2³⁶ close (X5f).

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    reason = "test code: a panic is a test failure"
)]
#![allow(
    clippy::vec_box,
    clippy::type_complexity,
    reason = "the type pins spell out the exact boxed types they pin"
)]

extern crate std;

use alloc::boxed::Box;
use std::vec::Vec;

use netcore_base::ErrorCode;

use super::*;
use crate::wire::v2::{BlobScratch, Cid};

const PID: u32 = 0x4d50_0002;

/// A finite stream: a draw longer than what remains is refused and consumes nothing (C2).
struct Stream {
    next: u8,
    remaining: usize,
    draws: Vec<usize>,
}

impl Stream {
    fn new(remaining: usize) -> Self {
        Self {
            next: 1,
            remaining,
            draws: Vec::new(),
        }
    }
}

impl Entropy for Stream {
    fn fill(&mut self, out: &mut [u8]) -> Result<(), EntropyError> {
        if out.len() > self.remaining {
            return Err(EntropyError::Refused);
        }
        for b in out.iter_mut() {
            *b = self.next;
            self.next = self.next.wrapping_add(1);
        }
        self.remaining -= out.len();
        self.draws.push(out.len());
        Ok(())
    }
}

/// The pieces of a schedule input, each field its own bytes.
struct Inputs {
    set: AddrSet,
    th: Transcript,
    cr: [u8; 32],
    sr: [u8; 32],
    cs: [u8; 32],
    ss: [u8; 32],
    protocol_id: u32,
    profile: Profile,
}

impl Inputs {
    fn new() -> Self {
        Self {
            set: AddrSet::new(Some([192, 0, 2, 1]), Some([0x20; 16]), 443).unwrap(),
            th: transcript_hash(b"request"),
            cr: [1; 32],
            sr: [2; 32],
            cs: [3; 32],
            ss: [4; 32],
            protocol_id: PID,
            profile: Profile::Sealed,
        }
    }

    fn input(&self) -> ScheduleInput<'_> {
        ScheduleInput {
            protocol_id: self.protocol_id,
            profile: self.profile,
            addr_set: &self.set,
            transcript: &self.th,
            client_random: &self.cr,
            server_random: &self.sr,
            client_share: &self.cs,
            server_share: &self.ss,
        }
    }

    /// Every key this input gives: both secrets, both packet keys, the next secrets and the Refuse
    /// key, under `dh`.
    fn all_keys(&self, dh: &DhSecret) -> [[u8; 32]; 7] {
        let k_tok = Secret::from_bytes([9; 32]);
        let s = derive_attempt_secrets(&k_tok, dh, &self.input()).unwrap();
        [
            *s.c2s.as_bytes(),
            *s.s2c.as_bytes(),
            *packet_key(&s.c2s).unwrap().as_bytes(),
            *packet_key(&s.s2c).unwrap().as_bytes(),
            *next_secret(&s.c2s).unwrap().as_bytes(),
            *next_secret(&s.s2c).unwrap().as_bytes(),
            *derive_refuse_key(&k_tok, &self.input()).unwrap().as_bytes(),
        ]
    }
}

/// Every position differs (no key survives the change).
fn all_differ(a: &[[u8; 32]; 7], b: &[[u8; 32]; 7]) -> bool {
    a.iter().zip(b).all(|(x, y)| x != y)
}

#[test]
fn key_error_codes_are_pinned() {
    let pin = |e: KeyError| match e {
        KeyError::Hkdf => 0x1700,
        KeyError::Entropy(_) => 0x1701,
        KeyError::Suite1NotEnabled => 0x1702,
        KeyError::EpochStoreFull => 0x1703,
        KeyError::EpochKeyConflict => 0x1704,
        KeyError::TimeOverflow => 0x1705,
        KeyError::TimeBackward => 0x1706,
        KeyError::BlobKeyExhausted => 0x1707,
        KeyError::KeyUpdateViolation => 0x1708,
        KeyError::IntegrityLimit => 0x1709,
        KeyError::PhaseCountOverflow => 0x170A,
    };
    for e in [
        KeyError::Hkdf,
        KeyError::Entropy(EntropyError::Refused),
        KeyError::Suite1NotEnabled,
        KeyError::EpochStoreFull,
        KeyError::EpochKeyConflict,
        KeyError::TimeOverflow,
        KeyError::TimeBackward,
        KeyError::BlobKeyExhausted,
        KeyError::KeyUpdateViolation,
        KeyError::IntegrityLimit,
        KeyError::PhaseCountOverflow,
    ] {
        assert_eq!(e.code(), pin(e));
        assert!((0x1700..=0x17FF).contains(&e.code()));
    }
}

#[test]
fn labels_are_length_prefixed() {
    for (label, text) in [
        (LBL_CR, "netcore v2 cr"),
        (LBL_C2S, "netcore v2 c2s"),
        (LBL_S2C, "netcore v2 s2c"),
        (LBL_KEY, "netcore v2 key"),
        (LBL_KU, "netcore v2 ku"),
        (LBL_REFUSE, "netcore v2 refuse"),
        (LBL_COOKIE, "netcore v2 cookie"),
    ] {
        assert_eq!(usize::from(label[0]), text.len());
        assert_eq!(&label[1..], text.as_bytes());
    }
}

#[test]
fn t9_the_profile_byte_changes_every_key() {
    let sealed = Inputs::new();
    let mut wt = Inputs::new();
    wt.profile = Profile::TransportSecured;
    let dh = DhSecret::suite2();
    assert!(all_differ(&sealed.all_keys(&dh), &wt.all_keys(&dh)));
    // Control: the same inputs give the same keys.
    assert_eq!(sealed.all_keys(&dh), Inputs::new().all_keys(&dh));
}

#[test]
fn t9_the_protocol_changes_every_key() {
    let a = Inputs::new();
    let mut b = Inputs::new();
    b.protocol_id ^= 1 << 16;
    let dh = DhSecret::suite2();
    assert!(all_differ(&a.all_keys(&dh), &b.all_keys(&dh)));
}

#[test]
fn t10_keys_change_with_the_dh_input_and_refuse_does_not() {
    let i = Inputs::new();
    let zero = i.all_keys(&DhSecret::suite2());
    let other = i.all_keys(&DhSecret::from_bytes_for_test([7; 32]));
    for (n, (a, b)) in zero.iter().zip(&other).enumerate() {
        if n == 6 {
            assert_eq!(a, b, "the Refuse key has no DH (H.4)");
        } else {
            assert_ne!(a, b, "key {n}");
        }
    }
}

#[test]
fn the_context_binds_every_field() {
    let base = Inputs::new();
    let dh = DhSecret::suite2();
    let base_keys = base.all_keys(&dh);
    type Change = (&'static str, fn(&mut Inputs));
    let changes: [Change; 6] = [
        ("addrSet", |i| {
            i.set = AddrSet::new(Some([192, 0, 2, 1]), None, 443).unwrap();
        }),
        ("th", |i| i.th = transcript_hash(b"other")),
        ("client_random", |i| i.cr = [0x11; 32]),
        ("server_random", |i| i.sr = [0x12; 32]),
        ("client_share", |i| i.cs = [0x13; 32]),
        ("server_share", |i| i.ss = [0x14; 32]),
    ];
    for (name, change) in changes {
        let mut changed = Inputs::new();
        change(&mut changed);
        let keys = changed.all_keys(&dh);
        for n in 0..6 {
            assert_ne!(keys[n], base_keys[n], "{name} key {n}");
        }
        // The Refuse key takes neither share (H.4).
        if name.ends_with("share") {
            assert_eq!(keys[6], base_keys[6], "{name}: Refuse");
        } else {
            assert_ne!(keys[6], base_keys[6], "{name}: Refuse");
        }
    }
    // K_tok reaches everything.
    let a = derive_attempt_secrets(&Secret::from_bytes([9; 32]), &dh, &base.input()).unwrap();
    let b = derive_attempt_secrets(&Secret::from_bytes([8; 32]), &dh, &base.input()).unwrap();
    assert_ne!(a.c2s.as_bytes(), b.c2s.as_bytes());
    assert_ne!(a.s2c.as_bytes(), b.s2c.as_bytes());
    assert_ne!(
        a.c2s.as_bytes(),
        a.s2c.as_bytes(),
        "directions are independent"
    );
}

#[test]
fn transcript_covers_every_request_byte() {
    let a = transcript_hash(&[0; 1200]);
    let mut other = [0u8; 1200];
    other[1199] = 1;
    assert_ne!(a, transcript_hash(&other));
    assert_ne!(a, transcript_hash(&[0; 1148]));
}

#[test]
fn update_chain() {
    let s0 = Secret::from_bytes([5; 32]);
    let s1 = next_secret(&s0).unwrap();
    let s2 = next_secret(&s1).unwrap();
    let k0 = packet_key(&s0).unwrap();
    let k1 = packet_key(&s1).unwrap();
    assert_ne!(k0.as_bytes(), k1.as_bytes());
    assert_ne!(s1.as_bytes(), s2.as_bytes());
    assert_ne!(k1.as_bytes(), s1.as_bytes());
    assert_ne!(
        k1.as_bytes(),
        s2.as_bytes(),
        "key and next secret are separate expansions"
    );
}

fn assert_zeroize_on_drop<T: ZeroizeOnDrop>() {
    assert!(core::mem::needs_drop::<T>());
}

#[test]
fn wipe_on_drop_per_new_key_type() {
    // The storage's drop, observed on borrowed storage: there is no safe way to read an owned
    // array after it drops, and the crate forbids `unsafe`.
    let mut storage = [0xAAu8; SECRET_LEN];
    drop(Wiped(&mut storage[..]));
    assert_eq!(storage, [0; SECRET_LEN]);
    // Each secret-holding newtype is exactly that storage, by construction, and carries the marker.
    assert_eq!(core::mem::size_of::<Secret>(), SECRET_LEN);
    assert_eq!(core::mem::size_of::<EphemeralSecret>(), SHARE_LEN);
    assert_eq!(core::mem::size_of::<DhSecret>(), SHARE_LEN);
    assert_eq!(core::mem::size_of::<Key>(), KEY_LEN);
    assert_zeroize_on_drop::<Secret>();
    assert_zeroize_on_drop::<EphemeralSecret>();
    assert_zeroize_on_drop::<DhSecret>();
    assert_zeroize_on_drop::<Key>();
    assert_zeroize_on_drop::<BlobScratch>();
    // The composites own those types, so their drop glue runs them.
    assert!(core::mem::needs_drop::<AttemptSecrets>());
    assert!(core::mem::needs_drop::<SendKeys>());
    assert!(core::mem::needs_drop::<RecvKeys>());
    assert!(core::mem::needs_drop::<EpochKeys>());
    assert!(core::mem::needs_drop::<CookieKeys>());
    assert!(core::mem::needs_drop::<BlobKeys>());
    assert!(core::mem::needs_drop::<ClientDraw>());
    assert!(core::mem::needs_drop::<ChallengeDraw>());
    // A clone is a second owner, not an alias.
    let a = Secret::from_bytes([1; 32]);
    let b = a.clone();
    assert_eq!(a.as_bytes(), b.as_bytes());
    assert_ne!(a.as_bytes().as_ptr(), b.as_bytes().as_ptr());
}

#[test]
fn debug_never_prints_key_bytes() {
    let needle = "171";
    let bytes = [0xABu8; 32];
    for rendered in [
        std::format!("{:?}", Secret::from_bytes(bytes)),
        std::format!("{:?}", EphemeralSecret::from_bytes(bytes)),
        std::format!("{:?}", DhSecret::from_bytes_for_test(bytes)),
        std::format!(
            "{:?}",
            SendKeys::new(
                &Secret::from_bytes(bytes),
                Time::ZERO,
                KeyUpdateThreshold::PROTOCOL
            )
            .unwrap()
        ),
        std::format!(
            "{:?}",
            RecvKeys::new(&Secret::from_bytes(bytes), Counter::ZERO, 1).unwrap()
        ),
        std::format!(
            "{:?}",
            CookieKeys::pinned(NonZeroU8::MIN, Key::from_bytes(bytes), Time::ZERO)
        ),
        std::format!(
            "{:?}",
            BlobKeys::pinned(171, Key::from_bytes(bytes), Time::ZERO, 0)
        ),
    ] {
        // BlobKeys prints its public tag, so count: the key's 32 bytes would print 32 times.
        assert!(rendered.matches(needle).count() < 2, "{rendered}");
    }
}

#[test]
fn draws_are_exactly_the_protocols() {
    let mut e = Stream::new(1000);
    let c = ClientDraw::draw(&mut e).unwrap();
    assert_eq!(c.client_random[0], 1);
    assert_eq!(c.client_random[31], 32);
    let s = ChallengeDraw::draw(&mut e).unwrap();
    assert_eq!(s.server_random[0], 65);
    assert_eq!(s.cid_random, [129, 130, 131, 132, 133, 134]);
    let r = draw_refuse_random(&mut e).unwrap();
    assert_eq!(r[0], 135);
    assert_eq!(e.draws, [64, 70, 32], "one draw each, in these sizes");
    // A refused draw consumes nothing.
    let mut e = Stream::new(69);
    assert_eq!(
        ChallengeDraw::draw(&mut e).unwrap_err(),
        EntropyError::Refused
    );
    assert_eq!(e.remaining, 69);
    assert_eq!(
        ClientDraw::draw(&mut Stream::new(63)).unwrap_err(),
        EntropyError::Refused
    );
    assert_eq!(
        draw_refuse_random(&mut Stream::new(31)).unwrap_err(),
        EntropyError::Refused
    );
}

#[test]
fn suite_1_is_a_typed_refusal_and_suite_2_is_zero() {
    const {
        assert!(
            !SUITE_1_ENABLED,
            "enabling it needs PLAN §3.5's evidence recorded"
        )
    };
    let secret = EphemeralSecret::from_bytes([0xEE; 32]);
    assert_eq!(public_share(Suite::NoExchange, &secret), Ok([0; 32]));
    assert_eq!(
        public_share(Suite::X25519, &secret),
        Err(KeyError::Suite1NotEnabled)
    );
    assert!(matches!(
        agree(Suite::X25519, &secret, &[9; 32]),
        Err(KeyError::Suite1NotEnabled)
    ));
    let dh = agree(Suite::NoExchange, &secret, &[0; 32]).unwrap();
    assert_eq!(dh.0.0, [0; 32]);
}

fn source() -> Addr {
    Addr::v4([192, 0, 2, 7], 40_000).unwrap()
}

#[test]
fn cookie_mac_binds_source_tag_and_protocol() {
    let t = NonZeroU8::new(7).unwrap();
    let keys = CookieKeys::pinned(t, Key::from_bytes([1; 32]), Time::ZERO);
    let (tag, mac) = keys.cookie_for(PID, &source()).unwrap();
    assert_eq!(tag, t);
    assert_eq!(keys.check(PID, 7, &mac, &source()), Ok(CookieCheck::Valid));
    let other_port = Addr::v4([192, 0, 2, 7], 40_001).unwrap();
    assert_eq!(
        keys.check(PID, 7, &mac, &other_port),
        Ok(CookieCheck::BadMac)
    );
    assert_eq!(
        keys.check(PID ^ 1, 7, &mac, &source()),
        Ok(CookieCheck::BadMac)
    );
    let mut flipped = mac;
    flipped[15] ^= 1;
    assert_eq!(
        keys.check(PID, 7, &flipped, &source()),
        Ok(CookieCheck::BadMac)
    );
    assert_eq!(
        keys.check(PID, 8, &mac, &source()),
        Ok(CookieCheck::NoLivePeriod)
    );
    assert_eq!(
        keys.check(PID, 0, &mac, &source()),
        Ok(CookieCheck::NoLivePeriod)
    );
}

#[test]
fn cookie_periods_two_live_and_tags_skip_zero() {
    let mut e = Stream::new(1000);
    let mut keys = CookieKeys::new(&mut e, Time::ZERO).unwrap();
    let (tag1, mac1) = keys.cookie_for(PID, &source()).unwrap();
    assert_eq!(tag1.get(), 1);
    keys.rotate_if_due(Time::from_micros(COOKIE_PERIOD_MICROS - 1), &mut e)
        .unwrap();
    assert_eq!(
        keys.cookie_for(PID, &source()).unwrap().0,
        tag1,
        "not due yet"
    );
    let t1 = Time::from_micros(COOKIE_PERIOD_MICROS);
    keys.rotate_if_due(t1, &mut e).unwrap();
    let (tag2, mac2) = keys.cookie_for(PID, &source()).unwrap();
    assert_eq!(tag2.get(), 2);
    assert_eq!(
        keys.check(PID, 1, &mac1, &source()),
        Ok(CookieCheck::Valid),
        "previous"
    );
    assert_eq!(
        keys.check(PID, 2, &mac2, &source()),
        Ok(CookieCheck::Valid),
        "current"
    );
    keys.rotate_if_due(Time::from_micros(2 * COOKIE_PERIOD_MICROS), &mut e)
        .unwrap();
    assert_eq!(
        keys.check(PID, 1, &mac1, &source()),
        Ok(CookieCheck::NoLivePeriod),
        "erased"
    );
    assert_eq!(keys.check(PID, 2, &mac2, &source()), Ok(CookieCheck::Valid));
    // A core idle for two periods keeps nothing old.
    keys.rotate_if_due(Time::from_micros(4 * COOKIE_PERIOD_MICROS), &mut e)
        .unwrap();
    assert_eq!(
        keys.check(PID, 3, &[0; 16], &source()),
        Ok(CookieCheck::NoLivePeriod)
    );
    // 255 is followed by 1, never 0.
    let last = NonZeroU8::new(255).unwrap();
    assert_eq!(next_cookie_tag(last).get(), 1);
    // A refused draw changes nothing, and a backward now is typed.
    let mut keys = CookieKeys::pinned(
        NonZeroU8::MIN,
        Key::from_bytes([1; 32]),
        Time::from_micros(5),
    );
    let (_, before) = keys.cookie_for(PID, &source()).unwrap();
    let mut empty = Stream::new(0);
    assert_eq!(
        keys.rotate_if_due(Time::from_micros(COOKIE_PERIOD_MICROS + 5), &mut empty),
        Err(KeyError::Entropy(EntropyError::Refused))
    );
    assert_eq!(keys.cookie_for(PID, &source()).unwrap().1, before);
    assert_eq!(
        keys.rotate_if_due(Time::ZERO, &mut empty),
        Err(KeyError::TimeBackward)
    );
}

#[test]
fn blob_periods_and_the_seal_limit() {
    let mut e = Stream::new(1000);
    let mut keys = BlobKeys::new(&mut e, Time::ZERO).unwrap();
    for expected in 0..3 {
        assert_eq!(keys.next_seal().unwrap().counter, expected);
    }
    let k0 = *keys.key_for_tag(0).unwrap().as_bytes();
    assert!(keys.key_for_tag(1).is_none());
    keys.rotate_if_due(Time::from_micros(BLOB_PERIOD_MICROS), &mut e)
        .unwrap();
    let s = keys.next_seal().unwrap();
    assert_eq!((s.tag, s.counter), (1, 0), "each key's counter starts at 0");
    assert_eq!(
        keys.key_for_tag(0).unwrap().as_bytes(),
        &k0,
        "the previous key stays live"
    );
    keys.rotate_if_due(Time::from_micros(2 * BLOB_PERIOD_MICROS), &mut e)
        .unwrap();
    assert!(keys.key_for_tag(0).is_none(), "erased after two periods");
    assert!(keys.key_for_tag(1).is_some());
    assert!(keys.key_for_tag(2).is_some());

    // The seal limit: the last counter is 2³² − 1, the next is refused, and a rotation clears it.
    let mut keys = BlobKeys::pinned(9, Key::from_bytes([1; 32]), Time::ZERO, BLOB_SEAL_LIMIT - 1);
    assert_eq!(keys.next_seal().unwrap().counter, BLOB_SEAL_LIMIT - 1);
    assert!(matches!(keys.next_seal(), Err(KeyError::BlobKeyExhausted)));
    keys.rotate_if_due(Time::ZERO, &mut e).unwrap();
    let s = keys.next_seal().unwrap();
    assert_eq!((s.tag, s.counter), (10, 0));
    // Not exhausted and not old: no rotation, and no draw.
    let mut keys = BlobKeys::pinned(9, Key::from_bytes([1; 32]), Time::ZERO, BLOB_SEAL_LIMIT - 1);
    let mut empty = Stream::new(0);
    assert_eq!(keys.rotate_if_due(Time::ZERO, &mut empty), Ok(()));
    // The tag wraps: it is a plain u8.
    let mut keys = BlobKeys::pinned(255, Key::from_bytes([1; 32]), Time::ZERO, 0);
    keys.rotate_if_due(Time::from_micros(BLOB_PERIOD_MICROS), &mut e)
        .unwrap();
    assert_eq!(keys.next_seal().unwrap().tag, 0);
}

/// The reference policy's rotation (review C-contract-1): only at the seal limit, never by age;
/// the old key stays live, and a refused draw changes nothing.
#[test]
fn blob_keys_rotate_at_the_seal_limit_only() {
    let mut e = Stream::new(1024);
    let old = Time::from_micros(10 * BLOB_PERIOD_MICROS);
    let mut keys = BlobKeys::pinned(9, Key::from_bytes([1; 32]), Time::ZERO, 0);
    let mut empty = Stream::new(0);
    assert_eq!(
        keys.rotate_at_seal_limit(old, &mut empty),
        Ok(()),
        "age alone: no draw"
    );
    assert_eq!(keys.next_seal().unwrap().tag, 9);

    let mut keys = BlobKeys::pinned(9, Key::from_bytes([1; 32]), Time::ZERO, BLOB_SEAL_LIMIT - 1);
    keys.rotate_at_seal_limit(old, &mut e).unwrap();
    assert_eq!(
        keys.next_seal().unwrap().counter,
        BLOB_SEAL_LIMIT - 1,
        "not yet"
    );
    let mut empty = Stream::new(0);
    assert!(keys.rotate_at_seal_limit(old, &mut empty).is_err());
    assert!(
        matches!(keys.next_seal(), Err(KeyError::BlobKeyExhausted)),
        "refused: unchanged"
    );
    keys.rotate_at_seal_limit(old, &mut e).unwrap();
    let s = keys.next_seal().unwrap();
    assert_eq!((s.tag, s.counter), (10, 0));
    assert!(
        keys.key_for_tag(9).is_some(),
        "the old key still opens its blobs"
    );
}

#[test]
fn epoch_keys_lifetime() {
    let max_ttl = 30_000u32;
    let mut keys = EpochKeys::new(max_ttl);
    let k = Key::from_bytes([1; 32]);
    let end = UnixMs::from_millis(1_000_000);
    keys.deliver(7, &k, end).unwrap();
    let last = 1_000_000 + u64::from(max_ttl) + u64::from(TOKEN_SKEW_MS);
    assert!(
        keys.is_live(7, UnixMs::from_millis(last)),
        "through end + maxTtl + skew"
    );
    assert!(
        !keys.is_live(7, UnixMs::from_millis(last + 1)),
        "and past it, not live"
    );
    assert!(!keys.is_live(8, UnixMs::from_millis(0)), "unknown keyId");
    assert_eq!(keys.len(), 1, "liveness never depends on the sweep");
    keys.erase_expired(UnixMs::from_millis(last));
    assert_eq!(keys.len(), 1);
    keys.erase_expired(UnixMs::from_millis(last + 1));
    assert!(keys.is_empty());
}

#[test]
fn epoch_keys_delivery_rules() {
    let mut keys = EpochKeys::new(0);
    let k = Key::from_bytes([1; 32]);
    keys.deliver(1, &k, UnixMs::from_millis(10)).unwrap();
    // The same key again moves its end; another key under the id is refused.
    keys.deliver(1, &k, UnixMs::from_millis(5)).unwrap();
    assert!(!keys.is_live(1, UnixMs::from_millis(5 + u64::from(TOKEN_SKEW_MS) + 1)));
    assert_eq!(
        keys.deliver(1, &Key::from_bytes([2; 32]), UnixMs::from_millis(10)),
        Err(KeyError::EpochKeyConflict)
    );
    assert_eq!(
        keys.deliver(2, &k, UnixMs::from_millis(u64::MAX)),
        Err(KeyError::TimeOverflow)
    );
    for id in 2..=u32::try_from(MAX_EPOCH_KEYS).unwrap() {
        keys.deliver(id, &k, UnixMs::from_millis(10)).unwrap();
    }
    assert_eq!(
        keys.deliver(100, &k, UnixMs::from_millis(10)),
        Err(KeyError::EpochStoreFull)
    );
    assert_eq!(keys.len(), MAX_EPOCH_KEYS);
}

#[test]
fn x5f_the_integrity_limit_closes_at_exactly_the_2_36th() {
    let mut c = IntegrityCounter::preset_for_test(INTEGRITY_LIMIT - 2);
    assert_eq!(c.record_failure(), Ok(()), "the (2^36 - 1)th is still fine");
    assert_eq!(c.failures(), INTEGRITY_LIMIT - 1);
    assert_eq!(
        c.record_failure(),
        Err(KeyError::IntegrityLimit),
        "the 2^36th"
    );
    assert_eq!(c.failures(), INTEGRITY_LIMIT);
    assert_eq!(
        c.record_failure(),
        Err(KeyError::IntegrityLimit),
        "and stays"
    );
    assert_eq!(c.failures(), INTEGRITY_LIMIT);
    assert_eq!(INTEGRITY_LIMIT, 1u64 << 36);
    let mut fresh = IntegrityCounter::new();
    assert_eq!(fresh.record_failure(), Ok(()));
    assert_eq!(fresh.failures(), 1);
}

fn counter(c: u64) -> Counter {
    Counter::new(c).unwrap()
}

#[test]
fn send_keys_move_at_the_threshold_and_wait_for_the_ack() {
    let s0 = Secret::from_bytes([5; 32]);
    let k0 = *packet_key(&s0).unwrap().as_bytes();
    let s1 = next_secret(&s0).unwrap();
    let k1 = *packet_key(&s1).unwrap().as_bytes();
    let s2 = next_secret(&s1).unwrap();
    let k2 = *packet_key(&s2).unwrap().as_bytes();
    let t = KeyUpdateThreshold::for_test(2, u64::MAX);
    let mut send = SendKeys::new(&s0, Time::ZERO, t).unwrap();
    let seal = |send: &mut SendKeys, c: u64| {
        let (bit, key) = send.for_seal(counter(c), Time::ZERO).unwrap();
        (bit, *key.as_bytes())
    };
    assert_eq!(seal(&mut send, 0), (KeyPhaseBit::Zero, k0));
    assert_eq!(seal(&mut send, 1), (KeyPhaseBit::Zero, k0));
    // Phase 0 → 1 has nothing to wait for; the counter simply continues.
    assert_eq!(seal(&mut send, 2), (KeyPhaseBit::One, k1));
    assert_eq!(send.phase(), 1);
    assert_eq!(seal(&mut send, 3), (KeyPhaseBit::One, k1));
    // Due, but no acknowledgement of a phase-1 packet: stays, past the threshold.
    assert_eq!(seal(&mut send, 4), (KeyPhaseBit::One, k1));
    // An ack of a phase-0 packet does not count.
    send.on_ack(counter(1));
    assert_eq!(seal(&mut send, 5), (KeyPhaseBit::One, k1));
    // An ack of a phase-1 packet releases it.
    send.on_ack(counter(2));
    assert_eq!(seal(&mut send, 6), (KeyPhaseBit::Zero, k2));
    assert_eq!(send.phase(), 2);
}

#[test]
fn send_keys_move_at_the_time_limit() {
    let s0 = Secret::from_bytes([5; 32]);
    assert_eq!(KeyUpdateThreshold::PROTOCOL.packets(), 1 << 30);
    assert_eq!(KeyUpdateThreshold::PROTOCOL.micros(), 3_600_000_000);
    let mut send = SendKeys::new(&s0, Time::from_micros(10), KeyUpdateThreshold::PROTOCOL).unwrap();
    send.for_seal(counter(0), Time::from_micros(KEY_UPDATE_MICROS + 9))
        .unwrap();
    assert_eq!(send.phase(), 0);
    send.for_seal(counter(1), Time::from_micros(KEY_UPDATE_MICROS + 10))
        .unwrap();
    assert_eq!(send.phase(), 1);
    assert!(matches!(
        send.for_seal(counter(2), Time::ZERO),
        Err(KeyError::TimeBackward)
    ));
}

/// A receiver at phase 0 with first_0 = 10, H = 20, and its phase keys.
fn recv() -> (RecvKeys, [[u8; 32]; 3]) {
    let s0 = Secret::from_bytes([6; 32]);
    let s1 = next_secret(&s0).unwrap();
    let s2 = next_secret(&s1).unwrap();
    let keys = [
        *packet_key(&s0).unwrap().as_bytes(),
        *packet_key(&s1).unwrap().as_bytes(),
        *packet_key(&s2).unwrap().as_bytes(),
    ];
    (RecvKeys::new(&s0, counter(10), 1000).unwrap(), keys)
}

fn pick(
    r: &RecvKeys,
    bit: KeyPhaseBit,
    c: u64,
    h: u64,
    now: u64,
) -> Result<(&'static str, [u8; 32]), PhaseRefusal> {
    match r.select(bit, counter(c), counter(h), Time::from_micros(now))? {
        KeyChoice::Current(k) => Ok(("current", *k.as_bytes())),
        KeyChoice::Previous(k) => Ok(("previous", *k.as_bytes())),
        KeyChoice::Next(k) => Ok(("next", *k.as_bytes())),
    }
}

#[test]
fn h8_selection_in_phase_zero() {
    use KeyPhaseBit::{One, Zero};
    let (r, k) = recv();
    assert_eq!(pick(&r, Zero, 21, 20, 0), Ok(("current", k[0])));
    assert_eq!(pick(&r, Zero, 11, 20, 0), Ok(("current", k[0])));
    // A differing bit: above every committed counter is a possible phase 1.
    assert_eq!(pick(&r, One, 21, 20, 0), Ok(("next", k[1])));
    // Between first_0 and H: `phase`.
    assert_eq!(pick(&r, One, 15, 20, 0), Err(PhaseRefusal::Phase));
    assert_eq!(pick(&r, One, 20, 20, 0), Err(PhaseRefusal::Phase));
    assert_eq!(pick(&r, One, 10, 20, 0), Err(PhaseRefusal::Phase));
    // Below first_0, phase 0 has no previous phase: `phase`, never `old_phase`.
    assert_eq!(pick(&r, One, 9, 20, 0), Err(PhaseRefusal::Phase));
}

#[test]
fn h8_key_update_commit_grace_and_violation() {
    use KeyPhaseBit::{One, Zero};
    let (mut r, k) = recv();
    // The first update needs no acknowledgement (m = 0).
    r.commit_next(counter(21), Time::from_micros(100)).unwrap();
    assert_eq!(r.phase(), 1);
    assert_eq!(r.first(), counter(21));
    assert_eq!(pick(&r, One, 22, 21, 100), Ok(("current", k[1])));
    // A differing bit below first_1 is the previous phase, inside the grace, not n + 2.
    assert_eq!(pick(&r, Zero, 20, 21, 100), Ok(("previous", k[0])));
    assert_eq!(pick(&r, Zero, 20, 21, 1099), Ok(("previous", k[0])));
    // Past the grace: `old_phase`, whether or not the sweep has run.
    assert_eq!(pick(&r, Zero, 20, 21, 1100), Err(PhaseRefusal::OldPhase));
    assert!(r.holds_previous());
    r.erase_expired(Time::from_micros(1099));
    assert!(r.holds_previous());
    r.erase_expired(Time::from_micros(1100));
    assert!(!r.holds_previous());
    assert_eq!(pick(&r, Zero, 20, 21, 100), Err(PhaseRefusal::OldPhase));
    // Above every committed counter: possible phase 2.
    assert_eq!(pick(&r, Zero, 22, 21, 100), Ok(("next", k[2])));
    // `key_update_violation`: no acknowledgement sent of a phase-1 packet.
    assert_eq!(
        r.commit_next(counter(22), Time::from_micros(100)),
        Err(KeyError::KeyUpdateViolation)
    );
    assert_eq!(r.phase(), 1, "a refused commit changes nothing");
    // An acknowledgement of only a phase-0 packet does not count.
    r.note_ack_sent(counter(20));
    assert_eq!(
        r.commit_next(counter(22), Time::from_micros(100)),
        Err(KeyError::KeyUpdateViolation)
    );
    // Control: after acknowledging a phase-1 packet the same packet is accepted.
    r.note_ack_sent(counter(21));
    r.commit_next(counter(22), Time::from_micros(100)).unwrap();
    assert_eq!(r.phase(), 2);
    assert_eq!(pick(&r, Zero, 23, 22, 100), Ok(("current", k[2])));
    // The window can commit a lower counter under the phase: first_m follows it down.
    r.commit_current(counter(30));
    assert_eq!(r.first(), counter(22));
}

#[test]
fn h8_first_m_is_the_lowest_committed() {
    use KeyPhaseBit::One;
    let (mut r, _) = recv();
    r.commit_current(counter(5));
    assert_eq!(r.first(), counter(5));
    // Now 7 sits inside the phase: a differing bit there is `phase`, not below first_0.
    assert_eq!(pick(&r, One, 7, 20, 0), Err(PhaseRefusal::Phase));
    r.note_ack_sent(counter(4));
    assert!(!r.ack_sent);
    r.note_ack_sent(counter(5));
    assert!(r.ack_sent);
}

#[test]
fn sender_and_receiver_agree_across_updates() {
    let s0 = Secret::from_bytes([7; 32]);
    let t = KeyUpdateThreshold::for_test(3, u64::MAX);
    let mut send = SendKeys::new(&s0, Time::ZERO, t).unwrap();
    let mut recv = RecvKeys::new(&s0, counter(0), 1_000_000).unwrap();
    let mut highest = 0u64;
    for c in 1..40u64 {
        let (bit, key) = send.for_seal(counter(c), Time::ZERO).unwrap();
        let sealed = *key.as_bytes();
        let choice = recv
            .select(bit, counter(c), counter(highest), Time::ZERO)
            .unwrap();
        match choice {
            KeyChoice::Current(k) => {
                assert_eq!(k.as_bytes(), &sealed, "counter {c}");
                recv.commit_current(counter(c));
            }
            KeyChoice::Next(k) => {
                assert_eq!(k.as_bytes(), &sealed, "counter {c}");
                recv.commit_next(counter(c), Time::ZERO).unwrap();
            }
            KeyChoice::Previous(_) => panic!("in-order packets never read as previous"),
        }
        highest = c;
        recv.note_ack_sent(counter(c));
        send.on_ack(counter(c));
    }
    assert!(send.phase() >= 5, "phases moved: {}", send.phase());
    assert_eq!(send.phase(), recv.phase());
}

#[test]
fn a_cid_is_not_a_secret_and_needs_no_wipe() {
    assert!(!core::mem::needs_drop::<Cid>());
}

#[test]
fn phase_refusal_codes_are_pinned() {
    let pin = |e: PhaseRefusal| match e {
        PhaseRefusal::OldPhase => 0x170B,
        PhaseRefusal::Phase => 0x170C,
    };
    for e in [PhaseRefusal::OldPhase, PhaseRefusal::Phase] {
        assert_eq!(e.code(), pin(e));
    }
    let as_error: &dyn core::error::Error = &PhaseRefusal::Phase;
    assert_eq!(
        std::format!("{as_error}"),
        "no phase fits this bit at this counter"
    );
}

/// Ambiguous, so a compile error, for a type that is `Copy`: counting on a copy would silently
/// disable the 2³⁶ close. `compile_fail` doctests don't run under nextest.
trait AmbiguousIfCopy<A> {
    const NOT_COPY: () = ();
}
impl<T> AmbiguousIfCopy<()> for T {}
impl<T: Copy> AmbiguousIfCopy<u8> for T {}
const _: () = <IntegrityCounter as AmbiguousIfCopy<_>>::NOT_COPY;

/// The entries stay boxed, so `retain` and growth move pointers and an erased key is wiped where it
/// lives. A `Vec<EpochEntry>` left expired keys in the slots `retain` freed (the review's scanning
/// allocator measured it).
#[test]
fn epoch_entries_stay_boxed() {
    let _: fn(&EpochKeys) -> &Vec<Box<EpochEntry>> = |s| &s.entries;
}

#[test]
fn end_early_only_lowers_and_ignores_an_erased_key() {
    let mut keys = EpochKeys::new(30_000);
    let k = Key::from_bytes([1; 32]);
    let skew = 30_000 + u64::from(TOKEN_SKEW_MS);
    keys.deliver(7, &k, UnixMs::from_millis(100_000)).unwrap();
    // Later than it is: no change.
    keys.end_early(7, UnixMs::from_millis(200_000)).unwrap();
    assert!(keys.is_live(7, UnixMs::from_millis(100_000 + skew)));
    assert!(!keys.is_live(7, UnixMs::from_millis(100_000 + skew + 1)));
    // Earlier: lowered, once and for all.
    keys.end_early(7, UnixMs::from_millis(50_000)).unwrap();
    assert!(keys.is_live(7, UnixMs::from_millis(50_000 + skew)));
    assert!(!keys.is_live(7, UnixMs::from_millis(50_000 + skew + 1)));
    keys.end_early(7, UnixMs::from_millis(60_000)).unwrap();
    assert!(!keys.is_live(7, UnixMs::from_millis(50_000 + skew + 1)));
    // An id it no longer holds: nothing to do, and nothing appears.
    keys.erase_expired(UnixMs::from_millis(50_000 + skew + 1));
    assert!(keys.is_empty());
    keys.end_early(7, UnixMs::from_millis(1)).unwrap();
    assert!(keys.is_empty());
    assert_eq!(
        keys.end_early(7, UnixMs::from_millis(u64::MAX)),
        Err(KeyError::TimeOverflow)
    );
}

fn zod<T: ZeroizeOnDrop + ?Sized>(_: &T) {}

/// Done (5), for the composites: every field of every key-holding struct is named, with no `..`, and
/// each secret one is asserted to wipe. A new field, or a `ManuallyDrop<Key>` that passes
/// `needs_drop`, does not compile. The marker is hand-written and proves nothing alone, so each leaf
/// is pinned to `Wiped`, whose drop `wipe_on_drop_per_new_key_type` observes on real storage: here
/// `Secret`, `EphemeralSecret` and `DhSecret`; `Key` in `wire::tests`; and the two v2 scratches in
/// their own modules. M1's `TokenScratch` keeps its own `Drop`, which no test observes after a drop.
#[test]
fn every_secret_field_wipes() {
    fn attempt(a: &AttemptSecrets) {
        let AttemptSecrets { c2s, s2c } = a;
        zod(c2s);
        zod(s2c);
    }
    fn send(s: &SendKeys) {
        let SendKeys {
            secret,
            key,
            phase: _,
            packets: _,
            phase_start: _,
            first: _,
            acked: _,
            threshold: _,
        } = s;
        zod(secret);
        zod(key);
    }
    fn recv(r: &RecvKeys) {
        let RecvKeys {
            current,
            previous,
            next_secret,
            next_key,
            phase: _,
            first: _,
            ack_sent: _,
            grace_micros: _,
        } = r;
        zod(current);
        if let Some((key, _)) = previous {
            zod(key);
        }
        zod(next_secret);
        zod(next_key);
    }
    fn epoch(s: &EpochKeys) {
        let EpochKeys {
            entries,
            max_ttl_ms: _,
        } = s;
        let boxed: &Vec<Box<EpochEntry>> = entries;
        for entry in boxed {
            let EpochEntry {
                key_id: _,
                key,
                live_until: _,
            } = &**entry;
            zod(key);
        }
    }
    fn cookie_period(p: &CookiePeriod) {
        let CookiePeriod {
            tag: _,
            key,
            started: _,
        } = p;
        zod(key);
    }
    fn cookie(c: &CookieKeys) {
        let CookieKeys { current, previous } = c;
        cookie_period(current);
        if let Some(p) = previous {
            cookie_period(p);
        }
    }
    fn blob_period(p: &BlobPeriod) {
        let BlobPeriod {
            tag: _,
            key,
            started: _,
            seals: _,
        } = p;
        zod(key);
    }
    fn blob(b: &BlobKeys) {
        let BlobKeys { current, previous } = b;
        blob_period(current);
        if let Some(p) = previous {
            blob_period(p);
        }
    }
    fn client_draw(d: &ClientDraw) {
        let ClientDraw {
            client_random: _,
            ephemeral,
        } = d;
        zod(ephemeral);
    }
    fn challenge_draw(d: &ChallengeDraw) {
        let ChallengeDraw {
            server_random: _,
            ephemeral,
            cid_random: _,
        } = d;
        zod(ephemeral);
    }
    fn secret_leaf(s: &Secret) -> &Wiped<[u8; SECRET_LEN]> {
        &s.0
    }
    fn ephemeral_leaf(s: &EphemeralSecret) -> &Wiped<[u8; SHARE_LEN]> {
        &s.0
    }
    fn dh_leaf(s: &DhSecret) -> &Wiped<[u8; SHARE_LEN]> {
        &s.0
    }
    let _: fn(&AttemptSecrets) = attempt;
    let _: fn(&SendKeys) = send;
    let _: fn(&RecvKeys) = recv;
    let _: fn(&EpochKeys) = epoch;
    let _: fn(&CookieKeys) = cookie;
    let _: fn(&BlobKeys) = blob;
    let _: fn(&ClientDraw) = client_draw;
    let _: fn(&ChallengeDraw) = challenge_draw;
    let _: fn(&Secret) -> &Wiped<[u8; SECRET_LEN]> = secret_leaf;
    let _: fn(&EphemeralSecret) -> &Wiped<[u8; SHARE_LEN]> = ephemeral_leaf;
    let _: fn(&DhSecret) -> &Wiped<[u8; SHARE_LEN]> = dh_leaf;
}

/// wire-v2.md R4's "wrap combined with a key-phase change", in the crate: both ends across 2¹⁶ with
/// the phase changing at exactly the wrap, through the real seal, reconstruction, window and open.
#[test]
fn a_counter_wrap_combined_with_a_key_phase_change() {
    use crate::replay::Window;
    use crate::wire::v2::{
        Cid, ShortKind, open_short_in_place, read_short_header, reconstruct, seal_short,
    };

    const WRAP: u64 = 1 << 16;
    let s0 = Secret::from_bytes([0x2A; 32]);
    let cid = Cid([7; 8]);
    let mut send = SendKeys::new(
        &s0,
        Time::ZERO,
        KeyUpdateThreshold::for_test(WRAP, u64::MAX),
    )
    .unwrap();
    for c in 0..WRAP - 2 {
        send.for_seal(counter(c), Time::ZERO).unwrap();
    }
    let seal = |send: &mut SendKeys, c: u64| {
        let (bit, key) = send.for_seal(counter(c), Time::ZERO).unwrap();
        let mut out = [0u8; 64];
        out[11..15].copy_from_slice(b"ping");
        let n = seal_short(ShortKind::Data, bit, cid, counter(c), key, &mut out, 4).unwrap();
        (bit, out[..n].to_vec())
    };
    let last_old = {
        let (bit, _) = seal(&mut send, WRAP - 2);
        assert_eq!(bit, KeyPhaseBit::Zero);
        seal(&mut send, WRAP - 1)
    };
    assert_eq!(
        last_old.0,
        KeyPhaseBit::Zero,
        "the old phase runs to 0xFFFF"
    );
    let first_new = seal(&mut send, WRAP);
    assert_eq!(
        first_new.0,
        KeyPhaseBit::One,
        "the phase changes at the wrap"
    );
    let second_new = seal(&mut send, WRAP + 1);
    assert_eq!(send.phase(), 1);

    let mut recv = RecvKeys::new(&s0, counter(0), 1_000).unwrap();
    let mut window = Window::new();
    assert!(window.commit(WRAP - 2));
    // Delivers one packet as P.7 does; `expected` names the key H.8 must choose.
    let mut deliver = |datagram: &[u8], bit, expected: &str| -> u64 {
        let h = read_short_header(datagram, Profile::Sealed).unwrap();
        let highest = counter(window.highest().unwrap());
        let c = reconstruct(h.counter_low(), highest).unwrap();
        assert!(window.check(c.get()));
        let mut d = datagram.to_vec();
        let (name, opened) = match recv.select(bit, c, highest, Time::ZERO).unwrap() {
            KeyChoice::Current(k) => ("current", open_short_in_place(&mut d, c, k)),
            KeyChoice::Previous(k) => ("previous", open_short_in_place(&mut d, c, k)),
            KeyChoice::Next(k) => ("next", open_short_in_place(&mut d, c, k)),
        };
        assert_eq!(name, expected);
        assert_eq!(&d[opened.unwrap()], b"ping");
        assert!(window.commit(c.get()));
        match name {
            "next" => recv.commit_next(c, Time::ZERO).unwrap(),
            "current" => recv.commit_current(c),
            _ => {}
        }
        c.get()
    };
    // The new phase's first packet arrives first, across the wrap; the old phase's last is reordered
    // behind it and still opens under the previous key, with its low bits read below the wrap.
    assert_eq!(deliver(&first_new.1, first_new.0, "next"), WRAP);
    assert_eq!(deliver(&second_new.1, second_new.0, "current"), WRAP + 1);
    assert_eq!(deliver(&last_old.1, last_old.0, "previous"), WRAP - 1);
    // Control: the first new-phase packet does not open at its low bits alone, or under the old key.
    let old_key = packet_key(&s0).unwrap();
    let new_key = packet_key(&next_secret(&s0).unwrap()).unwrap();
    let mut d = first_new.1.clone();
    assert!(open_short_in_place(&mut d, counter(0), &new_key).is_err());
    assert!(open_short_in_place(&mut d, counter(WRAP), &old_key).is_err());
    assert!(open_short_in_place(&mut d, counter(WRAP), &new_key).is_ok());
}
