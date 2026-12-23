//! C8v2's table, encoded in code (docs/m2/CONTRACTS.md C8v2 › Categories), and the grader of
//! `vectors/v2` over it. As C8's, it is graded against this table, never the generator's
//! manifest: each graded category's file exists, holds at least its `min_count` records, and
//! holds each lettered minimum case under its name, bare (`dc-d`) or numbered from 1 (`dc-a-1`,
//! `dc-a-2`), C8's case-name rule.
//!
//! Each letter is one item of the design list C8v2 cites for the category, in the list's order
//! (handshake.md §7; wire-v2.md §11 R4), fixed when the category is generated (decided, M2-WP21).
//! A category not yet generated is [`Minima::Pending`]: it is graded as missing, and a test
//! refuses a committed file for it, so no file can be added without its minima.

use std::collections::{BTreeMap, BTreeSet};

use crate::c8::{Class, Lettered};
use crate::grade::{GradeRecord, grade_letters};
use crate::{Finding, VectorError};

/// The protocolId of wire v2's tree.
pub const PROTOCOL_ID: u32 = 0x4d50_0002;

/// The tree's directory, from the repository root.
pub const DIR: &str = "vectors/v2";

/// C8v2's floor on every category's `min_count`.
pub const MIN_COUNT_FLOOR: u32 = 16;

/// A category's minimum cases.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Minima {
    /// Fixed: `prefix-a` through `prefix-last`, and the category's `min_count`.
    Lettered {
        /// The cases.
        letters: Lettered,
        /// The fewest records the file may hold: its generated count, at least the larger of
        /// [`MIN_COUNT_FLOOR`] and the letters.
        min_count: u32,
    },
    /// Not generated yet: the category is reported missing.
    Pending,
    /// Not graded while its gate holds (C8v2: `x25519` until M2-WP13's gated follow-up flips
    /// suite 1 on).
    Gated,
}

/// One row of C8v2's table.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Category {
    /// The category name; its file is `<name>.jsonl`.
    pub name: &'static str,
    /// Its class.
    pub class: Class,
    /// Its case prefix, without the hyphen; `None` where C8v2 names none.
    pub prefix: Option<&'static str>,
    /// Its minimum cases.
    pub minima: Minima,
}

impl Category {
    /// The category's file name.
    #[must_use]
    pub fn file_name(&self) -> String {
        format!("{}.jsonl", self.name)
    }
}

const fn fixed(name: &'static str, prefix: &'static str, last: char, min_count: u32) -> Category {
    Category {
        name,
        class: Class::W,
        prefix: Some(prefix),
        minima: Minima::Lettered {
            letters: Lettered { prefix, last },
            min_count,
        },
    }
}

/// Every C8v2 category, in the table's order.
///
/// The fixed minima, one letter per cited item:
/// - `keyschedule` (handshake.md §7's schedule bullet, H.4, H.8): a suite 2's zero DH; b the
///   profile byte (T9); c a non-zero DH and shares (suite 1's schedule, the DH given); d another
///   protocolId; e other address sets; f other requests (th); g the randoms swapped and another
///   `K_tok`. Each row's output is all of th, both secrets, each direction's key_0..key_3 and
///   secret_1..secret_3, and the Refuse key.
/// - `cookie` (handshake.md §7's cookie bullet, H.3): a IPv4 and b IPv6 and link-local sources;
///   c port boundaries; d each tag; e another protocolId; f the rejects (tag 0, an unspecified
///   source, port 0, trailing bytes).
/// - `token_v2` (handshake.md §7's token bullet; wire-v2.md R4's token bullet): a a plaintext
///   decoded; b suites 0 and 3 decoded (refused later, at H.7 step 12); c the decoder's rejects;
///   d sealed at the fixed length; e opened; f each AAD field flipped; g a ciphertext flipped.
/// - `blob` (handshake.md §7's blob bullet): a the layout decoded per source family; b its
///   rejects; c sealed; d opened; e an AAD field flipped; f the counter (the nonce) flipped; g
///   `issuedAt` at its raw u64 extremes.
/// - `connect_request_v2` (handshake.md §7's packet bullet, with C8v2's `HS_WT` cases): a a
///   sealed request; b a transport-secured one at 1148 bytes; c one byte short and d one over
///   (1199 and 1201 on UDP); e non-zero padding; f a cookie tag 0 with non-zero bytes; g another
///   protocolId (H.7 step 2); h the other profile's size.
/// - `cookie_reply`: a decoded at each tag; b tag 0; c trailing bytes; d truncation; e another
///   type byte.
/// - `challenge`: a decoded; b the maximum blob; c an over-maximum blob; d an empty one; e no
///   tag; f over `MAX_DATAGRAM`; g another type byte; h a non-canonical blob length; i a long
///   ciphertext, judged only after it opens.
/// - `challenge_response`: a decoded; b the maximum blob; c an over-maximum or empty blob; d
///   trailing bytes; e the counter at and past 2⁵³ (H.7 step 1); f no tag; g over
///   `MAX_DATAGRAM`.
/// - `refuse`: a decoded; b only a tag (its empty plaintext judged after it opens); c no tag;
///   d `MAX_DATAGRAM` and one over; e another type byte; f longer sealed tails.
/// - `refuse_plaintext` (handshake.md §7, review P): a each known reason without
///   `retryAfterMs`; b reason 3 with it; c reason 3 without it; d another known reason with it;
///   e a non-canonical `varU`; f trailing bytes after a known reason; g an unknown reason with a
///   tail.
/// - `addr_set` (H.2's decoder rejects): a and b one family each; c both; d a count of 0; e of
///   3; f another family; g a repeated family; h descending; i unequal ports; j port 0; k an
///   unspecified address; l an IPv4-mapped and m a link-local family 6; n family 7; o trailing
///   bytes; p truncation.
/// - `client_token_v2` (wire-v2.md R4's token bullet, P.12): a one entry; b four; c n = 0; d n =
///   5; e a bad suite; f overlapping address sets; g a duplicate `K_tok`; h another
///   protocolId; i trailing bytes; j truncation; k a malformed address set.
/// - `short_header` (R4's counter bullet, P.3): a and b Data in each phase; c Disconnect; d a
///   reserved byte 0, raw; e the sealed floor; f the transport-secured floor; g
///   `MAX_DATAGRAM`; h a 2¹⁶ wrap with a key-phase change.
/// - `counter_reconstruct` (R4's counter bullet, P.10): a and b the 2¹⁵ boundary on each side;
///   c a wrap forward and d back; e near 0; f `COUNTER_LIMIT`; g past 2⁵².
/// - `reliable_packet_v2` (R4's reliability-plaintext and path-frame bullets, P.5, P.7 steps
///   11–12): a each new kind; b ECN counts; c ack_delay; d an unknown extension skipped and
///   counted; e 256-byte extension bodies, known and unknown; f a known extension twice; g
///   ack_delay 12,501; h extensions and padding only, not ack-eliciting; i a path frame in a
///   1,199-byte datagram; j a path frame in the wrong direction; k a path frame on
///   transport-secured; l non-zero padding; m reserved kinds; n truncation, empty chunks,
///   non-canonical lengths and P.11's precedence; o the body ceiling. Its `out` is the parse or
///   `{"fatal": cause}`.
/// - `lockstep_state_v2` (P.8, P.13): a starts; b a resync; c the epoch at and past 2³¹; d a bad
///   reason; e slot = playerCount; f playerCount 0 and 33; g the timing fields' ranges; h
///   trailing bytes; i non-canonical varUs; j another type byte; k truncation.
/// - `lockstep_inputs_v2` (R4's lockstep-ticks bullet, P.8, P.13): a decoded with and without
///   confirmed and a hash; b 32 inputs; c the ticks at T − 2¹⁵ and T + 2¹⁵ − 1; d one beyond
///   each; e a 2¹⁶ wrap of the head; f a reconstruction below 0; g hasConfirmed 0; h the
///   canonical-only rejects. A row with `in.head` also gives the reconstructed ticks.
/// - `lockstep_confirm_v2` (P.8, P.13): a decoded rows; b nothing yet; c a row past head; d
///   trailing bytes; e another playerCount; f non-canonical or over-maximum fields; g
///   truncation; h another type byte; i one player; j each session size.
/// - `replication_welcome_v2` (P.8, P.13): a decoded; b no server tick; c maxWorldEntities 1
///   and 2²⁰; d 0 and 2²⁰ + 1; e the timing ranges; f trailing bytes; g truncation; h another
///   type byte; i non-canonical varUs.
/// - `replication_input_v2` (R4's view-run, `newestSeq` and viewless bullets, P.8): a a steady
///   run; b a stall's negative anchor; c two copies under acks 2 apart; d an early join; e two
///   non-zero deltas; f a set mask bit on a zero delta; g a 16-bit ack across a 2¹⁶ wrap; h an
///   ack below 0; i newestSeq across a wrap, reordered and below 0; j the anchor and a delta at
///   2²⁰ − 1 and 2²⁰; k k = 1, k = n and hasViewless with k = 0; l no ack; m the canonical-only
///   rejects. A row with `in.serverTick` also gives the reconstructed ack, newestSeq and views.
/// - `replication_snapshot_v2` (P.8, P.13; the header): a a full Snapshot; b deltas; c
///   lastProcessedSeq 0; d the tick at and past `MAX_INPUT_SEQ`; e a baseline not older than the
///   tick; f truncation; g another type; h non-canonical varUs; i a body left to apply.
/// - `replication_apply_v2` (P.8, P.13's body rejects; decode-and-apply over `in.base` under the
///   arena schema and `in.maxWorld`): a updates; b new entities; c despawns; d a zero delta; e
///   an empty update; f isNew on a held entity of the same type; g an id twice; h despawned and
///   updated; i an absent or repeated despawn; j the world cap at and over; k an unknown type or
///   entity; l a mask past the schema; m trailing bytes; n isNew on another type; o too many
///   despawns.
/// - `receiver_trace_v2` (C8's `rx-` cases under v2's header and G, the stale and extension
///   cases, R4's stateful items; C9v2 `0x27`'s layout): a pings and the ack state; b
///   deliveries; c the receive window G at each role; d stale cases; e a duplicate in the bits;
///   f acks only on the newest packet; g ack_unsent; h ECN applied; i ECN decreases (V5); j ECN
///   totals at and past the packets sent; k ack_delay; l an unknown extension; m S2's send limit;
///   n path frames by direction; o nothing after a FATAL; p maxMessage at and past; q counters
///   past 2¹⁶.
/// - `handshake_trace_v2` (handshake.md §7's M2-WP14 list and §6's traces marked WP14; C9v2
///   `0x28`'s layout): a a full handshake; b the stateless property; c cookie mode on and off,
///   and a failed MAC; d pacing and the cap; e T2's sizes; f T4; g T5's three replays, the blob
///   lifetime's edge (an expired token's entry retained at it) and the blob key's seal limit; h T6's echo; i T30; j T8's flips; k T13; l T14; m T23; n T24; o the other
///   Refuse reasons; p `refused_since` and `capacity`; q supersede; r T25b, and an entry past retention counts toward
///   no cap; s refused draws, which free no entry; t
///   token time; u the inactivity close.
/// - `key_phase_trace_v2` (handshake.md §7's key-update items and T19; C9v2 `0x29`'s layout): a an
///   update across the window boundary; b its restarted-counter control; c the integrity limit
///   across keys and its control; d `key_update_violation`, the m = 0 exemption and the control; e a
///   differing bit below `first_m` as the previous phase; f the grace; g old-phase packets
///   reordered; h phase 0's `phase`; i `first_m` lowering; j the sender's update and its wait; k the
///   time threshold; l replays, forgeries and reconstruction; m a Disconnect.
/// - `migration_trace_v2` (handshake.md T3's X5c traces and M2-WP14's Done (2) traces; C9v2
///   `0x2A`'s layout): a only an authenticated packet moves the path; b an older one does not; c
///   the 3x budget and the padded challenge; d validation; e path frame rules; f `path_budget`; g
///   the validation timeout and the recency bound; h a refused path-challenge draw; i a spoofed
///   empty packet.
/// - `lockstep_commit_v2` (X5g; M2-WP15's commit traces, replayed by `tests/lockstep_v2_traces.rs`):
///   a the commit rule; b the lead limit; c a leave; d a State after commits; e late inputs; f one
///   late beside one on time; g the Confirm heartbeat; h a lower ack; i past tick 2^16; j another
///   tick rate.
/// - `lockstep_resync_v2` (X5g; every divergence kind): a kind 1, a hash mismatch; b a matching
///   report; c kind 2, behind the history; d a slot past the first; e a stale epoch's report; f the
///   retry, the same State at its own tick; g a second resync; h a hash tick off the interval; i
///   both kinds in one session.
/// - `replication_apply_trace_v2` (X5g with M2-WP16; P.8, P.13): a deltas, a held tick, an
///   older tick and a missing baseline; b Snapshots before the Welcome; c another simId,
///   `incompatible`, and nothing read after the close; d a Welcome cap above the client's own
///   limit, and equal to it; e a second Welcome lowering the cap under a held world; f the world
///   cap reached, then exceeded; g a P.13 body reject ends the trace; h a tick 128 below the
///   newest is stale; i a world held until one congruent to it modulo 128; j a held tick's body is
///   unread; k a message of another type.
/// - `disconnect` (R4's Disconnect bullet, P.11): a each known reason; b an unknown reason with
///   a tail; c a malformed known reason; d an empty plaintext; e a role-impossible reason; f an
///   unknown sub-code; g codes 18 and 19.
pub const CATEGORIES: [Category; 31] = [
    fixed("keyschedule", "ks", 'g', 16),
    fixed("cookie", "ck", 'f', 18),
    fixed("token_v2", "tk2", 'g', 20),
    fixed("connect_request_v2", "cr2", 'h', 17),
    fixed("cookie_reply", "cy", 'e', 16),
    fixed("challenge", "ch", 'i', 16),
    fixed("challenge_response", "cs", 'g', 16),
    fixed("refuse", "rf", 'f', 16),
    fixed("refuse_plaintext", "rfp", 'g', 23),
    Category {
        name: "x25519",
        class: Class::W,
        prefix: Some("x"),
        minima: Minima::Gated,
    },
    fixed("blob", "bl", 'g', 19),
    fixed("addr_set", "as", 'p', 24),
    fixed("client_token_v2", "ct2", 'k', 17),
    fixed("short_header", "sh", 'h', 16),
    fixed("counter_reconstruct", "rc", 'g', 16),
    fixed("reliable_packet_v2", "rp2", 'o', 34),
    fixed("disconnect", "dc", 'g', 45),
    fixed("lockstep_state_v2", "ls2", 'k', 19),
    fixed("lockstep_inputs_v2", "li2", 'h', 17),
    fixed("lockstep_confirm_v2", "lc2", 'j', 16),
    fixed("replication_welcome_v2", "rw2", 'i', 16),
    fixed("replication_input_v2", "ri2", 'm', 22),
    fixed("replication_snapshot_v2", "rs2", 'i', 16),
    fixed("replication_apply_v2", "ra2", 'o', 20),
    Category {
        name: "receiver_trace_v2",
        class: Class::S,
        prefix: Some("rx2"),
        minima: Minima::Lettered {
            letters: Lettered {
                prefix: "rx2",
                last: 'q',
            },
            min_count: 32,
        },
    },
    Category {
        name: "handshake_trace_v2",
        class: Class::S,
        prefix: Some("hs2"),
        minima: Minima::Lettered {
            letters: Lettered {
                prefix: "hs2",
                last: 'u',
            },
            min_count: 71,
        },
    },
    Category {
        name: "key_phase_trace_v2",
        class: Class::S,
        prefix: Some("kp"),
        minima: Minima::Lettered {
            letters: Lettered {
                prefix: "kp",
                last: 'm',
            },
            min_count: 30,
        },
    },
    Category {
        name: "migration_trace_v2",
        class: Class::S,
        prefix: Some("mg"),
        minima: Minima::Lettered {
            letters: Lettered {
                prefix: "mg",
                last: 'i',
            },
            min_count: 16,
        },
    },
    Category {
        name: "lockstep_commit_v2",
        class: Class::S,
        prefix: Some("lcm2"),
        minima: Minima::Lettered {
            letters: Lettered {
                prefix: "lcm2",
                last: 'j',
            },
            min_count: 16,
        },
    },
    Category {
        name: "lockstep_resync_v2",
        class: Class::S,
        prefix: Some("lrs2"),
        minima: Minima::Lettered {
            letters: Lettered {
                prefix: "lrs2",
                last: 'i',
            },
            min_count: 17,
        },
    },
    Category {
        name: "replication_apply_trace_v2",
        class: Class::S,
        prefix: Some("rat2"),
        minima: Minima::Lettered {
            letters: Lettered {
                prefix: "rat2",
                last: 'k',
            },
            min_count: 17,
        },
    },
];

/// The C8v2 row for `name`.
#[must_use]
pub fn category(name: &str) -> Option<&'static Category> {
    CATEGORIES.iter().find(|c| c.name == name)
}

/// Grades `files`, keyed by category name; a category with no entry has no file. Returns
/// every finding, in table order; an empty result is a pass. A pending category is reported
/// missing whether or not a file exists; a gated one is not graded.
#[must_use]
pub fn grade(files: &BTreeMap<String, Vec<GradeRecord>>) -> Vec<Finding> {
    let mut out = Vec::new();
    for c in &CATEGORIES {
        let (letters, min_count) = match c.minima {
            Minima::Gated => continue,
            Minima::Pending => {
                out.push(Finding::new(
                    c.name,
                    "",
                    "",
                    VectorError::MissingCategoryFile,
                    format!(
                        "{DIR}/{} is not generated yet (its minima are pending)",
                        c.file_name()
                    ),
                ));
                continue;
            }
            Minima::Lettered { letters, min_count } => (letters, min_count),
        };
        let Some(records) = files.get(c.name) else {
            out.push(Finding::new(
                c.name,
                "",
                "",
                VectorError::MissingCategoryFile,
                format!("{DIR}/{} is absent", c.file_name()),
            ));
            continue;
        };
        // usize → u64 is lossless on every target Rust supports.
        if (records.len() as u64) < u64::from(min_count) {
            out.push(Finding::new(
                c.name,
                "",
                "",
                VectorError::BelowMinCount,
                format!("{} records, C8v2 min_count {min_count}", records.len()),
            ));
        }
        let mut seen = BTreeSet::new();
        for r in records {
            if !seen.insert(r.case.as_str()) {
                out.push(Finding::new(
                    c.name,
                    r.case.as_str(),
                    "case",
                    VectorError::DuplicateCase,
                    "case names are unique within a file (C8 Records)",
                ));
            }
        }
        grade_letters(c.name, &letters, &seen, &mut out);
    }
    out
}

#[cfg(test)]
#[allow(
    clippy::expect_used,
    reason = "test code: a failed expect is the failure"
)]
mod tests {
    use super::*;

    #[test]
    fn the_table_holds_c8v2s_rules() {
        let mut names = BTreeSet::new();
        for c in &CATEGORIES {
            assert!(names.insert(c.name), "{} twice", c.name);
            if let Minima::Lettered { letters, min_count } = c.minima {
                let n = u32::try_from(letters.names().len()).expect("a handful");
                assert!(min_count >= MIN_COUNT_FLOOR.max(n), "{}", c.name);
                assert_eq!(c.prefix, Some(letters.prefix), "{}", c.name);
            }
        }
        assert_eq!(category("x25519").map(|c| c.minima), Some(Minima::Gated));
    }
}
