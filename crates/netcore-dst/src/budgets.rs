//! The host-independent budgets (M2-WP11 A; `docs/m2/design/budgets.md`; SPEC §7 M2 item
//! 7): worst-state sizes, the state-transfer budget, the cost ceilings in work units, and
//! the per-client caps, computed from the real codecs and the models' configurations. Every
//! number here is bytes, a count or work units, so the record is machine-independent and
//! deterministic: [`record`] renders it, `tests/budgets.rs` compares it with
//! `docs/m2/baselines/budgets-v1.txt` in the normal suite, and `tools/ci/budgets.sh write`
//! rewrites it.
//!
//! **Work units** (the C14 meter's draft, CONTRACTS.md C14; budgets.md §3): one work unit
//! (wu) is one byte through a sequential pass (a codec's encode or decode, FNV-1a); an AEAD
//! seal or open is [`AEAD_WU_PER_DATAGRAM`] plus [`AEAD_WU_PER_4_BYTES`] per 4 bytes of the
//! datagram's real plaintext ([`aead_wu`]); a copy is one wu per [`COPY_BYTES_PER_WU`] bytes,
//! rounded up; a datagram is charged at least [`DATAGRAM_CHARGE_FLOOR`] bytes against its
//! bucket and its parse; a sim's step charges what the sim declares (the arena: the 24 bytes
//! of its RNG and coin and 20 per player). Their time value is part B's calibration (§9.1).

use netcore_proto::conn::v2::{shard_map_bytes, used_token_entry_bytes};
use std::num::NonZeroU32;

use netcore_base::codec::{Writer, var_u32_len};
use netcore_lockstep::server::ServerConfig as LockstepConfig;
use netcore_lockstep::server::v2::{
    Reservation, ServerConfigV2 as LockstepConfigV2, reservation as lockstep_reservation,
};
use netcore_lockstep::wire::{
    ConfirmBody, HashReport, MAX_CONFIRM_TICKS, MAX_INPUTS_PER_MESSAGE, MAX_STATE_BYTES, Reason,
    StateHeader, TickRate, encode_confirm, encode_inputs, encode_state,
};
use netcore_proto::ConnId;
use netcore_proto::reliable::{GUARANTEED_CHUNK, MAX_MESSAGE};
use netcore_replication::server::ServerConfig as ReplicationConfig;
use netcore_replication::server::v2::{ReplicationServerV2, ServerConfigV2};
use netcore_replication::wire::{Entity, SNAPSHOT_HEADER_MAX_LEN, encode_entity};
use netcore_sim::arena::{Arena, ArenaInput, Axis};
use netcore_sim::arena_replicated::{ArenaGame, ArenaOptions};
use netcore_sim::wire::arena::ArenaInputCodec;
use netcore_sim::{
    Authoritative, MAX_PLAYERS, PlayerCount, PlayerHandle, Simulation, Slot, StateCodec, Tick,
};

use crate::DstError;
use crate::ballast::{Ballast, arena_step_wu};

/// The per-client state-transfer budget, bytes per second, server → client (budgets.md §2):
/// the largest State (2²⁰ bytes) in 4 s.
pub const TRANSFER_BYTES_PER_S: u64 = 262_144;
/// The per-connection inbound budget's refill per tick of the session's rate, client →
/// server (budgets.md §4; review P4): twice an honest client's one datagram per tick charged
/// at [`DATAGRAM_CHARGE_FLOOR`], so the margin is 2× at every tick rate.
pub const INBOUND_BYTES_PER_TICK: u64 = 256;
/// The inbound budget's depth: two largest datagrams, so a padded path response and the
/// next padded path frame pass back to back (review P5).
pub const INBOUND_DEPTH_BYTES: u64 = 2_400;
/// The least a datagram is charged against its bucket and its parse, in bytes, so a flood of
/// tiny datagrams spends the bucket as fast as a flood of 128-byte ones.
pub const DATAGRAM_CHARGE_FLOOR: u64 = 128;
/// Work units an AEAD seal or open costs per datagram, whatever its length (budgets.md §3.1):
/// the key setup, the Poly1305 key block, the tag and the packet's own header work. With
/// [`AEAD_WU_PER_4_BYTES`] it is the least that keeps netcore's packet path at or under
/// [`AEAD_NS_PER_WU_MILLI`] at every length of `docs/m2/baselines/aead-cost-v1.csv`.
pub const AEAD_WU_PER_DATAGRAM: u64 = 505;
/// Work units an AEAD seal or open costs per 4 bytes of real plaintext, rounded up per
/// datagram (budgets.md §3.1).
pub const AEAD_WU_PER_4_BYTES: u64 = 5;
/// The class bound the AEAD rule holds to, in thousandths of a ns per work unit: FNV-1a's
/// fitted rate on the development PC (budgets.md §3.1).
pub const AEAD_NS_PER_WU_MILLI: u64 = 915;
/// What a sealed short-header datagram adds to its plaintext: an 11-byte header and a 16-byte
/// tag (wire-v2.md B.2).
pub const SEALED_OVERHEAD: u64 = 27;
/// The reliability header at the front of every v2 plaintext (wire-v2.md B.5).
pub const RELIABILITY_HEADER: u64 = 6;
/// An unreliable message's framing: its kind and a two-byte `varBytes` length (wire-v2.md
/// B.5), the width for a message of 128 to 16,383 bytes, which a Confirm or Snapshot at its
/// worst is.
pub const UNRELIABLE_FRAMING: u64 = 3;
/// A reliable chunk's framing at its widest: its kind, a five-byte `varU` id and a two-byte
/// `varBytes` length (wire-v2.md B.5), the width C6's guaranteed chunk is derived from.
pub const RELIABLE_FRAMING: u64 = 8;
/// An Inputs message's framing: its kind and a one-byte `varBytes` length (wire-v2.md B.5).
pub const INPUTS_FRAMING: u64 = 2;
/// The widest v1 Inputs message, measured by [`lockstep_messages`]; a test pins the two together.
pub const WIDEST_INPUTS_MSG: u64 = 59;
/// The feedback extensions at their maximum width (wire-v2.md §8.1): ack_delay 4 B and ECN
/// counts 17 B. Each is capped at one packet per 100 ms (S11), so a client's tick carries each
/// at most once, and a path that remarks Not-ECT packets sends ECN counts to an honest client.
pub const FEEDBACK_EXTENSIONS: u64 = 21;
/// Bytes per work unit for a copy (budgets.md §3).
pub const COPY_BYTES_PER_WU: u64 = 16;
/// Commits per session per loop iteration while catching up (budgets.md §3.3).
pub const CATCH_UP_COMMITS_PER_ITERATION: u64 = 4;
/// States a lockstep session queues per tick at most (budgets.md §3.3): each costs two
/// copies of the State in the tick it is queued, so a session start or a resync storm
/// spreads them one per tick.
pub const STATES_QUEUED_PER_TICK: u64 = 1;
/// What v2 adds to a State's worst header (wire-v2.md §7.2): a `varU` epoch below 2³¹
/// (5 bytes) and the 32-byte `simId`.
pub const V2_STATE_GROWTH: u64 = 37;
/// The v2 plaintext ceiling on UDP (wire-v2.md B.2), the most one datagram seals or opens.
pub const PLAINTEXT_CEILING: u64 = 1_173;
/// The reference sessions' tick rate (PLAN §2.1).
pub const TICK_RATE_HZ: u32 = 60;
/// Replication's snapshot period in ticks (PLAN §2.1).
pub const SNAPSHOT_EVERY_TICKS: u32 = 2;
/// Replication's per-snapshot byte budget (PLAN §2.1).
pub const SNAPSHOT_BUDGET_BYTES: u32 = 1_100;
/// K6's first ballast size: a declared state of at most 64 KiB.
pub const BALLAST_SMALL_BYTES: usize = 64 << 10;
/// The arena_replicated avatar's apply_input charge: its four fields read and written.
pub const AVATAR_INPUT_WU: u64 = 16;
/// The arena_replicated step's charge per moving pickup: its two fields written.
pub const PICKUP_STEP_WU: u64 = 8;

fn ck(v: Option<u64>) -> Result<u64, DstError> {
    v.ok_or(DstError::BudgetArithmetic)
}

fn add(a: u64, b: u64) -> Result<u64, DstError> {
    ck(a.checked_add(b))
}

fn mul(a: u64, b: u64) -> Result<u64, DstError> {
    ck(a.checked_mul(b))
}

fn div_ceil(a: u64, b: u64) -> Result<u64, DstError> {
    if b == 0 {
        return Err(DstError::BudgetArithmetic);
    }
    Ok(a.div_ceil(b))
}

fn len64(n: usize) -> Result<u64, DstError> {
    u64::try_from(n).map_err(|_| DstError::BudgetArithmetic)
}

/// A copy's charge.
fn copy_wu(bytes: u64) -> Result<u64, DstError> {
    div_ceil(bytes, COPY_BYTES_PER_WU)
}

/// Milliseconds, to a tenth, for `bytes` at `per_s` bytes per second, rounded up.
fn ms_tenths(bytes: u64, per_s: u64) -> Result<String, DstError> {
    let t = div_ceil(mul(bytes, 10_000)?, per_s)?;
    Ok(format!("{}.{} ms", t / 10, t % 10))
}

/// Groups of three digits, for the record's readers.
fn n(v: u64) -> String {
    let s = v.to_string();
    let mut out = String::new();
    for (i, c) in s.chars().enumerate() {
        if i > 0 && (s.len() - i).is_multiple_of(3) {
            out.push(',');
        }
        out.push(c);
    }
    out
}

/// Two inputs every field of which differs, so consecutive rows and run items always
/// change: the widest runs and rows.
const WIDE: [ArenaInput; 2] = [
    ArenaInput {
        dx: Axis::Pos,
        dy: Axis::Pos,
        boost: true,
    },
    ArenaInput {
        dx: Axis::Neg,
        dy: Axis::Neg,
        boost: false,
    },
];

/// A lockstep sim's sizes at its worst state.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LockstepSizes {
    /// The declared `StateCodec::max_len()`.
    pub state_max_len: u64,
    /// The widest state's encoding, measured.
    pub state_widest: u64,
    /// The State message carrying it under v1's grammar, at the widest header any session
    /// can produce, measured through `encode_state`.
    pub state_msg_v1: u64,
    /// The same under v2: v1's plus [`V2_STATE_GROWTH`].
    pub state_msg_v2: u64,
}

/// Measures `state` as the State message's `state` field at the widest header: a resync,
/// slot 31 of 32, 1000 Hz, a hash interval and tick at their widest `varU`, and a row of
/// 32 inputs.
///
/// # Errors
/// [`DstError::BudgetArithmetic`] when the message cannot be encoded (it exceeds the
/// State field or the buffer).
pub fn lockstep_sizes<S>(sim: &S, state: &S::State) -> Result<LockstepSizes, DstError>
where
    S: Simulation<Input = ArenaInput>,
{
    let codec = sim.state_codec();
    let max_len = codec.max_len();
    let mut sbuf = vec![0_u8; max_len];
    let mut w = Writer::new(&mut sbuf);
    codec
        .encode(state, &mut w)
        .map_err(|_| DstError::BudgetArithmetic)?;
    let state_bytes = w.written().map_err(|_| DstError::BudgetArithmetic)?;
    let header = StateHeader {
        reason: Reason::Resync,
        slot: Slot::new(MAX_PLAYERS - 1).map_err(|_| DstError::BudgetArithmetic)?,
        player_count: PlayerCount::new(MAX_PLAYERS).map_err(|_| DstError::BudgetArithmetic)?,
        tick_rate: TickRate::new(1000).ok_or(DstError::BudgetArithmetic)?,
        hash_interval: NonZeroU32::MAX,
        tick: Some(Tick::MAX),
    };
    let row: Vec<ArenaInput> = (0..usize::from(MAX_PLAYERS)).map(|i| WIDE[i % 2]).collect();
    // Room for the state and any header: the measurement may exceed C6's maximum (the K6
    // search walks down to the largest that fits).
    let mut mbuf = vec![
        0_u8;
        max_len
            .checked_add(4096)
            .ok_or(DstError::BudgetArithmetic)?
    ];
    let mut w = Writer::new(&mut mbuf);
    encode_state(&ArenaInputCodec, &mut w, &header, &row, state_bytes)
        .map_err(|_| DstError::BudgetArithmetic)?;
    let v1 = len64(w.len())?;
    Ok(LockstepSizes {
        state_max_len: len64(max_len)?,
        state_widest: len64(state_bytes.len())?,
        state_msg_v1: v1,
        state_msg_v2: add(v1, V2_STATE_GROWTH)?,
    })
}

/// The widest v1 Inputs (32 changing inputs, the widest ticks and a hash report), and the
/// widest Confirm a 1100-byte budget allows (32 players, every row changed, then unchanged
/// rows filling what a changed row cannot), with its count of changed rows: measured through
/// the encoders.
///
/// # Errors
/// [`DstError::BudgetArithmetic`] when an encoder refuses.
pub fn lockstep_messages() -> Result<(u64, u64, u64), DstError> {
    let run: Vec<ArenaInput> = (0..MAX_INPUTS_PER_MESSAGE as usize)
        .map(|i| WIDE[i % 2])
        .collect();
    let mut buf = vec![0_u8; 4096];
    let mut w = Writer::new(&mut buf);
    encode_inputs(
        &ArenaInputCodec,
        &mut w,
        Some(Tick::MAX),
        u32::MAX,
        &run,
        Some(HashReport {
            tick: u32::MAX,
            hash: u32::MAX,
        }),
    )
    .map_err(|_| DstError::BudgetArithmetic)?;
    let inputs = len64(w.len())?;

    let config = LockstepConfig::new(
        PlayerCount::new(MAX_PLAYERS).map_err(|_| DstError::BudgetArithmetic)?,
        TickRate::new(TICK_RATE_HZ).ok_or(DstError::BudgetArithmetic)?,
        1,
    );
    let rows_budget = config
        .confirm_budget_bytes()
        .checked_sub(24)
        .ok_or(DstError::BudgetArithmetic)?;
    let mut body_buf =
        vec![0_u8; usize::try_from(rows_budget).map_err(|_| DstError::BudgetArithmetic)?];
    let mut body = ConfirmBody::new(&mut body_buf);
    let rows: [Vec<ArenaInput>; 2] = [
        vec![WIDE[0]; usize::from(MAX_PLAYERS)],
        vec![WIDE[1]; usize::from(MAX_PLAYERS)],
    ];
    let mut prev: Option<&[ArenaInput]> = None;
    for k in 0..MAX_CONFIRM_TICKS as usize {
        let row = &rows[k % 2];
        if !body
            .push_row(&ArenaInputCodec, row, prev)
            .map_err(|_| DstError::BudgetArithmetic)?
        {
            break;
        }
        prev = Some(row);
    }
    let changed_rows = u64::from(body.count());
    while let Some(row) = prev {
        if body.count() >= MAX_CONFIRM_TICKS
            || !body
                .push_row(&ArenaInputCodec, row, Some(row))
                .map_err(|_| DstError::BudgetArithmetic)?
        {
            break;
        }
    }
    let mut w = Writer::new(&mut buf);
    encode_confirm(&mut w, Some(Tick::MAX), Some(Tick::MAX), u32::MAX, &body)
        .map_err(|_| DstError::BudgetArithmetic)?;
    Ok((inputs, len64(w.len())?, changed_rows))
}

/// A replication session's world at its reference size, measured through the snapshot
/// encoder.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WorldSizes {
    /// Entities in the world.
    pub entities: u64,
    /// Their fields' bytes in memory (4 per field).
    pub field_bytes: u64,
    /// Every entity encoded as new (a client with no baseline): the full world's updates.
    pub full_world: u64,
    /// The largest one entity's new encoding.
    pub largest_entity: u64,
}

/// `players` avatars and `entities − players` moving pickups.
///
/// # Errors
/// [`DstError::InvalidSession`] for fewer entities than players or a game that refuses
/// them; [`DstError::BudgetArithmetic`] when an encode fails.
pub fn world_sizes(players: u32, entities: u32) -> Result<(ArenaGame, WorldSizes), DstError> {
    let pickups = entities
        .checked_sub(players)
        .ok_or(DstError::InvalidSession)?;
    let mut game = ArenaGame::new(ArenaOptions {
        pickups,
        moving_pickups: true,
        interest_radius_mm: None,
    })
    .map_err(|_| DstError::InvalidSession)?;
    for h in 1..=players {
        game.on_join(PlayerHandle::new(h))
            .map_err(|_| DstError::InvalidSession)?;
    }
    let mut buf = vec![0_u8; 256];
    let (mut count, mut field_bytes, mut full, mut largest) = (0_u64, 0_u64, 0_u64, 0_u64);
    for (id, e) in game.entities() {
        let entity = Entity::new(e.kind, e.fields).map_err(|_| DstError::InvalidSession)?;
        let mut w = Writer::new(&mut buf);
        encode_entity(&mut w, id, None, &entity).map_err(|_| DstError::BudgetArithmetic)?;
        let len = len64(w.len())?;
        count = add(count, 1)?;
        field_bytes = add(field_bytes, mul(len64(e.fields.len())?, 4)?)?;
        full = add(full, len)?;
        largest = largest.max(len);
    }
    Ok((
        game,
        WorldSizes {
            entities: count,
            field_bytes,
            full_world: full,
            largest_entity: largest,
        },
    ))
}

/// The inbound budget's rate at `tick_rate` Hz, bytes per second.
///
/// # Errors
/// [`DstError::BudgetArithmetic`] on overflow.
pub fn inbound_bytes_per_s(tick_rate: u32) -> Result<u64, DstError> {
    mul(INBOUND_BYTES_PER_TICK, u64::from(tick_rate))
}

/// An AEAD charge: per datagram, and per 4 bytes of real plaintext, rounded up per datagram.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AeadRule {
    /// Work units per datagram.
    pub per_datagram: u64,
    /// Work units per 4 bytes of plaintext.
    pub per_4_bytes: u64,
}

/// The rule the budgets use (budgets.md §3.1).
pub const AEAD_RULE: AeadRule = AeadRule {
    per_datagram: AEAD_WU_PER_DATAGRAM,
    per_4_bytes: AEAD_WU_PER_4_BYTES,
};

impl AeadRule {
    /// One datagram sealed or opened, by the length of its real plaintext.
    ///
    /// # Errors
    /// [`DstError::BudgetArithmetic`] on overflow.
    pub fn wu(self, plaintext: u64) -> Result<u64, DstError> {
        add(
            self.per_datagram,
            div_ceil(mul(plaintext, self.per_4_bytes)?, 4)?,
        )
    }
}

/// One datagram sealed or opened under [`AEAD_RULE`].
///
/// # Errors
/// [`DstError::BudgetArithmetic`] on overflow.
pub fn aead_wu(plaintext: u64) -> Result<u64, DstError> {
    AEAD_RULE.wu(plaintext)
}

/// One length of the AEAD cost record, in tenths of a ns: `docs/m2/baselines/aead-cost-v1.csv`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AeadCostRow {
    /// The plaintext length.
    pub len: u64,
    /// `seal_packet`'s median of rounds.
    pub seal_tenths_ns: u64,
    /// `open_packet_in_place`'s median of rounds.
    pub open_tenths_ns: u64,
}

/// The AEAD cost record: the crate versions it measured, and its rows.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AeadCostRecord {
    /// `(crate, version)` from the `# crates:` line.
    pub crates: Vec<(String, String)>,
    /// One row per measured length, ascending.
    pub rows: Vec<AeadCostRow>,
}

/// Parses the record: `#` comment lines, a `# crates: name=version ...` line, a `len,seal,open`
/// header and integer rows in ascending length.
///
/// # Errors
/// [`DstError::AeadCostRecord`] for anything else.
pub fn parse_aead_cost(text: &str) -> Result<AeadCostRecord, DstError> {
    let bad = || DstError::AeadCostRecord;
    let mut crates = Vec::new();
    let mut rows: Vec<AeadCostRow> = Vec::new();
    let mut header = false;
    for line in text.lines() {
        if let Some(list) = line.strip_prefix("# crates:") {
            for item in list.split_whitespace() {
                let (name, version) = item.split_once('=').ok_or_else(bad)?;
                crates.push((name.to_owned(), version.to_owned()));
            }
        } else if line.starts_with('#') {
        } else if line == "len,seal_tenths_ns,open_tenths_ns" {
            header = true;
        } else {
            let mut it = line.split(',').map(str::parse::<u64>);
            let (Some(Ok(len)), Some(Ok(seal)), Some(Ok(open)), None) =
                (it.next(), it.next(), it.next(), it.next())
            else {
                return Err(bad());
            };
            if !header || rows.last().is_some_and(|r| r.len >= len) {
                return Err(bad());
            }
            rows.push(AeadCostRow {
                len,
                seal_tenths_ns: seal,
                open_tenths_ns: open,
            });
        }
    }
    if crates.is_empty() || rows.is_empty() {
        return Err(bad());
    }
    Ok(AeadCostRecord { crates, rows })
}

/// The least per-datagram term that holds `rows` at or under [`AEAD_NS_PER_WU_MILLI`] at the
/// given per-byte term, and the row that binds it.
///
/// # Errors
/// [`DstError::AeadCostRecord`] for no rows; [`DstError::BudgetArithmetic`] on overflow.
pub fn least_per_datagram(
    rows: &[AeadCostRow],
    per_4_bytes: u64,
) -> Result<(u64, AeadCostRow), DstError> {
    let mut best: Option<(u64, AeadCostRow)> = None;
    for row in rows {
        // (F + bytes) × 0.915 ≥ t, in integers: t in tenths, the rate in thousandths.
        let tenths = row.seal_tenths_ns.max(row.open_tenths_ns);
        let total = div_ceil(mul(tenths, 100)?, AEAD_NS_PER_WU_MILLI)?;
        let bytes = div_ceil(mul(row.len, per_4_bytes)?, 4)?;
        // A row the per-byte term already covers asks nothing of the per-datagram term.
        let need = total.saturating_sub(bytes);
        if best.is_none_or(|(f, _)| need > f) {
            best = Some((need, *row));
        }
    }
    best.ok_or(DstError::AeadCostRecord)
}

/// The inbound charge when `charged` bytes of a client's bucket are spent in one tick: its
/// worst datagrams opened (AEAD) and parsed (reliability and model decode, one pass). The
/// per-datagram term outweighs the bytes it costs in overhead, so the worst is the most
/// datagrams the floor allows, all at the floor's plaintext and the last taking the remainder.
fn inbound_wu(rule: AeadRule, charged: u64) -> Result<u64, DstError> {
    let datagrams = charged / DATAGRAM_CHARGE_FLOOR;
    let others = ck(datagrams.checked_sub(1))?;
    let floor_plaintext = ck(DATAGRAM_CHARGE_FLOOR.checked_sub(SEALED_OVERHEAD))?;
    let last = ck(charged
        .checked_sub(mul(others, DATAGRAM_CHARGE_FLOOR)?)
        .and_then(|rest| rest.checked_sub(SEALED_OVERHEAD)))?;
    add(
        charged,
        add(mul(others, rule.wu(floor_plaintext)?)?, rule.wu(last)?)?,
    )
}

/// One client's inbound in a tick with its bucket's depth spent (the all-burst tick).
fn inbound_wu_burst(rule: AeadRule) -> Result<u64, DstError> {
    inbound_wu(rule, add(INBOUND_DEPTH_BYTES, INBOUND_BYTES_PER_TICK)?)
}

/// One client's inbound in a tick with only its refill spent (the on-time tick).
fn inbound_wu_no_burst(rule: AeadRule) -> Result<u64, DstError> {
    inbound_wu(rule, INBOUND_BYTES_PER_TICK)
}

/// One datagram of the widest honest Inputs, parsed at the bucket's floor and opened.
fn honest_input_wu(rule: AeadRule) -> Result<u64, DstError> {
    add(
        DATAGRAM_CHARGE_FLOOR,
        rule.wu(add(
            RELIABILITY_HEADER,
            add(INPUTS_FRAMING, WIDEST_INPUTS_MSG)?,
        )?)?,
    )
}

/// S12's padded path challenge, the one frame a server sends a client outside its Confirm and
/// transfer: a sealed datagram at the ceiling.
fn challenge_wu(rule: AeadRule) -> Result<u64, DstError> {
    rule.wu(PLAINTEXT_CEILING)
}

/// The plaintext of the datagram carrying an unreliable message at its worst: the reliability
/// header, this tick's feedback extensions and the framed message.
fn unreliable_plaintext(message: u64) -> Result<u64, DstError> {
    add(
        add(RELIABILITY_HEADER, FEEDBACK_EXTENSIONS)?,
        add(UNRELIABLE_FRAMING, message)?,
    )
}

/// The transfer sender's bound (budgets.md §3.3): it fragments a State at the guaranteed chunk,
/// so every fragment is a full chunk but the final one, and one State is in flight, so a tick's
/// `transfer` bytes take at most this many datagrams. A retransmission resends a fragment at its
/// own size. An M2-WP14 sender that fragments smaller breaks the closing budget.
///
/// # Errors
/// [`DstError::BudgetArithmetic`] on overflow.
pub fn transfer_datagrams_per_tick(transfer: u64) -> Result<u64, DstError> {
    div_ceil(transfer, len64(GUARANTEED_CHUNK)?)
}

/// The AEAD work of sending `transfer` bytes of one State in a tick, under the sender's bound:
/// full guaranteed chunks, then the remainder, each in its own datagram at the widest framing.
fn transfer_seal_wu(rule: AeadRule, transfer: u64) -> Result<u64, DstError> {
    let chunk = len64(GUARANTEED_CHUNK)?;
    let framing = add(RELIABILITY_HEADER, RELIABLE_FRAMING)?;
    let full = ck(transfer_datagrams_per_tick(transfer)?.checked_sub(1))?;
    let last = ck(transfer.checked_sub(mul(full, chunk)?))?;
    add(
        mul(full, rule.wu(add(framing, chunk)?)?)?,
        rule.wu(add(framing, last)?)?,
    )
}

/// The state-transfer bytes one tick may send.
fn transfer_bytes_per_tick() -> Result<u64, DstError> {
    div_ceil(TRANSFER_BYTES_PER_S, u64::from(TICK_RATE_HZ))
}

/// A lockstep session's worst-state work, per tick, in work units (budgets.md §3.2–§3.3).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LockstepWork {
    /// The session ceiling: the sim's declared worst-case step (SPEC §4.7), per commit.
    pub step: u64,
    /// Session overhead: a hash tick's serialize and FNV-1a over the declared state, whole.
    pub hash_tick: u64,
    /// One catch-up iteration at its cap: that many commits, each under the ceiling, and the
    /// hash tick among them.
    pub catch_up_iteration: u64,
    /// One client's inbound at its bucket's cap, its depth spent (§4): opened and parsed. The
    /// bucket enforces it, so it is outside the closing meter (review P6).
    pub inbound: u64,
    /// One client's inbound with only its refill spent.
    pub inbound_no_burst: u64,
    /// One client's steady outbound per tick: a Confirm encoded and sealed, and a tick's share
    /// of the state-transfer budget sealed, retransmissions included (review P7).
    pub client_out: u64,
    /// One client's extra in the tick its State is queued: copying the cached serialization
    /// into the message and the message into the reliable queue.
    pub client_state_queued: u64,
    /// One padded path challenge sealed (S12), which a rebinding client can cost in any tick.
    pub challenge: u64,
    /// The per-client closing budget: `client_out + client_state_queued + challenge` (review
    /// P2, P6), so an honest client is never closed at its own rebind and resync.
    pub client_budget: u64,
    /// The session's worst tick, all-burst: a catch-up iteration, every client at its inbound
    /// cap with its depth spent, at its steady outbound and costing a challenge, and
    /// [`STATES_QUEUED_PER_TICK`] States queued (review C1). Bounded in work units (SPEC §5).
    pub worst_tick: u64,
    /// The tick SPEC §5's time row binds (maintainer ruling, 2026-11-01): on time, so one commit
    /// and the hash tick; no client spending beyond its refill; steady outbound; one State
    /// queued. Admission reserves it too (SPEC §4.7).
    pub on_time_tick: u64,
    /// A late tick with every client honest: a catch-up iteration, and each client's backlog
    /// of one widest Inputs per commit, outbound as on time. Bounded in work units only.
    pub honest_catch_up_tick: u64,
    /// A late tick with every client hostile: a catch-up iteration, and each client's backlog
    /// of refills all spent at the floor, outbound as on time. Bounded in work units only.
    pub hostile_catch_up_tick: u64,
}

impl LockstepWork {
    /// The on-time tick with `bursting` clients spending their depth. Bounded in work units only.
    ///
    /// # Errors
    /// [`DstError::BudgetArithmetic`] on overflow.
    pub fn partial_burst_tick(&self, bursting: u64) -> Result<u64, DstError> {
        add(
            self.on_time_tick,
            mul(
                bursting,
                ck(self.inbound.checked_sub(self.inbound_no_burst))?,
            )?,
        )
    }

    /// The on-time tick with `clients` clients costing a path challenge. Bounded in work units
    /// only (maintainer ruling, 2026-11-01).
    ///
    /// # Errors
    /// [`DstError::BudgetArithmetic`] on overflow.
    pub fn challenge_tick(&self, clients: u64) -> Result<u64, DstError> {
        add(self.on_time_tick, mul(clients, self.challenge)?)
    }
}

/// The lockstep worst-state work for `players` at `sizes` and a declared step of `step`.
///
/// # Errors
/// [`DstError::BudgetArithmetic`] on overflow.
pub fn lockstep_work(
    players: u64,
    step: u64,
    sizes: &LockstepSizes,
    confirm_msg: u64,
) -> Result<LockstepWork, DstError> {
    lockstep_work_under(AEAD_RULE, players, step, sizes, confirm_msg)
}

/// [`lockstep_work`] under another AEAD rule, for the rule's derivation.
///
/// # Errors
/// [`DstError::BudgetArithmetic`] on overflow.
pub fn lockstep_work_under(
    rule: AeadRule,
    players: u64,
    step: u64,
    sizes: &LockstepSizes,
    confirm_msg: u64,
) -> Result<LockstepWork, DstError> {
    let hash_tick = mul(sizes.state_max_len, 2)?;
    let catch_up_iteration = add(mul(step, CATCH_UP_COMMITS_PER_ITERATION)?, hash_tick)?;
    let transfer = transfer_bytes_per_tick()?.min(sizes.state_msg_v2);
    let inbound = inbound_wu_burst(rule)?;
    let inbound_no_burst = inbound_wu_no_burst(rule)?;
    let client_out = add(
        add(confirm_msg, rule.wu(unreliable_plaintext(confirm_msg)?)?)?,
        transfer_seal_wu(rule, transfer)?,
    )?;
    let client_state_queued = mul(copy_wu(sizes.state_msg_v2)?, 2)?;
    let challenge = challenge_wu(rule)?;
    let client_budget = add(add(client_out, client_state_queued)?, challenge)?;
    let tick_with = |session: u64, per_client: u64| {
        add(
            add(session, mul(players, per_client)?)?,
            mul(STATES_QUEUED_PER_TICK, client_state_queued)?,
        )
    };
    let backlog = mul(INBOUND_BYTES_PER_TICK, CATCH_UP_COMMITS_PER_ITERATION)?;
    Ok(LockstepWork {
        step,
        hash_tick,
        catch_up_iteration,
        inbound,
        inbound_no_burst,
        client_out,
        client_state_queued,
        challenge,
        client_budget,
        worst_tick: tick_with(
            catch_up_iteration,
            add(add(inbound, client_out)?, challenge)?,
        )?,
        on_time_tick: tick_with(add(step, hash_tick)?, add(inbound_no_burst, client_out)?)?,
        honest_catch_up_tick: tick_with(
            catch_up_iteration,
            add(
                mul(CATCH_UP_COMMITS_PER_ITERATION, honest_input_wu(rule)?)?,
                client_out,
            )?,
        )?,
        hostile_catch_up_tick: tick_with(
            catch_up_iteration,
            add(inbound_wu(rule, backlog)?, client_out)?,
        )?,
    })
}

/// A replication session's worst-state work, per snapshot tick, in work units.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ReplicationWork {
    /// The session ceiling: `Authoritative::step`'s declared worst (moving pickups).
    pub step: u64,
    /// Session overhead: the world kept for baselines, one copy per snapshot tick.
    pub world_record: u64,
    /// One client's inbound at its bucket's cap, outside the closing meter.
    pub inbound: u64,
    /// The per-client closing budget per snapshot tick: one input applied, every entity's
    /// priority and diff (the world and its baseline read once each), the Snapshot encoded at
    /// its worst and sealed, and one padded path challenge sealed (S12; review P6).
    pub client_budget: u64,
    /// The session's worst snapshot tick, all-burst.
    pub worst_tick: u64,
    /// The snapshot tick with no client spending beyond its refill and no challenge, which
    /// admission reserves (SPEC §4.7; maintainer ruling, 2026-11-01).
    pub on_time_tick: u64,
}

/// The replication worst-state work.
///
/// # Errors
/// [`DstError::BudgetArithmetic`] on overflow.
pub fn replication_work(
    players: u64,
    pickups: u64,
    world: &WorldSizes,
    snapshot_msg: u64,
) -> Result<ReplicationWork, DstError> {
    let step = mul(pickups, PICKUP_STEP_WU)?;
    let world_record = copy_wu(world.field_bytes)?;
    let inbound = inbound_wu_burst(AEAD_RULE)?;
    let client_out = add(
        AVATAR_INPUT_WU,
        add(
            mul(world.field_bytes, 2)?,
            add(snapshot_msg, aead_wu(unreliable_plaintext(snapshot_msg)?)?)?,
        )?,
    )?;
    let client_budget = add(client_out, challenge_wu(AEAD_RULE)?)?;
    let session = add(step, world_record)?;
    Ok(ReplicationWork {
        step,
        world_record,
        inbound,
        client_budget,
        worst_tick: add(session, mul(players, add(inbound, client_budget)?)?)?,
        on_time_tick: add(
            session,
            mul(players, add(inbound_wu_no_burst(AEAD_RULE)?, client_out)?)?,
        )?,
    })
}

/// resilience.md §2.4's development default shard memory budget.
pub const SHARD_MEMORY_BYTES: u64 = 512 << 20;

/// A session of `sim` at L32's rates (PLAN §2.1), under C15v2's configuration. A sim above the
/// whole-state limit folds within L32's 30-tick hash interval: the slice that takes, whatever the
/// host's share turns out to be (ballast-k6's refusal at the development share is §3.4's).
///
/// # Errors
/// [`DstError::BudgetArithmetic`] for a sim the configuration refuses.
pub fn l32_config_v2<S: Simulation>(sim: &S, players: u8) -> Result<LockstepConfigV2, DstError> {
    config_v2_with_history(sim, players, 1_024)
}

/// [`l32_config_v2`] with another input history, which the reservation pin needs: at L32's 1,024 ticks a
/// sliced session cannot hold two distinct generations per slot, because the oldest bases age out.
///
/// # Errors
/// [`DstError::BudgetArithmetic`] for a sim or history the configuration refuses.
pub fn config_v2_with_history<S: Simulation>(
    sim: &S,
    players: u8,
    history: u32,
) -> Result<LockstepConfigV2, DstError> {
    let bad = DstError::BudgetArithmetic;
    let rate = TickRate::new(TICK_RATE_HZ).ok_or(bad)?;
    let base = LockstepConfig::new(PlayerCount::new(players).map_err(|_| bad)?, rate, 1)
        .with_hash_interval(30)
        .map_err(|_| bad)?
        .with_history_ticks(history)
        .map_err(|_| bad)?;
    let one = NonZeroU32::new(1).ok_or(bad)?;
    let c = LockstepConfigV2::new(sim, [0; 32], base, GRACE_US, one)
        .map_err(|_| bad)?
        .with_slice_bytes(l32_slice_bytes(sim)?);
    c.validate().map_err(|_| bad)?;
    Ok(c)
}

/// The slice the record's L32 sessions take: the least that folds `sim`'s state within L32's 30-tick
/// hash interval under C19's bound (the clone's tick, then L7's 29 slices), whatever the host's
/// share. The shard's own slice comes from its share (`netcore_server::budget::slice_bytes`), so a
/// shard sizes a sliced session's slice room from that.
///
/// # Errors
/// [`DstError::BudgetArithmetic`] for a state too large to hold in a `u32`.
pub fn l32_slice_bytes<S: Simulation>(sim: &S) -> Result<NonZeroU32, DstError> {
    let bad = DstError::BudgetArithmetic;
    let max_len = u32::try_from(sim.state_codec().max_len()).map_err(|_| bad)?;
    let min = sim
        .state_codec()
        .min_slice_bytes()
        .map_or(1, NonZeroU32::get);
    let per_call = max_len.div_ceil(30 - 1).max(1);
    per_call
        .checked_add(min - 1)
        .and_then(NonZeroU32::new)
        .ok_or(bad)
}

/// The grace period the record's sessions take: it changes no figure.
const GRACE_US: u64 = 30_000_000;

/// A lockstep session's declared reservation (C15v2), by part: the crate's own figure.
///
/// # Errors
/// [`DstError::BudgetArithmetic`] for a sim the configuration refuses.
pub fn lockstep_session_parts<S: Simulation>(sim: &S) -> Result<Reservation, DstError> {
    let c = l32_config_v2(sim, MAX_PLAYERS)?;
    lockstep_reservation::<S, ConnId>(&c).map_err(|_| DstError::BudgetArithmetic)
}

/// Each lockstep row's figures budgets.md §1.3 carries: its name, its "C19 reserves" column and
/// sessions per shard. The column is the session, its used-token share and the shard's share at
/// 32 slots, as the record's lines state it (M2-WP19 fix round 1, K; M2-E51).
///
/// # Errors
/// [`DstError`] as the record's.
pub fn memory_figures(share: ShardShare<'_>) -> Result<Vec<(&'static str, u64, u64)>, DstError> {
    let small = Ballast::for_max_len(BALLAST_SMALL_BYTES)?;
    let (big, _) = k6_ballast()?;
    let rows = [
        ("arena L32", memory_row(&Arena::new())?),
        ("ballast-64k", memory_row(&small)?),
        ("ballast-k6", memory_row(&big)?),
    ];
    rows.into_iter()
        .map(|(name, r)| {
            let reserved = c19_reserves(r.allocation, u32::from(MAX_PLAYERS), share)?;
            Ok((name, reserved, sessions_fitting(reserved)?))
        })
        .collect()
}

/// A number as the record prints it, with groups: for a document pin.
#[must_use]
pub fn grouped(v: u64) -> String {
    n(v)
}

/// What the record states of one lockstep row.
struct MemoryRow {
    parts: Reservation,
    total: u64,
    allocation: u64,
    /// The slice a sliced session's room is sized at ([`l32_slice_bytes`]); `None` unsliced.
    slice: Option<u32>,
}

fn memory_row<S: Simulation>(sim: &S) -> Result<MemoryRow, DstError> {
    let parts = lockstep_session_parts(sim)?;
    let total = parts.total().map_err(|_| DstError::BudgetArithmetic)?;
    let allocation = add(total, used_token_share_bytes(u32::from(MAX_PLAYERS))?)?;
    let slice = if l32_config_v2(sim, MAX_PLAYERS)?.sliced() {
        Some(l32_slice_bytes(sim)?.get())
    } else {
        None
    };
    Ok(MemoryRow {
        parts,
        total,
        allocation,
        slice,
    })
}

/// The bundles' distinct bodies a sliced L32 session can hold at most, against the two generations
/// per client it declares: 1,024 ticks hold 35 generations at interval 30 (budgets.md §1.3).
const DISTINCT_BODIES_L32: u64 = 49;

/// Sessions per shard at `reserved`, and at the tighter bound on the bundles' bodies that the record
/// keeps by decision: `DISTINCT_BODIES_L32` generations instead of two per client.
fn sessions_conservative_and_tight(
    reserved: u64,
    parts: &Reservation,
) -> Result<(u64, u64), DstError> {
    let players = u64::from(MAX_PLAYERS);
    let declared = mul(players, 2)?;
    let body = ck(parts.pinned.checked_div(players))?;
    let spare = mul(ck(declared.checked_sub(DISTINCT_BODIES_L32))?, body)?;
    let tight = ck(reserved.checked_sub(spare))?;
    Ok((sessions_fitting(reserved)?, sessions_fitting(tight)?))
}

/// An allocation's used-token partition share (C19): its token cap, handshake.md §2.3's default of
/// 4 × slots + 8 entries as the shard sizes it, × one entry's bytes. (Fix round 1, K: the record took
/// L32's cap of 136 for every row, short by 128 entries at R64.)
fn used_token_share_bytes(slots: u32) -> Result<u64, DstError> {
    let cap = ck(u64::from(slots)
        .checked_mul(4)
        .and_then(|n| n.checked_add(8)))?;
    mul(cap, used_token_entry_bytes())
}

/// What C19's shard keeps beside a session of `capacity` slots at the default `max_identities`
/// (`netcore_server::shard::shard_share_bytes`): the caller supplies it, as this library does not
/// link the shard.
pub type ShardShare<'a> = &'a dyn Fn(u32) -> Option<u64>;

/// What C19 reserves for an allocation (`Sizing::total_bytes`): the session, its used-token share
/// and the shard's share for `capacity` slots.
fn c19_reserves(
    session_and_tokens: u64,
    capacity: u32,
    share: ShardShare<'_>,
) -> Result<u64, DstError> {
    add(session_and_tokens, ck(share(capacity))?)
}

/// How many allocations of `reservation` bytes a shard's budget holds, past its maps' roots.
fn sessions_fitting(reservation: u64) -> Result<u64, DstError> {
    let room = ck(SHARD_MEMORY_BYTES.checked_sub(shard_map_bytes()))?;
    ck(room.checked_div(reservation))
}

/// R32's and R64's C15v2 reservations (M2-WP16): the server's own figure, at each session's world,
/// players and C19's default `max_identities`, with the game's state from its own declaration
/// (`Authoritative::max_state_mem_bytes`, M2-E20).
fn replication_reservation_lines(share: ShardShare<'_>) -> Result<Vec<String>, DstError> {
    let mut lines = Vec::new();
    for (name, players, entities) in [("R32", 32_u32, 500_u32), ("R64", 64, 2_000)] {
        let game = ArenaGame::new(ArenaOptions {
            pickups: entities - players,
            moving_pickups: true,
            interest_radius_mm: None,
        })
        .map_err(|_| DstError::BudgetArithmetic)?;
        let config = ServerConfigV2::new(
            ReplicationConfig::new(),
            [0; 32],
            entities,
            players,
            entities,
            game.max_state_mem_bytes(players),
        )
        .map_err(|_| DstError::BudgetArithmetic)?;
        let r = ReplicationServerV2::<ArenaGame, ConnId>::reservation(&config)
            .map_err(|_| DstError::BudgetArithmetic)?;
        let session = ck(r.total())?;
        let reserved = c19_reserves(
            add(session, used_token_share_bytes(players)?)?,
            players,
            share,
        )?;
        lines.push(format!(
            "{name}: session {} B ({} connections {} B, per-client {} B, world history {} B, shared entities {} B, identity records {} B, scratch {} B, game {} B, 0 B pinned); C19 reserves {} B with {} B of used-token share and {} B of shard share; {} sessions per {} MiB shard, past {} B of map roots",
            n(session),
            players,
            n(r.connections),
            n(r.per_client),
            n(r.world_history),
            n(r.entities),
            n(r.identity_records),
            n(r.scratch),
            n(r.game_state),
            n(reserved),
            n(used_token_share_bytes(players)?),
            n(ck(share(players))?),
            sessions_fitting(reserved)?,
            SHARD_MEMORY_BYTES >> 20,
            n(shard_map_bytes())
        ));
    }
    Ok(lines)
}

/// The development PC's per-tick share for a sliced fold, in work units, informative: 25%
/// of the 0.2 ms tick at the costliest class's 0.92 ns per wu (50 µs ÷ 0.92 ns). Part B
/// replaces it with the §9.1 host's.
pub const DEV_PC_SHARE_WU: u64 = 54_347;

/// L32's clients.
const PLAYERS_L32: u64 = 32;
/// The development PC's work units per 60 Hz tick on one core, informative: 16.667 ms at the
/// costliest class's 0.92 ns per wu. Part B replaces it with the §9.1 host's.
pub const DEV_PC_CORE_WU_PER_TICK: u64 = 18_115_942;

/// Admission on the development PC, informative (SPEC §4.7; maintainer ruling, 2026-11-01): it
/// reserves the on-time tick at 75% of a core and accepts lateness when sessions burst together.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Admission {
    /// Sessions a core admits.
    pub sessions: u64,
    /// How many sessions, every client on time but spending its depth, use up the 25% margin.
    pub bursting_to_margin: u64,
    /// All admitted sessions bursting that way in one tick, in work units.
    pub all_bursting_wu: u64,
}

/// [`Admission`] for an L32 session's work.
///
/// # Errors
/// [`DstError::BudgetArithmetic`] on overflow or a zero tick.
pub fn admission(work: &LockstepWork) -> Result<Admission, DstError> {
    if work.on_time_tick == 0 {
        return Err(DstError::BudgetArithmetic);
    }
    let sessions = mul(DEV_PC_CORE_WU_PER_TICK, 3)? / 4 / work.on_time_tick;
    let bursting = work.partial_burst_tick(PLAYERS_L32)?;
    let burst_extra = ck(bursting.checked_sub(work.on_time_tick))?;
    if burst_extra == 0 {
        return Err(DstError::BudgetArithmetic);
    }
    Ok(Admission {
        sessions,
        bursting_to_margin: DEV_PC_CORE_WU_PER_TICK / 4 / burst_extra,
        all_bursting_wu: mul(sessions, bursting)?,
    })
}

/// The fewest datagrams per connection per tick the verify budget can pass (budgets.md H7): the
/// most the bucket can admit in a tick with its depth spent.
pub const VERIFY_BUDGET_MIN_DATAGRAMS: u64 = 20;

/// The opens past the inbound bucket (budgets.md H7; wire-v2.md B.7: step 5 opens, step 7
/// charges the bucket), when the verify budget passes `v` datagrams per connection per tick.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OpensPastBucket {
    /// A connection's most in a tick: `v` opens at the ceiling, and the most a bucket can admit
    /// of them parsed, two 1,200 B datagrams.
    pub total: u64,
    /// What §3.3's inbound already counts: 20 opens at the floor, and the bucket's bytes parsed.
    pub counted: u64,
    /// Sustained, 32 connections every tick with their buckets empty: `v` opens each at the
    /// ceiling, the refill parsed, outbound as on time.
    pub sustained_tick: u64,
    /// That against the on-time tick, per connection: `v` opens and the refill parsed, less the
    /// refill's inbound the on-time tick already counts.
    pub sustained_over_on_time: u64,
}

/// [`OpensPastBucket`] for an L32 session's work.
///
/// # Errors
/// [`DstError::BudgetArithmetic`] on overflow.
pub fn opens_past_bucket(work: &LockstepWork, v: u64) -> Result<OpensPastBucket, DstError> {
    let opens = mul(v, aead_wu(PLAINTEXT_CEILING)?)?;
    let parsed = mul(2, add(PLAINTEXT_CEILING, SEALED_OVERHEAD)?)?;
    let sustained_inbound = add(opens, INBOUND_BYTES_PER_TICK)?;
    let session = add(
        add(work.step, work.hash_tick)?,
        mul(STATES_QUEUED_PER_TICK, work.client_state_queued)?,
    )?;
    Ok(OpensPastBucket {
        total: add(opens, parsed)?,
        counted: work.inbound,
        sustained_tick: add(
            session,
            mul(PLAYERS_L32, add(sustained_inbound, work.client_out)?)?,
        )?,
        sustained_over_on_time: ck(sustained_inbound.checked_sub(work.inbound_no_burst))?,
    })
}

/// Why admission refuses a lockstep session's state (G5; C19's typed refusal, M2-WP19).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StateAdmission {
    /// The sliced fold (clone, encode, hash) needs more slices than the hash interval has
    /// ticks, so detection would leave one hash interval (review P1).
    SlicesExceedHashInterval {
        /// The slices the fold needs.
        slices: u64,
        /// The session's hash interval, in ticks.
        interval: u32,
    },
    /// A per-tick share of zero: no slice can make progress.
    NoShare,
}

/// The sliced-resync admission rule (budgets.md §3.4): ⌈(clone + encode + hash) ÷ share⌉ ≤
/// the hash interval, in work units. Returns the slices needed.
///
/// # Errors
/// [`StateAdmission`]: the typed refusal.
pub fn sliced_admission(
    state_max_len: u64,
    hash_interval: NonZeroU32,
    share_wu: u64,
) -> Result<u64, StateAdmission> {
    if share_wu == 0 {
        return Err(StateAdmission::NoShare);
    }
    let clone = state_max_len.div_ceil(COPY_BYTES_PER_WU);
    let work = state_max_len
        .checked_mul(2)
        .and_then(|w| w.checked_add(clone))
        .ok_or(StateAdmission::NoShare)?;
    let slices = work.div_ceil(share_wu);
    if slices > u64::from(hash_interval.get()) {
        return Err(StateAdmission::SlicesExceedHashInterval {
            slices,
            interval: hash_interval.get(),
        });
    }
    Ok(slices)
}

/// The worst Snapshot message a budget allows (C15 › Replication server: a header of at most
/// 20 bytes and a body of at most `max(n − 24, ⌊(n − 24) ÷ 4⌋ + 5)`).
fn snapshot_msg_max(budget: u32) -> Result<u64, DstError> {
    let b = u64::from(budget.checked_sub(24).ok_or(DstError::BudgetArithmetic)?);
    add(b.max(add(b / 4, 5)?), len64(SNAPSHOT_HEADER_MAX_LEN)?)
}

/// The K6 ballast with the most props whose worst v2 State message fits C6's 2²⁰-byte
/// message, measured: the declared maximum is walked down from the State field's limit
/// until the worst message fits.
///
/// # Errors
/// [`DstError::InvalidBallast`] when none fits.
pub fn k6_ballast() -> Result<(Ballast, LockstepSizes), DstError> {
    let limit = u64::from(MAX_MESSAGE);
    // The widest header is a few dozen bytes; start just under the field limit.
    let mut bytes = usize::try_from(MAX_STATE_BYTES).map_err(|_| DstError::InvalidBallast)?;
    loop {
        let sim = Ballast::for_max_len(bytes)?;
        let state = sim.create_widest(1).map_err(|_| DstError::InvalidBallast)?;
        let sizes = lockstep_sizes(&sim, &state)?;
        if sizes.state_msg_v2 <= limit {
            return Ok((sim, sizes));
        }
        let over =
            usize::try_from(sizes.state_msg_v2 - limit).map_err(|_| DstError::InvalidBallast)?;
        bytes = bytes.checked_sub(over).ok_or(DstError::InvalidBallast)?;
    }
}

/// The record (`docs/m2/baselines/budgets-v1.txt`): every number in budgets.md §1–§4 and
/// SPEC §5's part-A rows.
///
/// # Errors
/// Any [`DstError`] from the computations above.
#[allow(clippy::too_many_lines, reason = "one linear report")]
pub fn record(share: ShardShare<'_>) -> Result<String, DstError> {
    let mut o = String::new();
    let w = |o: &mut String, s: String| {
        o.push_str(&s);
        o.push('\n');
    };
    w(&mut o, "# netcore-m2-budgets/1 (M2-WP11 A; docs/m2/design/budgets.md). Bytes, counts and work units only: machine-independent and deterministic.".into());

    // §1 Sizes.
    w(&mut o, "## 1. worst-state sizes".into());
    let arena = Arena::new();
    let players32 = PlayerCount::new(MAX_PLAYERS).map_err(|_| DstError::BudgetArithmetic)?;
    let mut widest = arena
        .create(1, players32)
        .map_err(|_| DstError::BudgetArithmetic)?;
    for p in widest.players_mut() {
        p.score = u32::MAX;
    }
    let a = lockstep_sizes(&arena, &widest)?;
    let small = Ballast::for_max_len(BALLAST_SMALL_BYTES)?;
    let s = lockstep_sizes(
        &small,
        &small
            .create_widest(1)
            .map_err(|_| DstError::InvalidBallast)?,
    )?;
    let (k6, k) = k6_ballast()?;
    let k6_next = Ballast::new(k6.props() + 1)
        .ok()
        .map(|b| {
            b.create_widest(1)
                .map_err(|_| DstError::InvalidBallast)
                .and_then(|st| lockstep_sizes(&b, &st))
        })
        .transpose()?;
    for (name, props, z) in [
        ("arena L32", None, &a),
        ("ballast-64k", Some(small.props()), &s),
        ("ballast-k6", Some(k6.props()), &k),
    ] {
        let props = props.map_or(String::new(), |p| format!(" props {};", n(u64::from(p))));
        w(
            &mut o,
            format!(
                "{name}:{props} state max_len {} B (widest measured {} B); State message, widest header: v1 {} B, v2 {} B",
                n(z.state_max_len),
                n(z.state_widest),
                n(z.state_msg_v1),
                n(z.state_msg_v2)
            ),
        );
    }
    if let Some(next) = k6_next {
        w(
            &mut o,
            format!(
                "ballast-k6 + 1 prop: v2 State message {} B > {} B (C6's message maximum), so ballast-k6 is the largest",
                n(next.state_msg_v2),
                n(u64::from(MAX_MESSAGE))
            ),
        );
    }
    let (inputs_msg, confirm_msg, confirm_rows) = lockstep_messages()?;
    w(
        &mut o,
        format!(
            "lockstep messages (v1, widest): Inputs with 32 inputs and a hash {} B; Confirm at the 1,100 B budget {} B: {} rows of 32 changed inputs, then unchanged rows to the byte (64 rows allowed)",
            n(inputs_msg),
            n(confirm_msg),
            confirm_rows
        ),
    );
    let snapshot_msg = snapshot_msg_max(SNAPSHOT_BUDGET_BYTES)?;
    let mut worlds = Vec::new();
    for (name, players, entities) in [("R32", 32_u32, 500_u32), ("R64", 64, 2_000)] {
        let (_, ws) = world_sizes(players, entities)?;
        w(
            &mut o,
            format!(
                "{name}: {} entities ({players} avatars, {} pickups); fields in memory {} B; full world, every entity new {} B (largest entity {} B); worst Snapshot {} B",
                n(ws.entities),
                n(u64::from(entities - players)),
                n(ws.field_bytes),
                n(ws.full_world),
                ws.largest_entity,
                n(snapshot_msg)
            ),
        );
        worlds.push((name, u64::from(players), u64::from(entities - players), ws));
    }

    // §2 Transfer.
    w(&mut o, "## 2. state-transfer budget".into());
    let per_tick = transfer_bytes_per_tick()?;
    w(
        &mut o,
        format!(
            "budget {} B/s per client ({} kbit/s), {} B per tick at {TICK_RATE_HZ} Hz ({} guaranteed chunks of {GUARANTEED_CHUNK} B)",
            n(TRANSFER_BYTES_PER_S),
            n(TRANSFER_BYTES_PER_S * 8 / 1000),
            n(per_tick),
            div_ceil(per_tick, len64(GUARANTEED_CHUNK)?)?
        ),
    );
    for (name, z) in [("arena L32", &a), ("ballast-64k", &s), ("ballast-k6", &k)] {
        w(
            &mut o,
            format!(
                "{name}: v2 State {} B: {} tick(s), {} at the budget",
                n(z.state_msg_v2),
                div_ceil(z.state_msg_v2, per_tick)?,
                ms_tenths(z.state_msg_v2, TRANSFER_BYTES_PER_S)?
            ),
        );
    }
    let snap_rate = u64::from(TICK_RATE_HZ / SNAPSHOT_EVERY_TICKS);
    let snap_payload = u64::from(SNAPSHOT_BUDGET_BYTES - 24);
    for (name, _, _, ws) in &worlds {
        w(
            &mut o,
            format!(
                "{name}: full world {} B over Snapshots of at most {} B of updates at {snap_rate} Hz ({} B/s): at least {} snapshots, {}",
                n(ws.full_world),
                n(snap_payload),
                n(snap_payload * snap_rate),
                div_ceil(ws.full_world, snap_payload)?,
                ms_tenths(ws.full_world, snap_payload * snap_rate)?
            ),
        );
    }

    // §3 Work units.
    w(&mut o, "## 3. cost ceilings (work units, per tick)".into());
    w(
        &mut o,
        format!(
            "rules: 1 wu per byte through a pass (encode, decode, FNV-1a); an AEAD seal or open {AEAD_WU_PER_DATAGRAM} wu per datagram plus {AEAD_WU_PER_4_BYTES} wu per 4 B of real plaintext, rounded up; a copy 1 wu per {COPY_BYTES_PER_WU} B; a datagram charged at least {DATAGRAM_CHARGE_FLOOR} B against its bucket and its parse; a step as its sim declares (arena {} wu at 32 players)",
            arena_step_wu(MAX_PLAYERS)
        ),
    );
    w(
        &mut o,
        format!(
            "worst plaintexts: Confirm datagram {} B, Snapshot datagram {} B, arena State datagram {} B, a full chunk's datagram {} B (the ceiling {PLAINTEXT_CEILING} B), an inbound datagram at the floor {} B",
            n(unreliable_plaintext(confirm_msg)?),
            n(unreliable_plaintext(snapshot_msg)?),
            n(add(
                add(RELIABILITY_HEADER, RELIABLE_FRAMING)?,
                a.state_msg_v2
            )?),
            n(add(
                add(RELIABILITY_HEADER, RELIABLE_FRAMING)?,
                len64(GUARANTEED_CHUNK)?
            )?),
            DATAGRAM_CHARGE_FLOOR - SEALED_OVERHEAD
        ),
    );
    for (name, step, z) in [
        ("L32 arena", arena_step_wu(MAX_PLAYERS), &a),
        ("L32 ballast-64k", small.declared_step_wu(players32), &s),
        ("L32 ballast-k6", k6.declared_step_wu(players32), &k),
    ] {
        let lw = lockstep_work(32, step, z, confirm_msg)?;
        w(
            &mut o,
            format!(
                "{name}: session ceiling (step) {} wu; session overhead: hash tick, whole {} wu; catch-up iteration ({CATCH_UP_COMMITS_PER_ITERATION} commits and the hash tick) {} wu; per client: inbound {} wu with its depth spent, {} wu without (its bucket), outbound {} wu, State queued {} wu ({STATES_QUEUED_PER_TICK} per session per tick); challenge {} wu; per-client budget {} wu; ticks: on-time {} wu, all-burst {} wu",
                n(lw.step),
                n(lw.hash_tick),
                n(lw.catch_up_iteration),
                n(lw.inbound),
                n(lw.inbound_no_burst),
                n(lw.client_out),
                n(lw.client_state_queued),
                n(lw.challenge),
                n(lw.client_budget),
                n(lw.on_time_tick),
                n(lw.worst_tick)
            ),
        );
    }
    let la = lockstep_work(32, arena_step_wu(MAX_PLAYERS), &a, confirm_msg)?;
    w(
        &mut o,
        format!(
            "L32 arena, ticks bounded in work units only: late, honest (4 commits, 4 widest Inputs per client) {} wu; late, hostile (4 commits, 8 floor datagrams per client) {} wu; on time with 3 / 4 / 5 clients spending their depth {} / {} / {} wu; on time with all 32 costing a path challenge {} wu",
            n(la.honest_catch_up_tick),
            n(la.hostile_catch_up_tick),
            n(la.partial_burst_tick(3)?),
            n(la.partial_burst_tick(4)?),
            n(la.partial_burst_tick(5)?),
            n(la.challenge_tick(PLAYERS_L32)?)
        ),
    );
    let adm = admission(&la)?;
    w(
        &mut o,
        format!(
            "admission, L32 arena, at the development PC's {} wu per 60 Hz tick (informative; part B sets it): reserving the on-time tick at 75%, {} sessions per core; {} sessions bursting in one tick use up the 25% margin; all {} in one tick {} wu",
            n(DEV_PC_CORE_WU_PER_TICK),
            adm.sessions,
            adm.bursting_to_margin,
            adm.sessions,
            n(adm.all_bursting_wu)
        ),
    );
    let past = opens_past_bucket(&la, VERIFY_BUDGET_MIN_DATAGRAMS)?;
    w(
        &mut o,
        format!(
            "opens past the bucket, L32 arena, at the verify budget's least {VERIFY_BUDGET_MIN_DATAGRAMS} datagrams per connection per tick: a connection's most {} wu, of which its inbound counts {} wu; sustained at 1,200 B each, buckets empty, {} wu per tick for {} kbit/s per client, {} wu per connection and {} wu per session over the on-time tick",
            n(past.total),
            n(past.counted),
            n(past.sustained_tick),
            n(VERIFY_BUDGET_MIN_DATAGRAMS
                * (PLAINTEXT_CEILING + SEALED_OVERHEAD)
                * u64::from(TICK_RATE_HZ)
                * 8
                / 1000),
            n(past.sustained_over_on_time),
            n(past.sustained_over_on_time * PLAYERS_L32)
        ),
    );
    let interval = NonZeroU32::new(TICK_RATE_HZ.div_ceil(2)).ok_or(DstError::BudgetArithmetic)?;
    for (name, z) in [("ballast-64k", &s), ("ballast-k6", &k)] {
        let verdict = match sliced_admission(z.state_max_len, interval, DEV_PC_SHARE_WU) {
            Ok(slices) => format!("{slices} slices: admitted"),
            Err(StateAdmission::SlicesExceedHashInterval { slices, interval }) => {
                format!(
                    "{slices} slices > {interval}: refused, typed (G5: slices_exceed_hash_interval)"
                )
            }
            Err(StateAdmission::NoShare) => "no share: refused".into(),
        };
        w(
            &mut o,
            format!(
                "sliced resync, {name} at L32's hash interval {interval}: clone + encode + hash {} wu over a share of {} wu (the development PC's, informative; part B sets it): {verdict}",
                n(z.state_max_len.div_ceil(COPY_BYTES_PER_WU) + 2 * z.state_max_len),
                n(DEV_PC_SHARE_WU)
            ),
        );
    }
    for (name, players, pickups, ws) in &worlds {
        let rw = replication_work(*players, *pickups, ws, snapshot_msg)?;
        w(
            &mut o,
            format!(
                "{name}: session ceiling (step) {} wu; session overhead: world record {} wu; per client per snapshot tick: inbound {} wu (its bucket), per-client budget {} wu; snapshot ticks: on-time {} wu, all-burst {} wu",
                n(rw.step),
                n(rw.world_record),
                n(rw.inbound),
                n(rw.client_budget),
                n(rw.on_time_tick),
                n(rw.worst_tick)
            ),
        );
    }

    // §4 Caps.
    w(&mut o, "## 4. per-client caps".into());
    let l32 = LockstepConfig::new(
        players32,
        TickRate::new(TICK_RATE_HZ).ok_or(DstError::BudgetArithmetic)?,
        1,
    );
    let held = div_ceil(
        u64::from(l32.history_ticks()),
        u64::from(TICK_RATE_HZ.div_ceil(2)),
    )?;
    let rep = ReplicationConfig::new();
    w(
        &mut o,
        format!(
            "inbound: {INBOUND_BYTES_PER_TICK} B per tick of the session's rate per connection ({} B/s at {TICK_RATE_HZ} Hz, {} B/s at 1000 Hz), depth {} B, each authenticated datagram charged at least {DATAGRAM_CHARGE_FLOOR} B: at most {} datagrams per tick, 2x an honest client's one; {} wu per tick at the cap, {} wu with the depth spent",
            n(inbound_bytes_per_s(TICK_RATE_HZ)?),
            n(inbound_bytes_per_s(1000)?),
            n(INBOUND_DEPTH_BYTES),
            INBOUND_BYTES_PER_TICK / DATAGRAM_CHARGE_FLOOR,
            n(inbound_wu_no_burst(AEAD_RULE)?),
            n(inbound_wu_burst(AEAD_RULE)?)
        ),
    );
    w(
        &mut o,
        format!(
            "lockstep L32: inputs per Inputs {MAX_INPUTS_PER_MESSAGE}; pending inputs {} (max lead {} + 1); held hashes {held} (history {} / interval {}); Confirm rows {MAX_CONFIRM_TICKS}; State in flight 1",
            l32.max_lead_ticks() + 1,
            l32.max_lead_ticks(),
            l32.history_ticks(),
            TICK_RATE_HZ.div_ceil(2)
        ),
    );
    w(
        &mut o,
        format!(
            "replication R32/R64: inputs per Input 16; input queue {}; baselines {} ticks; Snapshot budget {} B every {SNAPSHOT_EVERY_TICKS} ticks",
            rep.max_input_queue(),
            rep.history_ticks(),
            n(u64::from(SNAPSHOT_BUDGET_BYTES))
        ),
    );
    // §5 Memory.
    w(
        &mut o,
        "## 5. memory (declared reservations; resilience.md §2.3-§2.4)".into(),
    );
    let small = Ballast::for_max_len(BALLAST_SMALL_BYTES)?;
    let (big, _) = k6_ballast()?;
    let mut counts = Vec::new();
    for (name, row) in [
        ("L32 arena", memory_row(&Arena::new())?),
        ("L32 ballast-64k", memory_row(&small)?),
        ("L32 ballast-k6", memory_row(&big)?),
    ] {
        let p = row.parts;
        let reserved = c19_reserves(row.allocation, u32::from(MAX_PLAYERS), share)?;
        counts.push(sessions_conservative_and_tight(reserved, &p)?);
        let at = row.slice.map_or_else(String::new, |m| {
            format!(
                " at its {} B slice, the least that folds in L32's 30 ticks,",
                n(u64::from(m))
            )
        });
        w(
            &mut o,
            format!(
                "{name}: session {} B: 32 connections {} B, state {} B, cache and build buffer {} B, hash-tick clone {} B, fault-path copy {} B and its restore's transient {} B, 32 bundles {} B (references), history {} B, hash ring {} B, a generation pinned per client {} B, a bundle's generation per client {} B, per-client state {} B, identity records {} B, session object and buffers {} B; C19 reserves {} B{at} with {} B of used-token share and {} B of shard share; {} sessions per {} MiB shard, past {} B of map roots",
                n(row.total),
                n(p.connections),
                n(p.state),
                n(p.caches),
                n(p.clone),
                n(p.fault_copy),
                n(p.restore_transient),
                n(p.bundles),
                n(p.history),
                n(p.hash_ring),
                n(p.pinned),
                n(p.bundle_bodies),
                n(p.per_client),
                n(p.identities),
                n(p.session),
                n(reserved),
                n(used_token_share_bytes(u32::from(MAX_PLAYERS))?),
                n(ck(share(u32::from(MAX_PLAYERS)))?),
                sessions_fitting(reserved)?,
                SHARD_MEMORY_BYTES >> 20,
                n(shard_map_bytes()),
            ),
        );
    }
    let [_, (small_kept, small_tight), (big_kept, big_tight)] = counts[..] else {
        return Err(DstError::BudgetArithmetic);
    };
    w(
        &mut o,
        format!(
            "the bundles' generations are history-independent, so conservative at L32's history for a sliced session: about {DISTINCT_BODIES_L32} distinct bodies at most against {} declared, since 1,024 ticks hold 35 generations at interval 30; tight for a whole session; kept by decision, at k6's {big_kept} sessions for {big_tight} and 64k's {small_kept} for {small_tight}",
            2 * u64::from(MAX_PLAYERS)
        ),
    );
    for line in replication_reservation_lines(share)? {
        w(&mut o, line);
    }
    w(
        &mut o,
        "## summary (SPEC §5 and budgets.md §0 carry these lines verbatim)".into(),
    );
    for line in spec_lines()? {
        w(&mut o, line);
    }
    w(
        &mut o,
        format!(
            "varU widths used above: 2^20 → {} B, Tick::MAX + 1 → {} B",
            var_u32_len(1 << 20),
            var_u32_len(u32::MAX)
        ),
    );
    Ok(o)
}

/// The lines SPEC §5's part-A rows and budgets.md §0 carry verbatim, generated from the
/// same computations as [`record`] (`tests/budgets.rs` checks both documents).
///
/// # Errors
/// Any [`DstError`] from the computations.
pub fn spec_lines() -> Result<Vec<String>, DstError> {
    let arena = Arena::new();
    let players32 = PlayerCount::new(MAX_PLAYERS).map_err(|_| DstError::BudgetArithmetic)?;
    let mut widest = arena
        .create(1, players32)
        .map_err(|_| DstError::BudgetArithmetic)?;
    for p in widest.players_mut() {
        p.score = u32::MAX;
    }
    let a = lockstep_sizes(&arena, &widest)?;
    let small = Ballast::for_max_len(BALLAST_SMALL_BYTES)?;
    let s = lockstep_sizes(
        &small,
        &small
            .create_widest(1)
            .map_err(|_| DstError::InvalidBallast)?,
    )?;
    let (_, k) = k6_ballast()?;
    let (_, r32) = world_sizes(32, 500)?;
    let (_, r64) = world_sizes(64, 2_000)?;
    let (_, confirm_msg, _) = lockstep_messages()?;
    let snapshot_msg = snapshot_msg_max(SNAPSHOT_BUDGET_BYTES)?;
    let l = lockstep_work(32, arena_step_wu(MAX_PLAYERS), &a, confirm_msg)?;
    let (k6, _) = k6_ballast()?;
    let players32 = PlayerCount::new(MAX_PLAYERS).map_err(|_| DstError::BudgetArithmetic)?;
    let kw = lockstep_work(32, k6.declared_step_wu(players32), &k, confirm_msg)?;
    let r32w = replication_work(32, 468, &r32, snapshot_msg)?;
    let r64w = replication_work(64, 1_936, &r64, snapshot_msg)?;
    Ok(vec![
        format!(
            "Worst-state sizes: arena L32 {} B (v2 State {} B); ballast-64k {} B (v2 State {} B); ballast-k6 {} B (v2 State {} B); R32 / R64 full world {} / {} B.",
            n(a.state_max_len),
            n(a.state_msg_v2),
            n(s.state_max_len),
            n(s.state_msg_v2),
            n(k.state_max_len),
            n(k.state_msg_v2),
            n(r32.full_world),
            n(r64.full_world)
        ),
        format!(
            "State-transfer budget: {} B/s per client; the largest State in {}.",
            n(TRANSFER_BYTES_PER_S),
            ms_tenths(k.state_msg_v2, TRANSFER_BYTES_PER_S)?
        ),
        format!(
            "Cost ceilings: session ceiling (step) L32 {} wu, R32 {} wu, R64 {} wu; per-client budget (closing; inbound is its bucket's) L32 {} wu per tick (ballast-k6 {} wu, its State's copies included), R32 {} wu and R64 {} wu per snapshot tick; L32 tick {} wu on time, {} wu all-burst; snapshot tick R32 {} wu on time, {} wu all-burst, R64 {} wu on time, {} wu all-burst.",
            n(l.step),
            n(r32w.step),
            n(r64w.step),
            n(l.client_budget),
            n(kw.client_budget),
            n(r32w.client_budget),
            n(r64w.client_budget),
            n(l.on_time_tick),
            n(l.worst_tick),
            n(r32w.on_time_tick),
            n(r32w.worst_tick),
            n(r64w.on_time_tick),
            n(r64w.worst_tick)
        ),
        format!(
            "Per-client inbound cap: {INBOUND_BYTES_PER_TICK} B per tick ({} B/s at {TICK_RATE_HZ} Hz), depth {} B, at least {DATAGRAM_CHARGE_FLOOR} B per authenticated datagram.",
            n(inbound_bytes_per_s(TICK_RATE_HZ)?),
            n(INBOUND_DEPTH_BYTES)
        ),
    ])
}

/// The other classes' fitted rates on the development PC (budgets.md §3.1), thousandths of a ns
/// per work unit: a pass, an arena step, a copy.
const NS_PASS_MILLI: u64 = 920;
const NS_STEP_MILLI: u64 = 280;
const NS_COPY_MILLI: u64 = 590;

/// The arena's L32 work under `rule`, its widest Confirm and its v2 State message.
///
/// # Errors
/// Any [`DstError`] from the computations.
pub fn arena_l32_under(rule: AeadRule) -> Result<(LockstepWork, u64, u64), DstError> {
    let arena = Arena::new();
    let players = PlayerCount::new(MAX_PLAYERS).map_err(|_| DstError::BudgetArithmetic)?;
    let mut widest = arena
        .create(1, players)
        .map_err(|_| DstError::BudgetArithmetic)?;
    for p in widest.players_mut() {
        p.score = u32::MAX;
    }
    let sizes = lockstep_sizes(&arena, &widest)?;
    let (_, confirm, _) = lockstep_messages()?;
    let work = lockstep_work_under(
        rule,
        PLAYERS_L32,
        arena_step_wu(MAX_PLAYERS),
        &sizes,
        confirm,
    )?;
    Ok((work, confirm, sizes.state_msg_v2))
}

/// The L32 arena's ticks, each summed from a cost record's rows and the other classes at their
/// fitted rates, in microseconds, rounded (budgets.md §3.3).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ArenaTickTimes {
    /// One commit, refill only.
    pub on_time: u64,
    /// 4 commits, 4 widest Inputs per client.
    pub late_honest: u64,
    /// 4 commits, 8 floor datagrams per client.
    pub late_hostile: u64,
    /// On time, with 3, 4 and 5 clients spending their depth.
    pub partial: [u64; 3],
    /// On time, with all 32 clients costing a path challenge.
    pub all_challenging: u64,
    /// Depth spent, 4 commits, a challenge each.
    pub all_burst: u64,
    /// The on-time tick's AEAD work alone.
    pub on_time_aead: u64,
    /// The on-time tick with its AEAD at C12's slow mode, ×1.44 (§3.1).
    pub on_time_slow_mode: u64,
}

fn row_of(rows: &[AeadCostRow], len: u64) -> Result<AeadCostRow, DstError> {
    let i = rows
        .binary_search_by_key(&len, |r| r.len)
        .map_err(|_| DstError::AeadCostRecord)?;
    rows.get(i).copied().ok_or(DstError::AeadCostRecord)
}

/// [`ArenaTickTimes`] from `rows`, which must hold every length the ticks use.
///
/// # Errors
/// [`DstError::AeadCostRecord`] for a missing length; [`DstError::BudgetArithmetic`] on overflow.
pub fn arena_tick_times(rows: &[AeadCostRow]) -> Result<ArenaTickTimes, DstError> {
    // Everything below is in thousandths of a ns; a row is in tenths.
    let seal = |len: u64| mul(row_of(rows, len)?.seal_tenths_ns, 100);
    let open = |len: u64| mul(row_of(rows, len)?.open_tenths_ns, 100);
    let (w, confirm, state_msg) = arena_l32_under(AEAD_RULE)?;
    let confirm_pt = unreliable_plaintext(confirm)?;
    let state_pt = add(add(RELIABILITY_HEADER, RELIABLE_FRAMING)?, state_msg)?;
    let input_pt = add(RELIABILITY_HEADER, add(INPUTS_FRAMING, WIDEST_INPUTS_MSG)?)?;
    let floor_pt = ck(DATAGRAM_CHARGE_FLOOR.checked_sub(SEALED_OVERHEAD))?;
    let sealed_out = add(seal(confirm_pt)?, seal(state_pt)?)?;
    let out = add(mul(confirm, NS_PASS_MILLI)?, sealed_out)?;
    let session = |commits: u64| {
        add(
            add(
                mul(mul(commits, w.step)?, NS_STEP_MILLI)?,
                mul(w.hash_tick, NS_PASS_MILLI)?,
            )?,
            mul(w.client_state_queued, NS_COPY_MILLI)?,
        )
    };
    // A client's inbound `charged` bytes, spent at the floor, the last taking the rest.
    let inbound = |charged: u64| {
        let others = ck((charged / DATAGRAM_CHARGE_FLOOR).checked_sub(1))?;
        let last = ck(charged
            .checked_sub(mul(others, DATAGRAM_CHARGE_FLOOR)?)
            .and_then(|rest| rest.checked_sub(SEALED_OVERHEAD)))?;
        add(
            add(mul(others, open(floor_pt)?)?, open(last)?)?,
            mul(charged, NS_PASS_MILLI)?,
        )
    };
    let refill = inbound(INBOUND_BYTES_PER_TICK)?;
    let burst = inbound(add(INBOUND_DEPTH_BYTES, INBOUND_BYTES_PER_TICK)?)?;
    let burst_extra = ck(burst.checked_sub(refill))?;
    let hostile = inbound(mul(INBOUND_BYTES_PER_TICK, CATCH_UP_COMMITS_PER_ITERATION)?)?;
    let honest = mul(
        CATCH_UP_COMMITS_PER_ITERATION,
        add(open(input_pt)?, mul(DATAGRAM_CHARGE_FLOOR, NS_PASS_MILLI)?)?,
    )?;
    let challenge = seal(PLAINTEXT_CEILING)?;
    let tick = |commits: u64, per_client: u64| {
        add(session(commits)?, mul(PLAYERS_L32, add(per_client, out)?)?)
    };
    let on_time = tick(1, refill)?;
    let aead = mul(PLAYERS_L32, add(mul(2, open(floor_pt)?)?, sealed_out)?)?;
    let us = |milli_ns: u64| Ok::<u64, DstError>(add(milli_ns, 500_000)? / 1_000_000);
    let partial = |k: u64| us(add(on_time, mul(k, burst_extra)?)?);
    Ok(ArenaTickTimes {
        on_time: us(on_time)?,
        late_honest: us(tick(CATCH_UP_COMMITS_PER_ITERATION, honest)?)?,
        late_hostile: us(tick(CATCH_UP_COMMITS_PER_ITERATION, hostile)?)?,
        partial: [partial(3)?, partial(4)?, partial(5)?],
        all_challenging: us(add(on_time, mul(PLAYERS_L32, challenge)?)?)?,
        all_burst: us(tick(
            CATCH_UP_COMMITS_PER_ITERATION,
            add(burst, challenge)?,
        )?)?,
        on_time_aead: us(aead)?,
        on_time_slow_mode: us(add(on_time, mul(aead, 44)? / 100)?)?,
    })
}

/// Work units at the costliest class's 0.92 ns per wu, in microseconds, rounded.
fn at_0_92_us(wu: u64) -> Result<u64, DstError> {
    Ok(add(mul(wu, 92)?, 50_000)? / 100_000)
}

/// budgets.md §3.3's table of the L32 arena's ticks, each line as the document carries it, from
/// a cost record's rows, so a document or a record cannot move alone.
///
/// # Errors
/// Any [`DstError`] from the computations.
pub fn arena_tick_table(rows: &[AeadCostRow]) -> Result<Vec<String>, DstError> {
    let (w, _, _) = arena_l32_under(AEAD_RULE)?;
    let t = arena_tick_times(rows)?;
    let row = |name: &str, wu: u64, rows_us: u64, bound: &str| -> Result<String, DstError> {
        Ok(format!(
            "| {name} | {} | {} µs | {rows_us} µs | {bound} |",
            n(wu),
            at_0_92_us(wu)?
        ))
    };
    let [p3, p4, p5] = [
        w.partial_burst_tick(3)?,
        w.partial_burst_tick(4)?,
        w.partial_burst_tick(5)?,
    ];
    let [t3, t4, t5] = t.partial;
    Ok(vec![
        row(
            "On time: one commit, refill only",
            w.on_time_tick,
            t.on_time,
            "**the 0.2 ms row**",
        )?,
        row(
            "Late, honest: 4 commits, 4 widest Inputs per client",
            w.honest_catch_up_tick,
            t.late_honest,
            "work units",
        )?,
        row(
            "Late, hostile: 4 commits, 8 floor datagrams per client, all refill",
            w.hostile_catch_up_tick,
            t.late_hostile,
            "work units",
        )?,
        format!(
            "| On time, 3 / 4 / 5 clients spending their depth | {} / {} / {} | {} / {} / {} µs | {t3} / {t4} / {t5} µs | work units |",
            n(p3),
            n(p4),
            n(p5),
            at_0_92_us(p3)?,
            at_0_92_us(p4)?,
            at_0_92_us(p5)?
        ),
        row(
            "On time, all 32 clients costing a path challenge",
            w.challenge_tick(PLAYERS_L32)?,
            t.all_challenging,
            "work units",
        )?,
        row("All-burst", w.worst_tick, t.all_burst, "work units")?,
    ])
}

/// The numbers and clauses the documents state outside the summary lines (review C6), each with
/// the document that must carry it: `(path, text)`, generated, so part B's reweighting cannot
/// leave a rule column or a finding behind.
///
/// # Errors
/// Any [`DstError`] from the computations.
pub fn document_pins() -> Result<Vec<(&'static str, String)>, DstError> {
    const SPEC: &str = "docs/SPEC.md";
    const CONTRACTS: &str = "docs/m2/CONTRACTS.md";
    const BUDGETS: &str = "docs/m2/design/budgets.md";
    let (l, _, _) = arena_l32_under(AEAD_RULE)?;
    let rule =
        format!("{AEAD_WU_PER_DATAGRAM} wu per datagram plus {AEAD_WU_PER_4_BYTES} wu per 4 B");
    let adm = admission(&l)?;
    let past = opens_past_bucket(&l, VERIFY_BUDGET_MIN_DATAGRAMS)?;
    let open_wu = n(aead_wu(PLAINTEXT_CEILING)?);
    let counted = n(past.counted);
    let clause =
        "no client spends beyond its refill, sends past its bucket, or costs a path challenge";
    let binds = format!("binds an on-time tick with one commit in which {clause}");
    let all_us = at_0_92_us(adm.all_bursting_wu)?;
    let all_ms = add(all_us, 500)? / 1_000;
    let all_tick_tenths = add(mul(all_us, 600)?, 500_000)? / 1_000_000;
    let per_session = mul(past.sustained_over_on_time, PLAYERS_L32)?;
    let flood_tenths = add(mul(DEV_PC_CORE_WU_PER_TICK / 4, 10)?, per_session / 2)? / per_session;
    let spec = [
        rule.clone(),
        binds.clone(),
        format!("lockstep session: an on-time tick with one commit in which {clause}"),
        "(below; budgets.md §3.3) | ≤ 0.2 ms at p99 and p99.9".to_owned(),
        "A late catch-up tick, and a tick in which any client does any of those,".to_owned(),
        "are bounded in work units, not by the time row".to_owned(),
        "which budgets.md H7 hands to M2-WP14".to_owned(),
        "the row does not bound p99 under coordinated clients".to_owned(),
        "Admission reserves the no-burst cost (§4.7) and accepts lateness when sessions burst together".to_owned(),
        format!(
            "about {} L32 sessions per core at 75%, where {} coordinated sessions use up the 25% margin",
            adm.sessions, adm.bursting_to_margin
        ),
        format!(
            "all {} in one tick cost about {all_ms} ms, about {}.{} ticks",
            adm.sessions,
            all_tick_tenths / 10,
            all_tick_tenths % 10
        ),
        "Part B re-measures on the §9.1 host with the SMT sibling's state recorded".to_owned(),
        "plus the §5 no-burst cost of everything else".to_owned(),
        "Sessions bursting together run late, by decision".to_owned(),
        "the per-client caps' sustained rates sum within the per-core budget".to_owned(),
        "it never slows running sessions, except coordinated bursts".to_owned(),
    ];
    let budgets = [
        rule.clone(),
        // Each statement of the clause, so that §0's cannot stand in for §3.3's.
        format!("SPEC §5's 0.2 ms L32 row binds an on-time tick with one commit in which {clause}"),
        format!("SPEC §5's 0.2 ms row binds an on-time tick with one commit in which {clause}"),
        format!("**{AEAD_WU_PER_DATAGRAM} wu per datagram + {AEAD_WU_PER_4_BYTES} wu per 4 B"),
        format!(
            "| {} | **{}** | **{}** |",
            n(l.client_budget),
            n(l.on_time_tick),
            n(l.worst_tick)
        ),
        format!("**{} L32 sessions per core at 75%**", adm.sessions),
        format!("**V × {open_wu} + 2,400 − {counted} wu**"),
        format!(
            "{} wu per connection and {} wu per session",
            n(past.sustained_over_on_time),
            n(per_session)
        ),
        format!(
            "about {}.{} flooding sessions use up the 25% margin",
            flood_tenths / 10,
            flood_tenths % 10
        ),
        format!("{} wu, **about", n(past.sustained_tick)),
    ];
    let mut pins: Vec<(&'static str, String)> = vec![(CONTRACTS, rule)];
    pins.extend(spec.into_iter().map(|t| (SPEC, t)));
    pins.extend(budgets.into_iter().map(|t| (BUDGETS, t)));
    Ok(pins)
}

#[cfg(test)]
mod tests {
    use netcore_lockstep::server::v2::connection_config;
    use netcore_proto::conn::v2::pinned_generation_bytes;

    use super::*;

    /// The per-byte term rounds up per datagram, and an empty plaintext still pays the fixed
    /// term, so no length is free.
    #[test]
    fn the_aead_charge_is_per_datagram_and_per_real_byte() {
        assert_eq!(aead_wu(0).unwrap(), AEAD_WU_PER_DATAGRAM);
        assert_eq!(aead_wu(1).unwrap(), AEAD_WU_PER_DATAGRAM + 2);
        assert_eq!(aead_wu(4).unwrap(), AEAD_WU_PER_DATAGRAM + 5);
        assert_eq!(aead_wu(101).unwrap(), AEAD_WU_PER_DATAGRAM + 127);
        assert_eq!(
            AeadRule {
                per_datagram: 7,
                per_4_bytes: 6
            }
            .wu(3)
            .unwrap(),
            7 + 5
        );
        assert_eq!(aead_wu(u64::MAX), Err(DstError::BudgetArithmetic));
    }

    /// The worst plaintexts are real lengths at their widest framing, and none exceeds the v2
    /// ceiling; a full chunk at the widest framing is the ceiling exactly.
    #[test]
    fn the_worst_plaintexts_fit_the_ceiling() {
        let (_, confirm, _) = lockstep_messages().unwrap();
        assert_eq!(unreliable_plaintext(confirm).unwrap(), 6 + 21 + 3 + 1_093);
        let snapshot = snapshot_msg_max(SNAPSHOT_BUDGET_BYTES).unwrap();
        assert_eq!(unreliable_plaintext(snapshot).unwrap(), 6 + 21 + 3 + 1_096);
        assert!(unreliable_plaintext(confirm).unwrap() <= PLAINTEXT_CEILING);
        assert!(unreliable_plaintext(snapshot).unwrap() <= PLAINTEXT_CEILING);
        assert_eq!(
            RELIABILITY_HEADER + RELIABLE_FRAMING + GUARANTEED_CHUNK as u64,
            PLAINTEXT_CEILING
        );
        assert_eq!(1_200 - SEALED_OVERHEAD, PLAINTEXT_CEILING);
    }

    /// `inbound_wu` is the true maximum: every way of spending the bytes on datagrams, each
    /// charged at least the floor and at most `MAX_DATAGRAM`, found by dynamic programming.
    #[test]
    fn the_inbound_charge_is_the_worst_split_of_the_bucket() {
        const MAX_DATAGRAM: usize = 1_200;
        let top = usize::try_from(INBOUND_DEPTH_BYTES + INBOUND_BYTES_PER_TICK).unwrap();
        let floor = usize::try_from(DATAGRAM_CHARGE_FLOOR).unwrap();
        let mut best = vec![0_u64; top + 1];
        for c in floor..=top {
            let mut b = best[c - 1];
            for k in floor..=c.min(MAX_DATAGRAM) {
                let charged = k as u64;
                let work = charged + aead_wu(charged - SEALED_OVERHEAD).unwrap();
                b = b.max(best[c - k] + work);
            }
            best[c] = b;
        }
        assert_eq!(inbound_wu_burst(AEAD_RULE).unwrap(), best[top]);
        assert_eq!(
            inbound_wu_no_burst(AEAD_RULE).unwrap(),
            best[usize::try_from(INBOUND_BYTES_PER_TICK).unwrap()]
        );
    }

    fn arena_l32() -> LockstepWork {
        let a = Arena::new();
        let mut st = a.create(1, PlayerCount::new(32).unwrap()).unwrap();
        for p in st.players_mut() {
            p.score = u32::MAX;
        }
        l32(&lockstep_sizes(&a, &st).unwrap(), 664)
    }

    /// SPEC §5's time row binds an on-time tick (maintainer ruling, 2026-11-01): one commit and
    /// the hash tick, no client spending beyond its refill, steady outbound, one State queued.
    /// At the costliest class's 0.92 ns per wu (budgets.md §3.1) it stays within 0.2 ms.
    #[test]
    fn the_on_time_tick_fits_the_time_row_at_the_informative_conversion() {
        let lw = arena_l32();
        assert_eq!(
            lw.on_time_tick,
            lw.step
                + lw.hash_tick
                + 32 * (lw.inbound_no_burst + lw.client_out)
                + lw.client_state_queued
        );
        assert!(lw.on_time_tick * 92 <= 200_000 * 100);
    }

    /// Everything past the on-time tick is bounded in work units, and is larger: a late tick with
    /// honest clients, a late tick with hostile ones, any client spending its depth.
    #[test]
    fn the_ticks_bounded_only_in_work_units_exceed_the_on_time_tick() {
        let lw = arena_l32();
        assert!(lw.honest_catch_up_tick > lw.on_time_tick);
        assert!(lw.hostile_catch_up_tick > lw.honest_catch_up_tick);
        assert!(lw.worst_tick > lw.hostile_catch_up_tick);
        assert_eq!(
            lw.partial_burst_tick(1).unwrap() - lw.on_time_tick,
            lw.inbound - lw.inbound_no_burst
        );
        assert_eq!(lw.partial_burst_tick(0).unwrap(), lw.on_time_tick);
        // A late tick's hostile client spends four refills at the floor, 8 datagrams.
        let floor = aead_wu(DATAGRAM_CHARGE_FLOOR - SEALED_OVERHEAD).unwrap();
        assert_eq!(
            inbound_wu(AEAD_RULE, 4 * INBOUND_BYTES_PER_TICK).unwrap(),
            8 * floor + 4 * INBOUND_BYTES_PER_TICK
        );
    }

    /// Admission reserves the on-time tick at 75% of a core and accepts lateness when sessions
    /// burst together (SPEC §4.7; maintainer ruling, 2026-11-01).
    #[test]
    fn admission_reserves_the_on_time_tick() {
        let lw = arena_l32();
        let a = admission(&lw).unwrap();
        assert!(a.sessions * lw.on_time_tick <= DEV_PC_CORE_WU_PER_TICK * 3 / 4);
        assert!((a.sessions + 1) * lw.on_time_tick > DEV_PC_CORE_WU_PER_TICK * 3 / 4);
        let extra = lw.partial_burst_tick(32).unwrap() - lw.on_time_tick;
        assert!(a.bursting_to_margin * extra <= DEV_PC_CORE_WU_PER_TICK / 4);
        assert!((a.bursting_to_margin + 1) * extra > DEV_PC_CORE_WU_PER_TICK / 4);
        assert!(
            a.all_bursting_wu > DEV_PC_CORE_WU_PER_TICK,
            "lateness is accepted"
        );
    }

    /// The transfer sender's bound (review P6): under "every fragment a full chunk but one final
    /// one", the charge is the worst any tick's `transfer` bytes can cost, and no split takes
    /// more datagrams. Every split of full chunks and one final fragment, at both shares.
    #[test]
    fn the_transfer_charge_is_the_worst_under_the_senders_bound() {
        let chunk = GUARANTEED_CHUNK as u64;
        let framing = RELIABILITY_HEADER + RELIABLE_FRAMING;
        for transfer in [789, 4_370] {
            let bound = transfer_datagrams_per_tick(transfer).unwrap();
            let mut worst = 0;
            for full in 0..=transfer / chunk {
                let rest = transfer - full * chunk;
                for last in 0..=rest.min(chunk) {
                    let mut wu = full * aead_wu(framing + chunk).unwrap();
                    let mut datagrams = full;
                    if last > 0 {
                        wu += aead_wu(framing + last).unwrap();
                        datagrams += 1;
                    }
                    assert!(datagrams <= bound, "{transfer}: {full} full + {last}");
                    worst = worst.max(wu);
                }
            }
            assert_eq!(transfer_seal_wu(AEAD_RULE, transfer).unwrap(), worst);
        }
        assert_eq!(transfer_datagrams_per_tick(4_370).unwrap(), 4);
        assert_eq!(transfer_datagrams_per_tick(789).unwrap(), 1);
    }

    /// A client rebinding in the tick it resyncs, on a wide Confirm, is honest (review P6).
    #[test]
    fn an_honest_rebind_and_resync_tick_stays_within_the_client_budget() {
        let lw = arena_l32();
        let (_, confirm, _) = lockstep_messages().unwrap();
        let honest = confirm
            + aead_wu(unreliable_plaintext(confirm).unwrap()).unwrap()
            + aead_wu(789 + RELIABILITY_HEADER + RELIABLE_FRAMING).unwrap()
            + 2 * 789_u64.div_ceil(16)
            + aead_wu(PLAINTEXT_CEILING).unwrap();
        assert_eq!(honest, lw.client_budget, "no slack, and nothing left out");
        // Against the real server: its Confirm and State in the tick of a resync, and a challenge.
        let (real_confirm, real_state) = real_resync_tick(Arena::new());
        assert!(real_confirm <= confirm, "{real_confirm} > {confirm}");
        assert!(real_state <= 789, "{real_state}");
        let real = real_confirm
            + aead_wu(unreliable_plaintext(real_confirm).unwrap()).unwrap()
            + aead_wu(real_state + RELIABILITY_HEADER + RELIABLE_FRAMING).unwrap()
            + 2 * real_state.div_ceil(16)
            + aead_wu(PLAINTEXT_CEILING).unwrap();
        assert!(real <= lw.client_budget, "{real} > {}", lw.client_budget);
    }

    /// H7: over-bucket datagrams are opened before the bucket is charged, so at the least verify
    /// budget a connection costs 20 opens at the ceiling and two full parses; §3.3 counts 20 opens
    /// at the floor and the bucket's bytes. And the least budget is what the bucket admits.
    #[test]
    fn the_opens_past_the_bucket_are_stated_against_what_section_3_3_counts() {
        let lw = arena_l32();
        let past = opens_past_bucket(&lw, VERIFY_BUDGET_MIN_DATAGRAMS).unwrap();
        assert_eq!(past.total, 20 * aead_wu(1_173).unwrap() + 2_400);
        assert_eq!(
            past.counted,
            19 * aead_wu(101).unwrap() + aead_wu(197).unwrap() + 2_656
        );
        assert!(past.total > past.counted);
        assert_eq!(
            past.sustained_tick,
            lw.step
                + lw.hash_tick
                + lw.client_state_queued
                + 32 * (20 * aead_wu(1_173).unwrap() + 256 + lw.client_out)
        );
        assert_eq!(
            VERIFY_BUDGET_MIN_DATAGRAMS,
            (INBOUND_DEPTH_BYTES + INBOUND_BYTES_PER_TICK) / DATAGRAM_CHARGE_FLOOR
        );
        // Against the on-time tick: 20 opens and the refill parsed, less the refill's inbound.
        assert_eq!(
            past.sustained_over_on_time,
            20 * aead_wu(1_173).unwrap() + 256 - lw.inbound_no_burst
        );
    }

    /// A path challenge is outside what the time row binds (maintainer ruling, 2026-11-01).
    #[test]
    fn the_challenge_tick_is_over_the_on_time_tick_by_its_challenges() {
        let lw = arena_l32();
        assert_eq!(lw.challenge_tick(0).unwrap(), lw.on_time_tick);
        assert_eq!(
            lw.challenge_tick(32).unwrap(),
            lw.on_time_tick + 32 * aead_wu(1_173).unwrap()
        );
    }

    /// Tick times sum the rows and the other classes in integers, and a length the record lacks
    /// is refused, never a substituted row.
    #[test]
    fn tick_times_come_from_the_rows_and_refuse_a_missing_length() {
        let row = |len, t| AeadCostRow {
            len,
            seal_tenths_ns: t,
            open_tenths_ns: t,
        };
        let flat: Vec<AeadCostRow> = (0..=PLAINTEXT_CEILING).map(|l| row(l, 1_000)).collect();
        let (w, confirm, _) = arena_l32_under(AEAD_RULE).unwrap();
        let t = arena_tick_times(&flat).unwrap();
        // 100 ns per datagram: on time, 2 opens and 2 seals per client.
        let milli = 664 * 280
            + 1_394 * 920
            + w.client_state_queued * 590
            + 32 * (2 * 100_000 + 256 * 920 + confirm * 920 + 2 * 100_000);
        assert_eq!(t.on_time, (milli + 500_000) / 1_000_000);
        assert_eq!(t.on_time_aead, 13, "12.8 us, rounded");
        assert_eq!(
            arena_tick_times(&flat[..100]),
            Err(DstError::AeadCostRecord)
        );
    }

    #[test]
    fn the_widest_inputs_constant_matches_the_encoder() {
        let (inputs, _, _) = lockstep_messages().unwrap();
        assert_eq!(inputs, WIDEST_INPUTS_MSG);
    }

    #[test]
    fn the_cost_record_parser_takes_its_form_and_refuses_the_rest() {
        let good = "# netcore-aead-cost/1\n# crates: a=1 b=2\nlen,seal_tenths_ns,open_tenths_ns\n0,10,20\n1,11,21\n";
        let r = parse_aead_cost(good).unwrap();
        assert_eq!(r.crates[1], ("b".to_owned(), "2".to_owned()));
        assert_eq!(r.rows[1].open_tenths_ns, 21);
        for bad in [
            "",
            "# crates: a=1\nlen,seal_tenths_ns,open_tenths_ns\n",
            "len,seal_tenths_ns,open_tenths_ns\n0,1,2\n",
            "# crates: a\nlen,seal_tenths_ns,open_tenths_ns\n0,1,2\n",
            "# crates: a=1\n0,1,2\n",
            "# crates: a=1\nlen,seal_tenths_ns,open_tenths_ns\n0,1\n",
            "# crates: a=1\nlen,seal_tenths_ns,open_tenths_ns\n0,1,2,3\n",
            "# crates: a=1\nlen,seal_tenths_ns,open_tenths_ns\n0,x,2\n",
            "# crates: a=1\nlen,seal_tenths_ns,open_tenths_ns\n1,1,2\n1,1,2\n",
        ] {
            assert_eq!(parse_aead_cost(bad), Err(DstError::AeadCostRecord), "{bad}");
        }
    }

    /// The least per-datagram term is exact in integers, per row, and takes the costlier of seal
    /// and open; a row the bytes already cover asks nothing.
    #[test]
    fn the_least_per_datagram_term_is_exact() {
        let row = |len, seal, open| AeadCostRow {
            len,
            seal_tenths_ns: seal,
            open_tenths_ns: open,
        };
        // 91.5 ns is exactly 100 wu at 0.915.
        let rows = [row(0, 915, 1), row(4, 1, 1)];
        assert_eq!(least_per_datagram(&rows, 5).unwrap(), (100, rows[0]));
        assert_eq!(least_per_datagram(&[row(0, 916, 1)], 5).unwrap().0, 101);
        assert_eq!(least_per_datagram(&[row(4, 1, 915)], 5).unwrap().0, 95);
        assert_eq!(least_per_datagram(&[row(1_000, 1, 1)], 5).unwrap().0, 0);
        assert_eq!(least_per_datagram(&[], 5), Err(DstError::AeadCostRecord));
    }

    /// Review P4 and P5: an honest client sends one datagram of at most 128 charged bytes per
    /// tick, so at every tick rate SPEC allows (1..=1000 Hz) the inbound cap keeps a 2× margin;
    /// and the depth passes two padded 1,200-byte path frames back to back.
    #[test]
    fn the_inbound_cap_keeps_a_2x_margin_at_every_tick_rate() {
        for rate in 1..=1000_u32 {
            let honest = DATAGRAM_CHARGE_FLOOR * u64::from(rate);
            assert!(
                inbound_bytes_per_s(rate).unwrap() >= 2 * honest,
                "{rate} Hz"
            );
        }
        const { assert!(INBOUND_DEPTH_BYTES >= 2 * 1_200) };
    }

    /// A Confirm can fill its rows budget (1,100 − 24 B, C15) to the byte: 29 rows of 32 changed
    /// inputs leave 3 B, and an unchanged row is one byte. So the widest Confirm is that budget
    /// and the widest header (17 B: the type, three ticks at 5 B, a count), not the 1,090 B of
    /// the changed rows alone. The closing budget depends on it: an honest client must fit.
    #[test]
    fn the_widest_confirm_fills_its_rows_budget() {
        let (_, confirm, changed_rows) = lockstep_messages().unwrap();
        assert_eq!(confirm, 1_100 - 24 + 17);
        assert_eq!(changed_rows, 29);
    }

    fn l32(sizes: &LockstepSizes, step: u64) -> LockstepWork {
        let (_, confirm, _) = lockstep_messages().unwrap();
        lockstep_work(32, step, sizes, confirm).unwrap()
    }

    /// What the real server sends client 0 in the tick of its resync, at L32's size, every input
    /// changing every tick and its acknowledgement far behind, so the Confirm is at its widest: the
    /// Confirm's and the State's lengths (C15v2; M2-WP15's Done 8).
    fn real_resync_tick<S: Simulation<Input = ArenaInput>>(sim: S) -> (u64, u64) {
        use netcore_lockstep::server::v2::ServerV2;
        use netcore_lockstep::wire::v2::{HashReportV2, InputsV2, encode_inputs_v2};
        use netcore_proto::conn::{Reliability, SendError, Sent};
        use netcore_proto::link::{ModelClose, PlayerId, SharedMessage};
        use netcore_proto::{LinkStats, MessageLink, Time, UnreliableTicket};

        #[derive(Default)]
        struct Lengths {
            confirm: u64,
            state: u64,
        }
        impl MessageLink for Lengths {
            type Peer = u32;
            fn send(&mut self, peer: u32, _: Reliability, m: &[u8]) -> Result<Sent, SendError> {
                if peer == 0 {
                    self.confirm = m.len() as u64;
                }
                Ok(Sent::Unreliable(UnreliableTicket::new(0)))
            }
            fn stats(&self, _: u32) -> Option<LinkStats> {
                None
            }
            /// It measures each message as it is sent and keeps none: nothing waits.
            fn unreliable_queued(&self, _: u32) -> bool {
                false
            }
            fn close(&mut self, _: u32, _: ModelClose) -> Result<(), SendError> {
                Ok(())
            }
            fn send_shared(
                &mut self,
                peer: u32,
                prefix: &[u8],
                body: &SharedMessage,
            ) -> Result<Sent, SendError> {
                if peer == 0 {
                    self.state = (prefix.len() + body.len()) as u64;
                }
                Ok(Sent::Unreliable(UnreliableTicket::new(0)))
            }
        }
        let c = l32_config_v2(&sim, 32).unwrap();
        let tick_us = 1_000_000 / 60 + 1;
        let mut server: ServerV2<S, u32> = ServerV2::new(sim, c).unwrap();
        let mut link = Lengths::default();
        let mut now = 1_000;
        server.update(Time::from_micros(now), &mut link).unwrap();
        let msg = |start: u32, input: ArenaInput, ack: Option<u32>, hash: Option<(u32, u32)>| {
            let mut b = vec![0_u8; 256];
            let mut w = Writer::new(&mut b);
            encode_inputs_v2(
                &ArenaInputCodec,
                &mut w,
                &InputsV2 {
                    start_low: start as u16,
                    confirmed_low: ack.map(|a| a as u16),
                    inputs: &[input],
                    epoch: 0,
                    hash: hash.map(|(t, h)| HashReportV2 {
                        low: t as u16,
                        hash: h,
                    }),
                },
            )
            .unwrap();
            w.written().unwrap().to_vec()
        };
        for p in 0..32 {
            server
                .join(
                    Time::from_micros(now),
                    p,
                    PlayerId([p as u8; 32]),
                    &mut link,
                )
                .unwrap();
            now += tick_us;
            server.update(Time::from_micros(now), &mut link).unwrap();
        }
        // Client 0 acknowledges its State and then falls silent on acks; each input changes each tick.
        for k in 0..100_u32 {
            let next = server.head().unwrap().get() + 1;
            let input = WIDE[(k % 2) as usize];
            for p in 0..32 {
                let ack = (p != 0 || k == 0).then(|| if k == 0 && p == 0 { 0 } else { next - 1 });
                server
                    .receive(Time::from_micros(now), p, &msg(next, input, ack, None))
                    .unwrap();
            }
            now += tick_us;
            server.update(Time::from_micros(now), &mut link).unwrap();
        }
        // The mismatch, and its tick.
        // A hash tick whose fold has ended, sliced too.
        let at = server.head().unwrap().get() / 30 * 30 - 30;
        link = Lengths::default();
        server
            .receive(
                Time::from_micros(now),
                0,
                &msg(0, WIDE[0], Some(at), Some((at, 0xBAD))),
            )
            .unwrap();
        now += tick_us;
        server.update(Time::from_micros(now), &mut link).unwrap();
        assert_eq!(
            server.player_stats(0).unwrap().resyncs,
            1,
            "the tick resynced"
        );
        assert!(link.state > 0, "a State went out");
        (link.confirm, link.state)
    }

    /// Review P2: an honest client's resync tick (its Confirm, its share of the transfer and
    /// its State's two copies) stays within its closing budget at every K6 size, so an
    /// innocent ballast client is never closed `client_cost` at its own resync.
    #[test]
    fn an_honest_resync_tick_stays_within_the_client_budget() {
        let (k6, k) = k6_ballast().unwrap();
        let players = PlayerCount::new(32).unwrap();
        let lw = l32(&k, k6.declared_step_wu(players));
        let (_, confirm, _) = lockstep_messages().unwrap();
        let full_chunks = 3 * aead_wu(1_173).unwrap();
        let last_chunk = aead_wu(4_370 - 3 * 1_159 + 14).unwrap();
        let honest = confirm
            + aead_wu(unreliable_plaintext(confirm).unwrap()).unwrap()
            + full_chunks
            + last_chunk
            + 2 * k.state_msg_v2.div_ceil(16)
            + aead_wu(PLAINTEXT_CEILING).unwrap();
        assert!(
            honest <= lw.client_budget,
            "{honest} > {}",
            lw.client_budget
        );
        // Against the real server: its own tick, with both copies C13's shared send no longer makes.
        let (real_confirm, real_state) = real_resync_tick(k6);
        assert!(real_confirm <= confirm, "{real_confirm} > {confirm}");
        assert!(
            real_state <= k.state_msg_v2,
            "{real_state} > {}",
            k.state_msg_v2
        );
        let real = real_confirm
            + aead_wu(unreliable_plaintext(real_confirm).unwrap()).unwrap()
            + full_chunks
            + last_chunk
            + 2 * real_state.div_ceil(16)
            + aead_wu(PLAINTEXT_CEILING).unwrap();
        assert!(real <= lw.client_budget, "{real} > {}", lw.client_budget);
    }

    /// Review P6: inbound work is enforced by its bucket, not the closing meter, so a client
    /// at its inbound cap after a 50 ms late tick (three refills at once) is not closed.
    #[test]
    fn a_late_tick_never_closes_a_client_within_its_cap() {
        let a = Arena::new();
        let mut st = a.create(1, PlayerCount::new(32).unwrap()).unwrap();
        for p in st.players_mut() {
            p.score = u32::MAX;
        }
        let lw = l32(&lockstep_sizes(&a, &st).unwrap(), 664);
        assert_eq!(
            lw.client_budget,
            lw.client_out + lw.client_state_queued + lw.challenge
        );
        let late_inbound = inbound_wu(AEAD_RULE, 4 * INBOUND_BYTES_PER_TICK).unwrap();
        assert!(
            late_inbound > lw.inbound_no_burst,
            "the late tick does bring more inbound"
        );
    }

    /// Review C1: the worst tick carries SPEC §5's "catch-up at its per-iteration cap": that
    /// many steps, the hash tick, every client, and one State queued.
    #[test]
    fn the_worst_tick_carries_the_catch_up_iteration() {
        let a = Arena::new();
        let st = a.create(1, PlayerCount::new(32).unwrap()).unwrap();
        let lw = l32(&lockstep_sizes(&a, &st).unwrap(), 664);
        assert_eq!(lw.catch_up_iteration, 4 * 664 + lw.hash_tick);
        assert_eq!(
            lw.worst_tick,
            lw.catch_up_iteration
                + 32 * (lw.inbound + lw.client_out + lw.challenge)
                + lw.client_state_queued
        );
    }

    /// Review P1: a sliced resync must finish its clone, encode and hash within one hash
    /// interval; at the development PC's informative share ballast-k6 does not at L32's 30,
    /// and is refused, typed; ballast-64k is admitted.
    #[test]
    fn sliced_admission_needs_the_fold_within_one_hash_interval() {
        let (_, k) = k6_ballast().unwrap();
        let small = Ballast::for_max_len(BALLAST_SMALL_BYTES).unwrap();
        let s = small.state_codec().max_len() as u64;
        let interval = NonZeroU32::new(30).unwrap();
        assert_eq!(
            sliced_admission(k.state_max_len, interval, DEV_PC_SHARE_WU),
            Err(StateAdmission::SlicesExceedHashInterval {
                slices: 40,
                interval: 30
            })
        );
        assert_eq!(sliced_admission(s, interval, DEV_PC_SHARE_WU), Ok(3));
        assert_eq!(
            sliced_admission(k.state_max_len, interval, 0),
            Err(StateAdmission::NoShare)
        );
    }

    /// C15v2: a sliced session reserves the clone a whole one does not, and each reserves the pinned
    /// generation per client, the fault copy, and its identity records.
    #[test]
    fn the_session_reserves_each_part_c15v2_names() {
        let (k6, k) = k6_ballast().unwrap();
        let sliced = lockstep_session_parts(&k6).unwrap();
        let arena = lockstep_session_parts(&Arena::new()).unwrap();
        assert_eq!(sliced.clone, k6.max_state_mem_bytes());
        assert_eq!(arena.clone, 0);
        assert_eq!(sliced.fault_copy, k6.max_state_mem_bytes());
        // A body's Rc: 1,048,496 B at ballast-k6, what conn's own figure pins too (M2-E17).
        assert_eq!(pinned_generation_bytes(93, 1_048_474), 1_048_496);
        assert_eq!(sliced.pinned, 32 * 1_048_496);
        assert_eq!(k.state_max_len, 1_048_474);
        // SPEC §5: a bundle keeps the generation from before its mismatch, by reference (C13).
        assert!(sliced.bundles < k.state_max_len / 100);
        assert_eq!(sliced.bundle_bodies, 32 * 1_048_496);
        assert_eq!(
            arena.pinned,
            32 * 720,
            "the model holds its generation at the arena too"
        );
        let c = l32_config_v2(&k6, MAX_PLAYERS).unwrap();
        assert_eq!(
            connection_config(&c).unwrap().max_server_to_client,
            u32::try_from(k.state_msg_v2).unwrap(),
            "the config's worst State is the record's measured one"
        );
        let c = l32_config_v2(&Arena::new(), MAX_PLAYERS).unwrap();
        assert_eq!(connection_config(&c).unwrap().max_server_to_client, 789);
    }

    /// M2-E17: the shard's map roots come off the budget before any session fits.
    #[test]
    fn a_shard_counts_its_map_roots_before_its_sessions() {
        let room = SHARD_MEMORY_BYTES - shard_map_bytes();
        assert_eq!(sessions_fitting(room).unwrap(), 1);
        assert_eq!(sessions_fitting(room + 1).unwrap(), 0);
    }

    #[test]
    fn grouping() {
        assert_eq!(n(0), "0");
        assert_eq!(n(999), "999");
        assert_eq!(n(1_000), "1,000");
        assert_eq!(n(1_048_576), "1,048,576");
    }

    #[test]
    fn arithmetic_refuses_rather_than_saturates() {
        assert_eq!(add(u64::MAX, 1), Err(DstError::BudgetArithmetic));
        assert_eq!(mul(u64::MAX, 2), Err(DstError::BudgetArithmetic));
        assert_eq!(div_ceil(1, 0), Err(DstError::BudgetArithmetic));
        assert_eq!(copy_wu(17), Ok(2));
        assert_eq!(ms_tenths(1_048_576, 262_144).unwrap(), "4000.0 ms");
    }

    #[test]
    fn the_k6_ballast_is_the_largest_that_fits() {
        let (sim, sizes) = k6_ballast().unwrap();
        assert!(sizes.state_msg_v2 <= u64::from(MAX_MESSAGE));
        let next = Ballast::new(sim.props() + 1).unwrap();
        let s = lockstep_sizes(&next, &next.create_widest(1).unwrap()).unwrap();
        assert!(s.state_msg_v2 > u64::from(MAX_MESSAGE));
        assert_eq!(
            sizes.state_widest, sizes.state_max_len,
            "the widest state is the declared maximum"
        );
    }
}
