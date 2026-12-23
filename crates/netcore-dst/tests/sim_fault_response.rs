//! The lockstep sim-fault response (`docs/m2/design/resilience.md` §3, M2-WP10), as an
//! executable reference for M2-WP15: given a committed row whose step faults, the server
//! finds the culprits, publishes a row that steps cleanly, and stays in step with every
//! client, which steps only the published row.
//!
//! - **Copy on fault only** (review P2). A clean step changes the state, so the search
//!   copies the pre-step state once `step(R)` has faulted (`step` is atomic on fault, so the
//!   state is still the pre-step one then), and restores it after every trial that stepped
//!   cleanly. The no-fault path copies nothing.
//! - **Pair faults** (review P3) are not attributed: the server publishes the all-neutral
//!   row, counts a `fault_substitution`, and ends the session with the sim-fault diagnostic
//!   at the third within 60 s.
//!
//! The sim here is a toy over the response's own interface (`step` on a state and a row),
//! because the reference arena never faults on a valid input: an input of 0xFF faults on
//! its own, and two inputs of 0xFE fault together. Its step is atomic on fault.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    reason = "test harness: a failed expectation is the test failing"
)]

use std::collections::VecDeque;

const NEUTRAL: u8 = 0;
/// One second, µs.
const SECOND: u64 = 1_000_000;
/// resilience.md §3: the session ends at this many `fault_substitution`s ...
const SUBSTITUTIONS_TO_END: usize = 3;
/// ... within this long.
const SUBSTITUTION_WINDOW_US: u64 = 60 * SECOND;

/// The toy sim's state: a running hash of every row stepped, and the tick.
#[derive(Clone, Debug, PartialEq, Eq)]
struct State {
    tick: u32,
    acc: u64,
}

#[derive(Debug, PartialEq, Eq)]
struct Fault;

/// Steps one row. Atomic on fault: a faulting row changes nothing.
fn step(s: &mut State, row: &[u8]) -> Result<(), Fault> {
    if row.contains(&0xFF) || row.iter().filter(|&&i| i == 0xFE).count() >= 2 {
        return Err(Fault);
    }
    for &i in row {
        s.acc = s.acc.wrapping_mul(0x100_0000_01B3) ^ u64::from(i);
    }
    s.tick += 1;
    Ok(())
}

/// What the server does with one committed row.
#[derive(Debug, PartialEq, Eq)]
enum Commit {
    /// Publish this row (the committed one, or it with the culprits' inputs neutral, or all
    /// neutral after a pair fault); close these slots with `sim_culprit`, after a pair fault
    /// too (review V7).
    Publish {
        row: Vec<u8>,
        culprits: Vec<usize>,
        substituted: bool,
    },
    /// The sim faults on the all-neutral row, or pair faults recur: end the session with
    /// `sim_fault`.
    EndSession,
}

/// A sim's step.
type Step = fn(&mut State, &[u8]) -> Result<(), Fault>;

/// The server's fault bookkeeping and work counters.
#[derive(Debug)]
struct Server {
    sim: Step,
    state: Option<State>,
    substitutions: VecDeque<u64>,
    steps: usize,
    copies: usize,
    restores: usize,
}

impl Server {
    fn step(&mut self, s: &mut State, row: &[u8]) -> Result<(), Fault> {
        self.steps += 1;
        (self.sim)(s, row)
    }

    /// resilience.md §3, the lockstep server committing `row` at `now`.
    fn commit(&mut self, now: u64, row: &[u8]) -> Commit {
        let mut state = self.state.take().unwrap();
        // 1. The committed row. Clean: publish it; nothing was copied.
        if self.step(&mut state, row).is_ok() {
            self.state = Some(state);
            return Commit::Publish {
                row: row.to_vec(),
                culprits: Vec::new(),
                substituted: false,
            };
        }
        // Faulted, so the state is still the pre-step one: copy it once.
        let pre = state.clone();
        self.copies += 1;
        // 2. The all-neutral row. A fault there is the sim's own.
        let neutral = vec![NEUTRAL; row.len()];
        if self.step(&mut state, &neutral).is_err() {
            self.state = Some(state);
            return Commit::EndSession;
        }
        state.clone_from(&pre);
        self.restores += 1;
        // 3. Each non-neutral input alone, from the pre-step state each time.
        let mut culprits = Vec::new();
        for (p, &input) in row.iter().enumerate() {
            if input == NEUTRAL {
                continue;
            }
            let mut trial = neutral.clone();
            trial[p] = input;
            if self.step(&mut state, &trial).is_err() {
                culprits.push(p);
            } else {
                state.clone_from(&pre);
                self.restores += 1;
            }
        }
        // 4. The committed row with the culprits neutral.
        let mut published = row.to_vec();
        for &p in &culprits {
            published[p] = NEUTRAL;
        }
        if self.step(&mut state, &published).is_ok() {
            self.state = Some(state);
            return Commit::Publish {
                row: published,
                culprits,
                substituted: false,
            };
        }
        // A fault that needs two inputs together: not attributed. Publish all-neutral,
        // which stepped cleanly from this same state in 2, and count it.
        self.step(&mut state, &neutral).unwrap();
        self.state = Some(state);
        while self
            .substitutions
            .front()
            .is_some_and(|&t| now - t >= SUBSTITUTION_WINDOW_US)
        {
            self.substitutions.pop_front();
        }
        self.substitutions.push_back(now);
        if self.substitutions.len() >= SUBSTITUTIONS_TO_END {
            return Commit::EndSession;
        }
        Commit::Publish {
            row: neutral,
            culprits,
            substituted: true,
        }
    }
}

fn start_with(sim: Step) -> (Server, State) {
    let s0 = State { tick: 0, acc: 7 };
    (
        Server {
            sim,
            state: Some(s0.clone()),
            substitutions: VecDeque::new(),
            steps: 0,
            copies: 0,
            restores: 0,
        },
        s0,
    )
}

fn start() -> (Server, State) {
    start_with(step)
}

/// Every published row steps cleanly on the client, and the server's state equals the
/// client's after each commit, culprit searches included (review P2).
#[test]
fn the_server_stays_in_step_through_a_culprit_search() {
    let (mut server, mut client) = start();
    let rows: [&[u8]; 6] = [
        &[1, 2, 3, 4],
        &[1, 0xFF, 3, 4],    // slot 1 alone faults
        &[5, 6, 7, 8],       // clean again
        &[0xFF, 2, 0xFF, 4], // two culprits
        &[9, 9, 9, 9],
        &[0xFF, 0xFF, 0xFF, 0xFF], // every slot a culprit
    ];
    let mut closed = Vec::new();
    for (k, row) in rows.iter().enumerate() {
        let before = (server.copies, server.restores);
        match server.commit(k as u64 * 16_667, row) {
            Commit::Publish {
                row: published,
                culprits,
                substituted,
            } => {
                assert!(!substituted);
                step(&mut client, &published).expect("a published row steps cleanly");
                closed.extend(culprits);
            }
            Commit::EndSession => panic!("no pair fault and no sim fault here"),
        }
        assert_eq!(server.state.as_ref(), Some(&client), "after row {k}");
        if !row.contains(&0xFF) {
            assert_eq!(
                (server.copies, server.restores),
                before,
                "the no-fault path copies nothing"
            );
        }
    }
    assert_eq!(closed, vec![1, 0, 2, 0, 1, 2, 3]);
    assert_eq!(client.tick, 6);
}

/// The control: a search that does not restore the state between trials (the reviewed
/// design's step 2 and 3) leaves the server ahead of its clients.
#[test]
fn without_the_restore_the_server_diverges() {
    let pre = State { tick: 0, acc: 7 };
    let row = [1, 0xFF, 3, 4];
    let mut server = pre.clone();
    assert!(step(&mut server, &row).is_err());
    // Step 2's all-neutral row and step 3's clean trials, with no restore.
    step(&mut server, &[0, 0, 0, 0]).unwrap();
    step(&mut server, &[1, 0, 0, 0]).unwrap();
    step(&mut server, &[0, 0, 3, 0]).unwrap();
    step(&mut server, &[0, 0, 0, 4]).unwrap();
    step(&mut server, &[1, 0, 3, 4]).unwrap();
    let mut client = pre;
    step(&mut client, &[1, 0, 3, 4]).unwrap();
    assert_ne!(server, client);
}

/// The work a fault costs is bounded: at most players + 4 steps (the committed row, the
/// all-neutral row, one trial per player, the substitute, and the all-neutral row again
/// after a pair fault), one copy and players + 1 restores per faulting tick.
#[test]
fn a_fault_costs_at_most_players_plus_four_steps() {
    for row in [
        vec![0xFF, 2, 3, 4],
        vec![0xFF, 0xFF, 0xFF, 0xFF],
        vec![1, 2, 0xFE, 0xFE],
        vec![0xFF, 1, 1, 1],
    ] {
        let (mut server, _) = start();
        server.commit(0, &row);
        let players = row.len();
        assert!(
            server.steps <= players + 4,
            "{row:?}: {} steps",
            server.steps
        );
        assert_eq!(server.copies, 1);
        assert!(server.restores <= players + 1);
    }
}

/// A pair fault blames nobody: the all-neutral row is published, no slot is closed, and the
/// third such substitution within 60 s ends the session (review P3). One outside the window
/// does not.
#[test]
fn recurring_pair_faults_end_the_session() {
    let (mut server, mut client) = start();
    let pair = [1, 0xFE, 0xFE, 4];
    for k in 0..2 {
        match server.commit(k * 10 * SECOND, &pair) {
            Commit::Publish {
                row,
                culprits,
                substituted,
            } => {
                assert!(substituted);
                assert!(culprits.is_empty(), "a pair fault blames nobody");
                assert_eq!(row, vec![NEUTRAL; 4]);
                step(&mut client, &row).unwrap();
                assert_eq!(server.state.as_ref(), Some(&client));
            }
            Commit::EndSession => panic!("ended at substitution {k}"),
        }
    }
    // At 70 s both earlier substitutions (0 s and 10 s) have left the 60 s window, so this
    // is the first in it again, and 71 s the second; 72 s is the third and ends the session.
    for t in [70, 71] {
        assert!(matches!(
            server.commit(t * SECOND, &pair),
            Commit::Publish {
                substituted: true,
                ..
            }
        ));
    }
    assert_eq!(server.commit(72 * SECOND, &pair), Commit::EndSession);
}

/// A row with both a single-input culprit and a pair fault (review V7): the pair is not
/// attributed and the all-neutral row is published, but the culprit, whose input faulted
/// alone, is still closed.
#[test]
fn a_culprit_beside_a_pair_fault_is_still_closed() {
    let (mut server, mut client) = start();
    match server.commit(0, &[0xFF, 0xFE, 0xFE, 4]) {
        Commit::Publish {
            row,
            culprits,
            substituted,
        } => {
            assert!(substituted, "the pair is not attributed");
            assert_eq!(culprits, vec![0], "the single-input culprit is closed");
            assert_eq!(row, vec![NEUTRAL; 4]);
            step(&mut client, &row).unwrap();
            assert_eq!(server.state.as_ref(), Some(&client));
        }
        Commit::EndSession => panic!("one substitution does not end the session"),
    }
}

/// A fault on the all-neutral row is the sim's own: the session ends at once, and no
/// culprit is searched for.
#[test]
fn a_fault_on_the_neutral_row_ends_the_session() {
    /// A sim bug: every step faults, whatever the row.
    fn broken(_: &mut State, _: &[u8]) -> Result<(), Fault> {
        Err(Fault)
    }
    let (mut server, _) = start_with(broken);
    assert_eq!(server.commit(0, &[1, 2, 3]), Commit::EndSession);
    assert_eq!(
        server.steps, 2,
        "the committed row and the all-neutral row only"
    );
}
