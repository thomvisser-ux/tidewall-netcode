//! Positive controls for the exit 9 sim: a checker that reads nothing agrees with a working
//! scheduler, so each predicate is shown to fire on a scheduler that breaks it.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    reason = "test harness: a failed expectation is the test failing"
)]

mod sim;

use std::num::NonZeroU64;

use netcore_proto::reliable::{
    Core, FlushConfig, FlushScheduler, PacketPlan, PollError, Received, Scheduler, SchedulerStats,
};
use netcore_proto::{SendBudget, Time};
use sim::{Mode, Side, empty_rule_violation, load_rows, run, run_with};

/// What a control does on top of the flush scheduler.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Fault {
    /// Resends the lowest pending fragment at every poll the inner scheduler declines.
    Eager,
    /// Sends nothing from 200 ms to 400 ms.
    Mute,
    /// Adds an empty packet at every poll the inner scheduler declines.
    Chatty,
    /// Counts a timeout at every poll without backing RTO off.
    Liar,
    /// Once a timeout has occurred, adds a packet carrying the lowest pending fragment at
    /// every poll the inner scheduler declines: a window poured into the collapse.
    Burst,
}

struct Control {
    inner: FlushScheduler,
    fault: Fault,
    lies: u64,
}

impl Scheduler for Control {
    fn poll_packet(
        &mut self,
        core: &mut Core,
        now: Time,
        budget: &mut SendBudget,
        out: &mut [u8],
    ) -> Result<Option<usize>, PollError> {
        let muted = (200_000..400_000).contains(&now.as_micros());
        if self.fault == Fault::Mute && muted {
            return Ok(None);
        }
        let got = self.inner.poll_packet(core, now, budget, out)?;
        if got.is_some() {
            return Ok(got);
        }
        match self.fault {
            Fault::Eager => {
                let low = u32::try_from(core.lowest_unreleased()).unwrap();
                if core.sent() > 0 && core.fragment(low).is_some() && core.sent() < 20_000 {
                    let mut plan = PacketPlan::new();
                    plan.push_fragment(low)?;
                    return Ok(Some(core.write_packet(&plan, out)?.1));
                }
                Ok(None)
            }
            Fault::Chatty if core.sent() < 20_000 && now.as_micros().is_multiple_of(50_000) => {
                Ok(Some(core.write_packet(&PacketPlan::new(), out)?.1))
            }
            Fault::Burst if self.inner.stats().timeouts > 0 && core.sent() < 20_000 => {
                let low = u32::try_from(core.lowest_unreleased()).unwrap();
                if core.fragment(low).is_none() {
                    return Ok(None);
                }
                let mut plan = PacketPlan::new();
                plan.push_fragment(low)?;
                Ok(Some(core.write_packet(&plan, out)?.1))
            }
            Fault::Liar => {
                self.lies += 1;
                Ok(None)
            }
            _ => Ok(None),
        }
    }

    fn next_deadline(&self, core: &Core) -> Option<Time> {
        let d = self.inner.next_deadline(core)?;
        if self.fault == Fault::Mute && (200_000..400_000).contains(&d.as_micros()) {
            return Some(Time::from_micros(400_000));
        }
        Some(d)
    }

    fn on_receive(&mut self, core: &Core, received: &Received) {
        self.inner.on_receive(core, received);
    }

    fn stats(&self) -> SchedulerStats {
        let mut s = self.inner.stats();
        s.timeouts += self.lies;
        s
    }
}

fn violations(row: &str, fault: Fault) -> Vec<String> {
    let r = load_rows().into_iter().find(|r| r.name == row).unwrap();
    let o = run_with(&r, Mode::Clean, |core: &Core, side: &Side| Control {
        inner: FlushScheduler::new(
            FlushConfig::new(NonZeroU64::new(side.flush_us).unwrap()),
            core,
            Time::ZERO,
        )
        .unwrap(),
        fault,
        lies: 0,
    });
    o.violations
}

fn fires(row: &str, fault: Fault, tag: &str) {
    let v = violations(row, fault);
    assert!(
        v.iter().any(|m| m.contains(tag)),
        "{fault:?} on {row}: no {tag} violation in {v:?}"
    );
}

#[test]
fn the_unmodified_scheduler_is_clean() {
    let r = load_rows()
        .into_iter()
        .find(|r| r.name == "b-33ms")
        .unwrap();
    assert_eq!(run(&r, Mode::Clean).violations, Vec::<String>::new());
}

#[test]
fn early_retransmission_trips_s9_1_and_s9_4() {
    fires("d", Fault::Eager, "S9(1)");
    fires("d", Fault::Eager, "S9(4)");
}

#[test]
fn silence_trips_s7() {
    fires("b-33ms", Fault::Mute, "S7");
}

#[test]
fn extra_empty_packets_trip_the_empty_packet_rule() {
    fires("h", Fault::Chatty, "empty-packet rule");
}

#[test]
fn a_timeout_without_backoff_trips_s9_4() {
    fires("b-33ms", Fault::Liar, "S9(4)");
}

#[test]
fn a_window_during_the_collapse_trips_the_collapse_predicate() {
    // (d): the 2.5 s RTT outlasts the 1 s initial RTO, so the first window times out.
    fires("d", Fault::Burst, "collapse");
}

/// Review finding C3: windows near the start of a run. Empty packets at 0 and 10 ms with a
/// receipt only at 50 ms break the rule in [−89.999 ms, 10.001 ms), which a checker that
/// clamps window starts to 0 (and so counts the receipt) misses.
#[test]
fn the_empty_packet_rule_sees_windows_starting_before_zero() {
    assert!(empty_rule_violation(&[0, 10_000], &[50_000], 100_000).is_some());
    // Controls on the other side: the receipt inside the window, or the empties apart.
    assert!(empty_rule_violation(&[0, 10_000], &[5_000], 100_000).is_none());
    assert!(empty_rule_violation(&[0, 100_000], &[], 100_000).is_none());
}
