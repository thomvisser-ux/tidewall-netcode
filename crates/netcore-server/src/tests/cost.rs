//! M2-WP19 Done (6): the cost ceilings, through the shard.
//! - **`session_cost`**: a sim whose own work is over its declaration ends its session; every client
//!   closes `session_cost`, and another session on the shard runs on.
//! - **The attribution**: one client's input over the ceiling is a single culprit, closed
//!   `sim_culprit` and refused for the session; its session's other client runs on.
//! - **`client_cost`**: a tick whose work for one client passes its per-client budget closes that
//!   client alone; an honest tick closes nobody.
//!
//! The lockstep sessions are real (`netcore_lockstep`'s v2 server) over real handshakes; their
//! clients' Inputs are written by the test.

use netcore_base::codec::Writer;
use netcore_lockstep::wire::v2::{InputsV2, encode_inputs_v2};
use netcore_proto::conn::Reliability;
use netcore_proto::link::{AllocationId, PlayerId};
use netcore_proto::wire::v2::RefuseReason;
use netcore_sim::SimId;

use super::rig::{Cmd, Outcome, Peer, Rig, SIM, id};
use super::toy::{BROKEN, Bytes, NEUTRAL, OVER, TICK_US, TOY, params, rig};

fn join(rig: &mut Rig, a: AllocationId, who: PlayerId, sim: SimId) -> Peer {
    let mut p = rig.attempt(a, who, sim);
    assert_eq!(rig.exchange(&mut p, a, who), Outcome::Connected);
    p
}

/// Sends `inputs` from tick `start`, epoch 0, and delivers them.
fn send_inputs(rig: &mut Rig, p: &mut Peer, start: u64, inputs: &[u8]) {
    let mut b = vec![0_u8; 256];
    let mut w = Writer::new(&mut b);
    encode_inputs_v2(
        &Bytes,
        &mut w,
        &InputsV2 {
            start_low: (start & 0xFFFF) as u16,
            confirmed_low: None,
            inputs,
            epoch: 0,
            hash: None,
        },
    )
    .unwrap();
    let msg = w.written().unwrap().to_vec();
    p.conn.send(Reliability::Unreliable, &msg).unwrap();
    for _ in 0..4 {
        rig.advance_with(2_000, p);
    }
}

#[test]
fn a_single_culprits_overrun_closes_it_sim_culprit_and_its_session_runs_on() {
    let mut rig = rig();
    let a = rig.allocate_params(TOY, params()).unwrap();
    rig.advance(TICK_US);
    let mut culprit = join(&mut rig, a, id(1), TOY);
    let _other = join(&mut rig, a, id(2), TOY);
    let head = rig.shard.session_tick(a).unwrap_or(0);
    let mut row = [NEUTRAL; 8];
    row[3] = OVER;
    send_inputs(&mut rig, &mut culprit, head + 2, &row);
    for _ in 0..30 {
        rig.advance(TICK_US);
    }
    // Attributed: the culprit alone is closed and refused for the session.
    assert_eq!(rig.conn_of(a, id(1)), None);
    assert!(rig.conn_of(a, id(2)).is_some());
    assert_eq!(
        rig.shard.identity_record(&a, &id(1)).unwrap().refused,
        Some(crate::admission::Refusal::SimCulprit)
    );
    assert_eq!(
        rig.connect_sim(a, id(1), TOY),
        Outcome::Refused(RefuseReason::IdentityRefused)
    );
    let s = rig.shard.signals();
    assert_eq!(s.session_ends.session_cost, 0);
    assert!(rig.shard.hosts(a));
    assert!(
        rig.shard.session_tick(a).unwrap() > head + 10,
        "the session ran on"
    );
}

#[test]
fn a_neutral_row_over_its_declaration_ends_the_session_session_cost_and_no_other() {
    let mut rig = rig();
    let other = rig.allocate(SIM, 2).unwrap();
    assert_eq!(rig.connect(other, id(9)), Outcome::Connected);
    let a = rig.allocate_params(BROKEN, params()).unwrap();
    let _p = join(&mut rig, a, id(1), BROKEN);
    let _q = join(&mut rig, a, id(2), BROKEN);
    for _ in 0..6 {
        rig.advance(TICK_US);
    }
    let s = rig.shard.signals();
    assert_eq!(s.session_ends.session_cost, 1);
    assert_eq!(s.ticks_over_ceiling, 1);
    assert!(!rig.shard.hosts(a));
    assert_eq!(rig.shard.connections_of(a).count(), 0);
    // The other session, scripted, runs on with its client.
    assert!(rig.shard.hosts(other));
    assert!(rig.conn_of(other, id(9)).is_some());
    // Control: the same sim unbroken runs on (the test above), so the end was the overrun's.
}

#[test]
fn a_tick_over_one_clients_budget_closes_that_client_alone() {
    let mut rig = Rig::new(64);
    let a = rig.allocate(SIM, 2).unwrap();
    assert_eq!(rig.connect(a, id(1)), Outcome::Connected);
    assert_eq!(rig.connect(a, id(2)), Outcome::Connected);
    // Control: an honest tick's few small sends close nobody.
    rig.script(0, |s| s.commands.push_back(Cmd::Flood(id(2), 40, 2)));
    rig.advance(1_000);
    assert_eq!(rig.shard.signals().client_cost, 0);
    // Twenty 1,000 B messages in one tick: far past a budget of a few thousand wu.
    rig.script(0, |s| s.commands.push_back(Cmd::Flood(id(1), 1_000, 20)));
    rig.advance(1_000);
    let s = rig.shard.signals();
    assert_eq!(s.client_cost, 1);
    assert_eq!(s.ticks_over_ceiling, 1);
    assert_eq!(rig.conn_of(a, id(1)), None);
    assert!(rig.conn_of(a, id(2)).is_some());
    assert!(rig.shard.hosts(a));
    // C13: a client_cost close is no refusal; the identity may come back.
    assert_eq!(rig.connect(a, id(1)), Outcome::Connected);
}

#[test]
fn the_seals_of_a_clients_datagrams_count_against_its_budget() {
    let mut rig = Rig::new(64);
    let a = rig.allocate(SIM, 2).unwrap();
    assert_eq!(rig.connect(a, id(1)), Outcome::Connected);
    // 2,500 B of encode is under the budget alone; their datagrams' seals take the tick over it.
    rig.script(0, |s| s.commands.push_back(Cmd::Flood(id(1), 500, 5)));
    rig.advance(1_000);
    assert_eq!(
        rig.script(0, |s| s.sends.iter().filter(|r| r.is_ok()).count()),
        5
    );
    // The encode alone left it open; the chunks go at the next flush, inside the same tick.
    assert_eq!(rig.shard.signals().client_cost, 0);
    for _ in 0..6 {
        rig.advance(1_000);
    }
    assert_eq!(rig.shard.signals().client_cost, 1);
    assert_eq!(rig.conn_of(a, id(1)), None);
}

#[test]
fn a_join_whose_work_passes_the_budget_closes_that_client() {
    let mut rig = Rig::new(64);
    let a = rig.allocate(SIM, 2).unwrap();
    assert_eq!(rig.connect(a, id(1)), Outcome::Connected);
    rig.script(0, |s| s.join_flood = Some((1_000, 20)));
    let mut p = rig.attempt(a, id(2), SIM);
    rig.exchange(&mut p, a, id(2));
    // Closed at the join itself: none of the flood ever left.
    assert_eq!(p.delivered, 0);
    assert_eq!(rig.shard.signals().client_cost, 1);
    assert_eq!(rig.conn_of(a, id(2)), None);
    assert!(rig.conn_of(a, id(1)).is_some());
}

/// Review SC1: a client that moves its path to another client's address must not bill that client.
/// The seal of each datagram is charged to the connection the endpoint sent it for, never looked up
/// by its destination.
#[test]
fn a_client_migrating_to_anothers_address_bills_its_own_meter_not_the_victims() {
    let mut rig = Rig::new(64);
    let a = rig.allocate(SIM, 2).unwrap();
    let mut victim = rig.attempt(a, id(1), SIM);
    assert_eq!(rig.exchange(&mut victim, a, id(1)), Outcome::Connected);
    let mut spoofer = rig.attempt(a, id(2), SIM);
    assert_eq!(rig.exchange(&mut spoofer, a, id(2)), Outcome::Connected);
    let victim_conn = rig.conn_of(a, id(1)).unwrap();
    let spoofer_conn = rig.conn_of(a, id(2)).unwrap();
    // Settle both, then start a fresh tick.
    rig.advance(20_000);
    let before = rig.shard.meter_spent(victim_conn).unwrap();
    // The spoofer's next datagram comes from the victim's address: the endpoint moves its path there,
    // and what it sends that connection goes to the victim's address.
    spoofer.addr = victim.addr;
    // Enough bytes from the new address that H.9's 3x budget lets the server send there.
    let mut queued = 0;
    for _ in 0..4 {
        if spoofer
            .conn
            .send(netcore_proto::conn::Reliability::Reliable, &[7_u8; 1_000])
            .is_ok()
        {
            queued += 1;
        }
    }
    assert!(queued >= 1);
    rig.script(0, |s| s.commands.push_back(Cmd::Flood(id(2), 200, 4)));
    rig.advance(1_000);
    for _ in 0..4 {
        rig.round(&mut spoofer);
    }
    assert_eq!(
        rig.shard.endpoint_for_test().path(spoofer_conn),
        Some(victim.addr)
    );
    // The victim's meter did not move, and it is still connected.
    assert_eq!(rig.shard.meter_spent(victim_conn), Some(before));
    assert_eq!(rig.conn_of(a, id(1)), Some(victim_conn));
    // The control: the server did send that connection datagrams at the victim's address.
    assert!(rig.shard.meter_spent(spoofer_conn).unwrap_or(0) > 0);
}
