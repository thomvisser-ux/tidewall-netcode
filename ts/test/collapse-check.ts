/**
 * C-E8's collapse trace predicate, on the sender: after the timeout count rises, until a
 * fragment-carrying sender packet sent from that call on is acknowledged, at most one
 * fragment-carrying sender packet is in flight (neither acknowledged nor declared lost).
 *
 * This mirrors the Rust sim's `CollapseCheck` (crates/netcore-proto/tests/sim/mod.rs) exactly.
 * A trace cannot see the scheduler's own loss declarations, so it bounds them below: a packet P is
 * still in flight when another fragment-carrying packet goes out unless P was acknowledged or at
 * least B has passed since P was sent, where B is the smallest RTO the stats reported from the call
 * that sent P to the call that sends the new one (the RTO read after a call that backed off counts
 * at half, since that call may have used the RTO before its doubling). C6 declares loss at RTO plus
 * a grace, so a conforming scheduler never sends inside B, and a burst of a window during a collapse
 * always does. A probe declared lost is never acknowledged, so the bound, not an acknowledgement, is
 * what lets C-E31's first transmission follow a lost probe with the timeout count unchanged.
 */
export class CollapseCheck {
  /** Per sender poll call: the RTO read after it, in ms, adjusted as above. */
  private readonly rtoFloor: number[] = [];
  /** The sender's fragment-carrying packets not known acknowledged, oldest first. */
  private unacked: { seq: number; at: number; call: number }[] = [];
  /** Every fragment-carrying sender seq. */
  private readonly fragmentSeqs = new Set<number>();
  /** While a collapse lasts, the first seq sent from the call whose timeout began it. */
  private from: number | null = null;

  /** Whether a collapse is in progress. */
  get collapsing(): boolean {
    return this.from !== null;
  }

  /**
   * After each sender poll call: its RTO reading (ms), whether the timeout count rose, and the seq
   * the call sent (or would send next).
   */
  onCall(rtoMs: number, rose: boolean, firstSeq: number): void {
    this.rtoFloor.push(rose ? rtoMs / 2 : rtoMs);
    if (rose && this.from === null) this.from = firstSeq;
  }

  /** A fragment-carrying sender packet goes out at `now` (ms); returns a violation, if any. */
  onFragmentPacket(seq: number, now: number): string | null {
    const call = this.rtoFloor.length - 1;
    if (call < 0) throw new Error('CollapseCheck: a packet before any call');
    this.fragmentSeqs.add(seq);
    this.unacked = this.unacked.filter((p) => p.at + 60_000 >= now);
    let violation: string | null = null;
    if (this.from !== null) {
      // Walk the unacknowledged packets newest first, widening the RTO minimum.
      let floor = this.rtoFloor[call]!;
      let next = call;
      for (let i = this.unacked.length - 1; i >= 0; i--) {
        const p = this.unacked[i]!;
        while (next > p.call) {
          next--;
          floor = Math.min(floor, this.rtoFloor[next]!);
        }
        if (now < p.at + floor) {
          violation = `collapse: fragment-carrying seq ${seq} at ${now} ms while seq ${p.seq} (sent ${p.at}, RTO floor ${floor}) was in flight`;
          break;
        }
      }
    }
    this.unacked.push({ seq, at: now, call });
    return violation;
  }

  /** A sender seq was acknowledged. */
  onAck(seq: number): void {
    this.unacked = this.unacked.filter((p) => p.seq !== seq);
    if (this.fragmentSeqs.has(seq) && this.from !== null && seq >= this.from) this.from = null;
  }
}
