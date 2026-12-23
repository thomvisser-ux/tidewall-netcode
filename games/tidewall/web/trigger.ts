/** A held button: the press itself acts once, and holding it repeats only while the barrage is on. */
export const REPEAT_MS = 100;
const FIRST_REPEAT_MS = 200;

export class Trigger {
  private nextAt: number | undefined;

  press(now: number): void {
    this.nextAt = now + FIRST_REPEAT_MS;
  }

  release(): void {
    this.nextAt = undefined;
  }

  /** Whether to fire again now. `ready`: the barrage is on and a mortar is loaded. */
  poll(now: number, ready: boolean): boolean {
    if (this.nextAt === undefined || now < this.nextAt || !ready) return false;
    this.nextAt = now + REPEAT_MS;
    return true;
  }
}
