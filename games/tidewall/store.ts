import { mkdirSync, readFileSync, readdirSync, statSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { FeedError } from './feed.ts';
import { MAX_REPLAY_BYTES, readReplay, type Replay } from './replay.ts';

/** Replay files on this PC, named by when the match ended. */
const NAME = /^\d{4}-\d{2}-\d{2}T\d{2}-\d{2}-\d{2}-\d{3}\.twr$/;

export class ReplayStore {
  private readonly dir: string;
  private readonly simId: Uint8Array;

  constructor(dir: string, simId: Uint8Array) {
    [this.dir, this.simId] = [dir, simId];
  }

  /** Returns the file's path. A colon cannot be in a Windows file name. */
  save(file: Uint8Array, at: Date): string {
    mkdirSync(this.dir, { recursive: true });
    const path = join(this.dir, `${at.toISOString().slice(0, -1).replaceAll(':', '-').replace('.', '-')}.twr`);
    writeFileSync(path, file, { flag: 'wx' });
    return path;
  }

  newestPath(): string | null {
    let names: string[];
    try {
      names = readdirSync(this.dir);
    } catch (e) {
      if (e instanceof Error && 'code' in e && e.code === 'ENOENT') return null;
      throw e;
    }
    const newest = names.filter((n) => NAME.test(n)).sort().at(-1);
    return newest === undefined ? null : join(this.dir, newest);
  }

  /** Throws FeedError for a file that is not a replay of these rules. */
  read(path: string): Replay {
    const { size } = statSync(path);
    if (size > MAX_REPLAY_BYTES) throw new FeedError('too_long', `a replay of ${size} bytes`);
    return readReplay(readFileSync(path), this.simId);
  }
}
