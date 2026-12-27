import type { Socket } from 'node:net';

export interface StatsSnapshot {
  activeConns: number;
  totalConns: number;
  bytesIn: number;
  bytesOut: number;
  reconnects: number;
  errors: number;
  idlePoolSize: number;
  activeSessions?: number;
}

export class StatsCounter {
  activeConns = 0;
  totalConns = 0;
  bytesIn = 0;
  bytesOut = 0;
  reconnects = 0;
  errors = 0;
  idlePoolSize = 0;
  activeSessions: number | undefined;

  snapshot(): StatsSnapshot {
    const snap: StatsSnapshot = {
      activeConns: this.activeConns,
      totalConns: this.totalConns,
      bytesIn: this.bytesIn,
      bytesOut: this.bytesOut,
      reconnects: this.reconnects,
      errors: this.errors,
      idlePoolSize: this.idlePoolSize,
    };
    if (this.activeSessions !== undefined) {
      snap.activeSessions = this.activeSessions;
    }
    return snap;
  }
}

export function bridgeSockets(a: Socket, b: Socket, stats: StatsCounter, onDone?: () => void): void {
  let closed = false;
  stats.activeConns += 1;
  stats.totalConns += 1;

  const finish = (): void => {
    if (closed) return;
    closed = true;
    stats.activeConns = Math.max(0, stats.activeConns - 1);
    if (!a.destroyed) a.destroy();
    if (!b.destroyed) b.destroy();
    onDone?.();
  };

  a.setNoDelay(true);
  b.setNoDelay(true);

  a.on('data', (chunk: Buffer) => {
    stats.bytesIn += chunk.length;
  });
  b.on('data', (chunk: Buffer) => {
    stats.bytesOut += chunk.length;
  });

  a.on('error', () => {
    stats.errors += 1;
    finish();
  });
  b.on('error', () => {
    stats.errors += 1;
    finish();
  });
  a.on('close', finish);
  b.on('close', finish);

  a.pipe(b);
  b.pipe(a);
}
