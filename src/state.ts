import { mkdirSync, readFileSync, renameSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { NeatFrpError, getErrnoCode } from './errors.js';
import type { RegisteredProxy } from './protocol.js';
import type { StatsSnapshot } from './stats.js';

export type RuntimeState = 'starting' | 'ready' | 'reconnecting' | 'stopping' | 'stopped';

export interface StateRecord {
  version: string;
  role: 'server' | 'client';
  name: string;
  pid: number;
  state: RuntimeState;
  stateFile: string;
  startedAt: string;
  updatedAt: string;
  endpoint?: string;
  tls?: boolean;
  requiresAuth?: boolean;
  ttlSeconds?: number;
  proxies: RegisteredProxy[];
  stats: StatsSnapshot;
  lastError?: {
    code: string;
    message: string;
  };
}

export interface StatusResult extends StateRecord {
  ok: true;
  running: boolean;
  uptimeMs: number;
}

export function defaultStateFile(role: 'server' | 'client', name = 'default'): string {
  const safeName = name.replace(/[^a-zA-Z0-9._-]/g, '_').slice(0, 64) || 'default';
  return join(tmpdir(), `neatfrp-${role}-${safeName}.json`);
}

export function writeStateAtomic(filePath: string, record: StateRecord): void {
  const dir = dirname(filePath);
  const tmpPath = `${filePath}.${process.pid}.${Date.now()}.tmp`;
  try {
    mkdirSync(dir, { recursive: true });
    writeFileSync(tmpPath, `${JSON.stringify(record, null, 2)}\n`, { encoding: 'utf8', mode: 0o600 });
    renameSync(tmpPath, filePath);
  } catch (err) {
    try {
      rmSync(tmpPath, { force: true });
    } catch {
      // Best-effort cleanup of temp file.
    }
    throw new NeatFrpError('E_STATE_FILE', `Failed to write state file: ${filePath}`, { cause: err });
  }
}

export function ensureStateFileNotRunning(filePath: string): void {
  let existing: StateRecord;
  try {
    existing = readStateFile(filePath);
  } catch (err) {
    if (err instanceof NeatFrpError && err.code === 'E_NOT_RUNNING') return;
    // Allow overwriting a corrupted state file if no active lock exists.
    return;
  }
  if (existing.pid !== process.pid && isPidAlive(existing.pid)) {
    throw new NeatFrpError(
      'E_STATE_FILE',
      `Another neatfrp ${existing.role} instance is already running (pid=${existing.pid}, stateFile=${filePath})`,
      {
        hint: 'Use a different --name/--state-file, or run `neatfrp stop` first.',
        details: { pid: existing.pid, role: existing.role, stateFile: filePath },
      },
    );
  }
}

export function readStateFile(filePath: string): StateRecord {
  let content: string;
  try {
    content = readFileSync(filePath, 'utf8');
  } catch (err) {
    const code = getErrnoCode(err);
    if (code === 'ENOENT') {
      throw new NeatFrpError('E_NOT_RUNNING', `State file not found: ${filePath}`);
    }
    throw new NeatFrpError('E_STATE_FILE', `Failed to read state file: ${filePath}`, { cause: err });
  }
  try {
    const parsed = JSON.parse(content) as StateRecord;
    if (typeof parsed !== 'object' || parsed === null || typeof parsed.pid !== 'number') {
      throw new Error('Missing numeric pid');
    }
    return parsed;
  } catch (err) {
    throw new NeatFrpError('E_STATE_FILE', `Corrupted state file: ${filePath}`, { cause: err });
  }
}

export function removeStateFile(filePath: string): void {
  try {
    rmSync(filePath, { force: true });
  } catch {
    // Best-effort cleanup on exit.
  }
}

export function isPidAlive(pid: number): boolean {
  if (!Number.isInteger(pid) || pid <= 0) return false;
  try {
    process.kill(pid, 0);
  } catch (err) {
    return getErrnoCode(err) === 'EPERM';
  }
  // On Linux containers without a PID 1 reaper, exited detached processes can remain as Z (zombie)
  // while kill(pid, 0) still succeeds; treat zombie/dead states as not alive.
  if (process.platform === 'linux') {
    try {
      const stat = readFileSync(`/proc/${pid}/stat`, 'utf8');
      const closeParen = stat.lastIndexOf(')');
      const stateChar = closeParen !== -1 ? stat.charAt(closeParen + 2) : '';
      if (stateChar === 'Z' || stateChar === 'X') return false;
    } catch (err) {
      if (getErrnoCode(err) === 'ENOENT') return false;
      return true;
    }
  }
  return true;
}

export function readStatus(filePath: string): StatusResult {
  const record = readStateFile(filePath);
  const running = isPidAlive(record.pid);
  const startedMs = Date.parse(record.startedAt);
  const uptimeMs = Number.isFinite(startedMs) ? Math.max(0, Date.now() - startedMs) : 0;
  return {
    ok: true,
    ...record,
    running,
    state: running ? record.state : 'stopped',
    uptimeMs,
  };
}

function sleep(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

export async function stopByStateFile(
  filePath: string,
  timeoutMs = 5000,
): Promise<{
  ok: true;
  event: 'stopped';
  pid: number;
  stateFile: string;
  alreadyStopped: boolean;
  forced: boolean;
}> {
  const record = readStateFile(filePath);
  const pid = record.pid;
  if (!isPidAlive(pid)) {
    removeStateFile(filePath);
    return {
      ok: true,
      event: 'stopped',
      pid,
      stateFile: filePath,
      alreadyStopped: true,
      forced: false,
    };
  }

  try {
    process.kill(pid, 'SIGTERM');
  } catch (err) {
    if (getErrnoCode(err) === 'ESRCH') {
      removeStateFile(filePath);
      return {
        ok: true,
        event: 'stopped',
        pid,
        stateFile: filePath,
        alreadyStopped: true,
        forced: false,
      };
    }
    throw new NeatFrpError('E_STATE_FILE', `Failed to send SIGTERM to pid ${pid}`, { cause: err });
  }

  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    if (!isPidAlive(pid)) {
      removeStateFile(filePath);
      return {
        ok: true,
        event: 'stopped',
        pid,
        stateFile: filePath,
        alreadyStopped: false,
        forced: false,
      };
    }
    await sleep(50);
  }

  try {
    process.kill(pid, 'SIGKILL');
  } catch (err) {
    if (getErrnoCode(err) !== 'ESRCH') {
      throw new NeatFrpError('E_STATE_FILE', `Failed to send SIGKILL to pid ${pid}`, { cause: err });
    }
  }
  const killDeadline = Date.now() + 1000;
  while (Date.now() < killDeadline && isPidAlive(pid)) {
    await sleep(30);
  }
  removeStateFile(filePath);
  return {
    ok: true,
    event: 'stopped',
    pid,
    stateFile: filePath,
    alreadyStopped: false,
    forced: true,
  };
}
