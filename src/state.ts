import { createHash } from 'node:crypto';
import { chmodSync, lstatSync, mkdirSync, readFileSync, renameSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, isAbsolute, join, resolve } from 'node:path';
import { NeatFrpError, getErrnoCode, type ErrorCode } from './errors.js';
import type { RegisteredProxy } from './protocol.js';
import type { StatsSnapshot } from './stats.js';

export type RuntimeState = 'starting' | 'ready' | 'reconnecting' | 'stopping' | 'stopped';

export interface ProcessFingerprint {
  bootId?: string;
  startTime?: string;
  cmdlineHash?: string;
}

export type ProcessCheckStatus = 'alive' | 'dead' | 'mismatch';

export interface StateRecord {
  version: string;
  role: 'server' | 'client';
  name: string;
  pid: number;
  process?: ProcessFingerprint;
  state: RuntimeState;
  stateDir: string;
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
  staleReason?: 'pid_reused';
}

export const INSTANCE_NAME_RE = /^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$/;

export function validateInstanceName(
  raw: string,
  options?: { label?: string; code?: ErrorCode },
): string {
  if (!INSTANCE_NAME_RE.test(raw)) {
    const label = options?.label ?? '--name';
    const code = options?.code ?? 'E_INVALID_ARGS';
    throw new NeatFrpError(
      code,
      `Invalid ${label}: "${raw}" (must match ${INSTANCE_NAME_RE.source})`,
      {
        hint: 'Use 1-64 characters starting with a letter or digit, containing only [a-zA-Z0-9._-].',
      },
    );
  }
  return raw;
}

function defaultTmpStateDir(): string {
  const uid = typeof process.getuid === 'function' ? process.getuid() : undefined;
  const base = uid !== undefined ? `neatfrp-${uid}` : 'neatfrp';
  return resolve(tmpdir(), base);
}

export function defaultStateDir(): string {
  const xdgRuntimeDir = process.env['XDG_RUNTIME_DIR']?.trim();
  if (xdgRuntimeDir && isAbsolute(xdgRuntimeDir)) {
    return resolve(xdgRuntimeDir, 'neatfrp');
  }
  return defaultTmpStateDir();
}

export function resolveStateDir(
  explicitDir?: string,
  options?: { label?: string; code?: ErrorCode },
): string {
  if (explicitDir !== undefined) {
    const trimmed = explicitDir.trim();
    if (!trimmed) {
      const label = options?.label ?? '--state-dir';
      const code = options?.code ?? 'E_INVALID_ARGS';
      throw new NeatFrpError(code, `Invalid ${label}: path must not be empty`);
    }
    return resolve(trimmed);
  }
  const envDir = process.env['NEATFRP_STATE_DIR']?.trim();
  if (envDir) {
    return resolve(envDir);
  }
  return defaultStateDir();
}

export function stateFilePath(stateDir: string, role: 'server' | 'client', name = 'default'): string {
  const validName = validateInstanceName(name);
  return join(resolve(stateDir), `${role}-${validName}.json`);
}

function readBootId(): string | undefined {
  if (process.platform !== 'linux') return undefined;
  try {
    const id = readFileSync('/proc/sys/kernel/random/boot_id', 'utf8').trim();
    return id.length > 0 ? id : undefined;
  } catch {
    return undefined;
  }
}

function readProcStat(pid: number): { state: string; startTime: string | undefined } | 'enoent' | 'unreadable' {
  if (process.platform !== 'linux') return 'unreadable';
  try {
    const stat = readFileSync(`/proc/${pid}/stat`, 'utf8');
    const closeParen = stat.lastIndexOf(')');
    if (closeParen === -1) return 'unreadable';
    const fields = stat.slice(closeParen + 1).trim().split(/\s+/);
    const state = fields[0] ?? '';
    // Field 3 (state) is fields[0], so field 22 (starttime) is fields[19].
    const startTime = fields[19] && fields[19].length > 0 ? fields[19] : undefined;
    return { state, startTime };
  } catch (err) {
    if (getErrnoCode(err) === 'ENOENT') return 'enoent';
    return 'unreadable';
  }
}

function readProcCmdlineHash(pid: number): string | undefined {
  if (process.platform !== 'linux') return undefined;
  try {
    const raw = readFileSync(`/proc/${pid}/cmdline`);
    if (raw.length === 0) return undefined;
    // Store only a digest so secrets passed via CLI flags are never persisted in state JSON.
    return createHash('sha256').update(raw).digest('hex');
  } catch {
    return undefined;
  }
}

export function readProcessFingerprint(pid: number): ProcessFingerprint | undefined {
  if (process.platform !== 'linux' || !Number.isInteger(pid) || pid <= 0) return undefined;
  const bootId = readBootId();
  const stat = readProcStat(pid);
  const startTime = typeof stat === 'object' ? stat.startTime : undefined;
  const cmdlineHash = readProcCmdlineHash(pid);
  if (!bootId && !startTime && !cmdlineHash) return undefined;
  return {
    ...(bootId ? { bootId } : {}),
    ...(startTime ? { startTime } : {}),
    ...(cmdlineHash ? { cmdlineHash } : {}),
  };
}

function fingerprintsEqual(a?: ProcessFingerprint, b?: ProcessFingerprint): boolean {
  return a?.bootId === b?.bootId && a?.startTime === b?.startTime && a?.cmdlineHash === b?.cmdlineHash;
}

export function inspectProcess(pid: number, expected?: ProcessFingerprint): ProcessCheckStatus {
  if (!Number.isInteger(pid) || pid <= 0) return 'dead';

  try {
    process.kill(pid, 0);
  } catch (err) {
    if (getErrnoCode(err) !== 'EPERM') return 'dead';
  }

  if (process.platform === 'linux') {
    const stat = readProcStat(pid);
    if (stat === 'enoent') return 'dead';
    if (typeof stat === 'object' && (stat.state === 'Z' || stat.state === 'X')) {
      return 'dead';
    }
    if (expected) {
      if (expected.bootId) {
        const currentBootId = readBootId();
        if (currentBootId && currentBootId !== expected.bootId) return 'mismatch';
      }
      if (expected.startTime && typeof stat === 'object' && stat.startTime && stat.startTime !== expected.startTime) {
        return 'mismatch';
      }
      if (expected.cmdlineHash) {
        const currentCmdlineHash = readProcCmdlineHash(pid);
        if (currentCmdlineHash && currentCmdlineHash !== expected.cmdlineHash) return 'mismatch';
      }
    }
  }

  return 'alive';
}

function ensurePrivateDirIfDefaultTmp(dir: string, access: 'read' | 'write'): void {
  const uid = typeof process.getuid === 'function' ? process.getuid() : undefined;
  if (uid === undefined) return;
  if (resolve(dir) !== defaultTmpStateDir()) return;
  let st;
  try {
    st = lstatSync(dir);
  } catch (err) {
    if (access === 'read' && getErrnoCode(err) === 'ENOENT') return;
    throw new NeatFrpError('E_STATE_FILE', `Failed to inspect default state directory: ${dir}`, {
      cause: err,
    });
  }
  if (!st.isDirectory() || st.isSymbolicLink() || st.uid !== uid) {
    throw new NeatFrpError(
      'E_STATE_FILE',
      `Refusing to use unsafe default state directory: ${dir}`,
      { hint: 'Set --state-dir or NEATFRP_STATE_DIR to a private directory owned by your user.' },
    );
  }
  const perms = st.mode & 0o777;
  if (access === 'read' && (perms & 0o022) !== 0) {
    throw new NeatFrpError(
      'E_STATE_FILE',
      `Refusing to read from group/world-writable default state directory: ${dir} (mode=${perms.toString(8)})`,
      { hint: 'Tighten permissions to 0700 or set --state-dir / NEATFRP_STATE_DIR.' },
    );
  }
  if (access === 'write' && (perms & 0o077) !== 0) {
    try {
      chmodSync(dir, 0o700);
    } catch (err) {
      throw new NeatFrpError('E_STATE_FILE', `Failed to tighten default state directory mode: ${dir}`, {
        cause: err,
      });
    }
  }
}

export function writeStateAtomic(filePath: string, record: StateRecord): void {
  const dir = dirname(filePath);
  const tmpPath = `${filePath}.${process.pid}.${Date.now()}.tmp`;
  try {
    mkdirSync(dir, { recursive: true, mode: 0o700 });
    ensurePrivateDirIfDefaultTmp(dir, 'write');
    writeFileSync(tmpPath, `${JSON.stringify(record, null, 2)}\n`, { encoding: 'utf8', mode: 0o600 });
    renameSync(tmpPath, filePath);
  } catch (err) {
    try {
      rmSync(tmpPath, { force: true });
    } catch {
      // Best-effort cleanup of temp file.
    }
    if (err instanceof NeatFrpError) throw err;
    throw new NeatFrpError('E_STATE_FILE', `Failed to write state file: ${filePath}`, { cause: err });
  }
}

function isValidProcessFingerprint(value: unknown): value is ProcessFingerprint {
  if (typeof value !== 'object' || value === null) return false;
  const fp = value as Record<string, unknown>;
  const hasStartTime = typeof fp['startTime'] === 'string' && fp['startTime'].length > 0;
  const hasCmdlineHash = typeof fp['cmdlineHash'] === 'string' && fp['cmdlineHash'].length > 0;
  return hasStartTime || hasCmdlineHash;
}

export function ensureStateFileNotRunning(filePath: string): void {
  let existing: StateRecord;
  try {
    existing = readStateFile(filePath);
  } catch (err) {
    if (err instanceof NeatFrpError && err.code === 'E_NOT_RUNNING') return;
    // Allow overwriting a corrupted state file, but never swallow unsafe directory errors.
    if (err instanceof NeatFrpError && err.details?.['corrupted'] === true) return;
    throw err;
  }
  if (existing.pid !== process.pid && inspectProcess(existing.pid, existing.process) === 'alive') {
    throw new NeatFrpError(
      'E_STATE_FILE',
      `Another neatfrp ${existing.role} instance is already running (pid=${existing.pid}, stateFile=${filePath})`,
      {
        hint: 'Use a different --name or --state-dir, or run `neatfrp stop` first.',
        details: {
          pid: existing.pid,
          role: existing.role,
          name: existing.name,
          stateDir: existing.stateDir,
          stateFile: filePath,
        },
      },
    );
  }
}

export function readStateFile(filePath: string): StateRecord {
  ensurePrivateDirIfDefaultTmp(dirname(filePath), 'read');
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
    if (
      typeof parsed !== 'object' ||
      parsed === null ||
      typeof parsed.pid !== 'number' ||
      typeof parsed.stateDir !== 'string' ||
      parsed.stateDir.length === 0 ||
      typeof parsed.stateFile !== 'string' ||
      parsed.stateFile.length === 0
    ) {
      throw new Error('Missing required state fields (pid, stateDir, stateFile)');
    }
    if (process.platform === 'linux' && !isValidProcessFingerprint(parsed.process)) {
      throw new Error('Missing required process fingerprint');
    }
    return parsed;
  } catch (err) {
    throw new NeatFrpError('E_STATE_FILE', `Corrupted state file: ${filePath}`, {
      cause: err,
      details: { corrupted: true },
    });
  }
}

export function removeStateFileIfOwned(
  filePath: string,
  owner: { pid: number; startedAt?: string | undefined; process?: ProcessFingerprint | undefined },
): boolean {
  let existing: StateRecord;
  try {
    existing = readStateFile(filePath);
  } catch {
    return false;
  }
  if (existing.pid !== owner.pid) return false;
  if (owner.startedAt !== undefined && existing.startedAt !== owner.startedAt) return false;
  if (owner.process !== undefined && !fingerprintsEqual(existing.process, owner.process)) return false;
  try {
    rmSync(filePath, { force: true });
    return true;
  } catch {
    // Best-effort cleanup on exit.
    return false;
  }
}

export function isPidAlive(pid: number, expected?: ProcessFingerprint): boolean {
  return inspectProcess(pid, expected) === 'alive';
}

export function readStatus(filePath: string): StatusResult {
  const record = readStateFile(filePath);
  const procStatus = inspectProcess(record.pid, record.process);
  const running = procStatus === 'alive';
  const startedMs = Date.parse(record.startedAt);
  const uptimeMs = Number.isFinite(startedMs) ? Math.max(0, Date.now() - startedMs) : 0;
  return {
    ok: true,
    ...record,
    running,
    state: running ? record.state : 'stopped',
    uptimeMs,
    ...(procStatus === 'mismatch' ? { staleReason: 'pid_reused' as const } : {}),
  };
}

function sleep(ms: number): Promise<void> {
  return new Promise((resolvePromise) => setTimeout(resolvePromise, ms));
}

export async function stopByStateFile(
  filePath: string,
  timeoutMs = 5000,
): Promise<{
  ok: true;
  event: 'stopped';
  pid: number;
  stateDir: string;
  stateFile: string;
  alreadyStopped: boolean;
  forced: boolean;
  reason?: 'pid_reused';
}> {
  const record = readStateFile(filePath);
  const pid = record.pid;
  const stateDir = record.stateDir;
  const owner = { pid, startedAt: record.startedAt, process: record.process };
  const initialStatus = inspectProcess(pid, record.process);
  if (initialStatus !== 'alive') {
    removeStateFileIfOwned(filePath, owner);
    return {
      ok: true,
      event: 'stopped',
      pid,
      stateDir,
      stateFile: filePath,
      alreadyStopped: true,
      forced: false,
      ...(initialStatus === 'mismatch' ? { reason: 'pid_reused' as const } : {}),
    };
  }

  try {
    process.kill(pid, 'SIGTERM');
  } catch (err) {
    if (getErrnoCode(err) === 'ESRCH') {
      removeStateFileIfOwned(filePath, owner);
      return {
        ok: true,
        event: 'stopped',
        pid,
        stateDir,
        stateFile: filePath,
        alreadyStopped: true,
        forced: false,
      };
    }
    throw new NeatFrpError('E_STATE_FILE', `Failed to send SIGTERM to pid ${pid}`, { cause: err });
  }

  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    if (inspectProcess(pid, record.process) !== 'alive') {
      removeStateFileIfOwned(filePath, owner);
      return {
        ok: true,
        event: 'stopped',
        pid,
        stateDir,
        stateFile: filePath,
        alreadyStopped: false,
        forced: false,
      };
    }
    await sleep(50);
  }

  // Re-verify process identity right before SIGKILL so a recycled PID is never killed.
  if (inspectProcess(pid, record.process) !== 'alive') {
    removeStateFileIfOwned(filePath, owner);
    return {
      ok: true,
      event: 'stopped',
      pid,
      stateDir,
      stateFile: filePath,
      alreadyStopped: false,
      forced: false,
    };
  }

  try {
    process.kill(pid, 'SIGKILL');
  } catch (err) {
    if (getErrnoCode(err) !== 'ESRCH') {
      throw new NeatFrpError('E_STATE_FILE', `Failed to send SIGKILL to pid ${pid}`, { cause: err });
    }
  }
  const killDeadline = Date.now() + 1000;
  while (Date.now() < killDeadline && inspectProcess(pid, record.process) === 'alive') {
    await sleep(30);
  }
  removeStateFileIfOwned(filePath, owner);
  return {
    ok: true,
    event: 'stopped',
    pid,
    stateDir,
    stateFile: filePath,
    alreadyStopped: false,
    forced: true,
  };
}
