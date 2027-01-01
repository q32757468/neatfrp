import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { chmodSync, existsSync, mkdirSync, mkdtempSync, rmSync, statSync, symlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import test from 'node:test';
import { NeatFrpError } from '../src/errors.js';
import {
  defaultStateDir,
  ensureStateFileNotRunning,
  inspectProcess,
  readProcessFingerprint,
  readStateFile,
  readStatus,
  removeStateFileIfOwned,
  resolveStateDir,
  stateFilePath,
  stopByStateFile,
  validateInstanceName,
  writeStateAtomic,
  type StateRecord,
} from '../src/state.js';

function withEnv(vars: Record<string, string | undefined>, fn: () => void): void {
  const prev: Record<string, string | undefined> = {};
  for (const [k, v] of Object.entries(vars)) {
    prev[k] = process.env[k];
    if (v === undefined) delete process.env[k];
    else process.env[k] = v;
  }
  try {
    fn();
  } finally {
    for (const [k, v] of Object.entries(prev)) {
      if (v === undefined) delete process.env[k];
      else process.env[k] = v;
    }
  }
}

function makeRecord(overrides: Partial<StateRecord> = {}): StateRecord {
  const dir = overrides.stateDir ?? '/tmp/test-state';
  const role = overrides.role ?? 'client';
  const name = overrides.name ?? 'default';
  return {
    version: '0.3.0',
    role,
    name,
    pid: process.pid,
    state: 'ready',
    stateDir: dir,
    stateFile: overrides.stateFile ?? stateFilePath(dir, role, name),
    startedAt: '2027-01-01T00:00:00.000Z',
    updatedAt: '2027-01-01T00:00:01.000Z',
    proxies: [],
    stats: {
      activeConns: 0,
      totalConns: 0,
      bytesIn: 0,
      bytesOut: 0,
      reconnects: 0,
      errors: 0,
      idlePoolSize: 0,
    },
    ...overrides,
  };
}

test('validateInstanceName accepts valid names and rejects unsafe/colliding names', () => {
  for (const valid of ['default', 'a', 'srv-1.prod_02', 'A'.repeat(64)]) {
    assert.equal(validateInstanceName(valid), valid);
  }
  for (const invalid of ['', ' ', '.', '..', '-lead', '.hidden', 'foo/bar', 'foo:bar', 'a b', 'a'.repeat(65)]) {
    assert.throws(
      () => validateInstanceName(invalid),
      (err: unknown) => err instanceof NeatFrpError && err.code === 'E_INVALID_ARGS',
      `expected E_INVALID_ARGS for ${JSON.stringify(invalid)}`,
    );
  }
});

test('resolveStateDir enforces precedence and rejects empty explicit path', () => {
  const xdg = '/run/user/12345';
  const envDir = '/var/tmp/neatfrp-env';
  withEnv({ NEATFRP_STATE_DIR: envDir, XDG_RUNTIME_DIR: xdg }, () => {
    assert.equal(resolveStateDir('./relative-state'), resolve('./relative-state'));
    assert.equal(resolveStateDir(undefined), resolve(envDir));
  });
  withEnv({ NEATFRP_STATE_DIR: undefined, XDG_RUNTIME_DIR: xdg }, () => {
    assert.equal(resolveStateDir(), resolve(xdg, 'neatfrp'));
    assert.equal(defaultStateDir(), resolve(xdg, 'neatfrp'));
  });
  // Relative XDG_RUNTIME_DIR must be ignored per XDG spec.
  withEnv({ NEATFRP_STATE_DIR: undefined, XDG_RUNTIME_DIR: 'relative/runtime' }, () => {
    const uid = typeof process.getuid === 'function' ? process.getuid() : undefined;
    const expected = resolve(tmpdir(), uid !== undefined ? `neatfrp-${uid}` : 'neatfrp');
    assert.equal(resolveStateDir(), expected);
  });
  assert.throws(
    () => resolveStateDir('   '),
    (err: unknown) => err instanceof NeatFrpError && err.code === 'E_INVALID_ARGS',
  );
});

test('writeStateAtomic creates private directory/file and removeStateFileIfOwned respects owner', () => {
  const root = mkdtempSync(join(tmpdir(), 'neatfrp-state-unit-'));
  const dir = join(root, 'nested-state');
  const file = stateFilePath(dir, 'server', 'owner-test');
  const fp = readProcessFingerprint(process.pid);
  try {
    const rec = makeRecord({
      role: 'server',
      name: 'owner-test',
      stateDir: dir,
      stateFile: file,
      pid: process.pid,
      ...(fp ? { process: fp } : {}),
    });
    writeStateAtomic(file, rec);
    assert.equal(existsSync(file), true);
    if (process.platform !== 'win32') {
      assert.equal(statSync(dir).mode & 0o777, 0o700);
      assert.equal(statSync(file).mode & 0o777, 0o600);
    }

    assert.equal(removeStateFileIfOwned(file, { pid: process.pid + 1, startedAt: rec.startedAt }), false);
    assert.equal(removeStateFileIfOwned(file, { pid: process.pid, startedAt: '2020-01-01T00:00:00.000Z' }), false);
    if (fp) {
      assert.equal(
        removeStateFileIfOwned(file, {
          pid: process.pid,
          startedAt: rec.startedAt,
          process: { ...fp, startTime: '0' },
        }),
        false,
      );
    }
    assert.equal(existsSync(file), true);
    assert.equal(removeStateFileIfOwned(file, { pid: process.pid, startedAt: rec.startedAt, process: fp }), true);
    assert.equal(existsSync(file), false);
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test('process fingerprint detects PID reuse and never kills mismatched process', async () => {
  if (process.platform !== 'linux') return;

  const dir = mkdtempSync(join(tmpdir(), 'neatfrp-fp-'));
  const child = spawn(process.execPath, ['-e', 'setTimeout(() => {}, 30000)'], {
    stdio: 'ignore',
  });
  await new Promise<void>((res, rej) => {
    child.once('spawn', () => res());
    child.once('error', rej);
  });

  try {
    const pid = child.pid!;
    const realFp = readProcessFingerprint(pid);
    assert.ok(realFp?.bootId);
    assert.ok(realFp?.startTime);
    assert.ok(realFp?.cmdlineHash);
    assert.equal(inspectProcess(pid, realFp), 'alive');

    const cases = [
      { label: 'bootId mismatch', fp: { ...realFp, bootId: '00000000-0000-0000-0000-000000000000' } },
      { label: 'startTime mismatch', fp: { ...realFp, startTime: `${realFp.startTime}9` } },
      { label: 'cmdlineHash mismatch', fp: { ...realFp, cmdlineHash: '0'.repeat(64) } },
    ];

    for (const [idx, c] of cases.entries()) {
      const file = stateFilePath(dir, 'client', `reuse-${idx}`);
      writeStateAtomic(
        file,
        makeRecord({
          role: 'client',
          name: `reuse-${idx}`,
          stateDir: dir,
          stateFile: file,
          pid,
          process: c.fp,
        }),
      );

      assert.equal(inspectProcess(pid, c.fp), 'mismatch', c.label);
      const status = readStatus(file);
      assert.equal(status.running, false, c.label);
      assert.equal(status.state, 'stopped', c.label);
      assert.equal(status.staleReason, 'pid_reused', c.label);

      // Must allow overwriting stale PID-reused state file.
      assert.doesNotThrow(() => ensureStateFileNotRunning(file), c.label);

      const stopped = await stopByStateFile(file, 500);
      assert.equal(stopped.alreadyStopped, true, c.label);
      assert.equal(stopped.reason, 'pid_reused', c.label);
      assert.equal(existsSync(file), false, c.label);
      assert.equal(inspectProcess(pid, realFp), 'alive', `child must remain alive for ${c.label}`);
    }

    // Legacy state files without required fields or process fingerprint are rejected and never signaled.
    const noFingerprintFile = stateFilePath(dir, 'client', 'no-fp');
    const noFpRec = makeRecord({ role: 'client', name: 'no-fp', stateDir: dir, stateFile: noFingerprintFile, pid });
    delete noFpRec.process;
    writeStateAtomic(noFingerprintFile, noFpRec);
    assert.throws(
      () => readStateFile(noFingerprintFile),
      (err: unknown) => err instanceof NeatFrpError && err.code === 'E_STATE_FILE',
    );
    assert.doesNotThrow(() => ensureStateFileNotRunning(noFingerprintFile));
    await assert.rejects(
      () => stopByStateFile(noFingerprintFile, 500),
      (err: unknown) => err instanceof NeatFrpError && err.code === 'E_STATE_FILE',
    );
    assert.equal(inspectProcess(pid, realFp), 'alive');

    const missingDirFile = stateFilePath(dir, 'client', 'no-dir');
    const noDirRec = makeRecord({ role: 'client', name: 'no-dir', stateDir: dir, stateFile: missingDirFile, pid });
    delete (noDirRec as Partial<StateRecord>).stateDir;
    writeStateAtomic(missingDirFile, noDirRec);
    assert.throws(
      () => readStateFile(missingDirFile),
      (err: unknown) => err instanceof NeatFrpError && err.code === 'E_STATE_FILE',
    );

    const bootIdOnlyFile = stateFilePath(dir, 'client', 'boot-only');
    writeStateAtomic(
      bootIdOnlyFile,
      makeRecord({
        role: 'client',
        name: 'boot-only',
        stateDir: dir,
        stateFile: bootIdOnlyFile,
        pid,
        process: { bootId: realFp.bootId },
      }),
    );
    assert.throws(
      () => readStateFile(bootIdOnlyFile),
      (err: unknown) => err instanceof NeatFrpError && err.code === 'E_STATE_FILE',
    );
  } finally {
    child.kill('SIGKILL');
    await new Promise<void>((res) => child.once('exit', () => res()));
    rmSync(dir, { recursive: true, force: true });
  }
});

test('default tmp state dir rejects symlink and group/world-writable reads and tightens mode on write', () => {
  if (process.platform === 'win32' || typeof process.getuid !== 'function') return;
  const uid = process.getuid();
  const fakeTmp = mkdtempSync(join(tmpdir(), 'neatfrp-faketmp-'));
  const targetDir = join(fakeTmp, 'real-target');
  mkdirSync(targetDir, { mode: 0o700 });
  const defaultDir = join(fakeTmp, `neatfrp-${uid}`);

  try {
    withEnv({ TMPDIR: fakeTmp, XDG_RUNTIME_DIR: undefined, NEATFRP_STATE_DIR: undefined }, () => {
      // Symlink default dir must be rejected on both read and write paths.
      symlinkSync(targetDir, defaultDir);
      const file = stateFilePath(resolveStateDir(), 'client', 'sym');
      assert.throws(
        () => readStateFile(file),
        (err: unknown) => err instanceof NeatFrpError && err.code === 'E_STATE_FILE',
      );
      assert.throws(
        () => ensureStateFileNotRunning(file),
        (err: unknown) => err instanceof NeatFrpError && err.code === 'E_STATE_FILE',
      );
      assert.throws(
        () => writeStateAtomic(file, makeRecord({ stateDir: resolveStateDir(), stateFile: file })),
        (err: unknown) => err instanceof NeatFrpError && err.code === 'E_STATE_FILE',
      );
      rmSync(defaultDir);

      // Group/world-writable existing default dir is rejected on read and tightened to 0700 on write.
      const fp = readProcessFingerprint(process.pid);
      mkdirSync(defaultDir, { mode: 0o700 });
      chmodSync(defaultDir, 0o777);
      writeFileSync(
        file,
        JSON.stringify(makeRecord({ stateDir: defaultDir, stateFile: file, ...(fp ? { process: fp } : {}) })),
      );
      assert.throws(
        () => readStateFile(file),
        (err: unknown) => err instanceof NeatFrpError && err.code === 'E_STATE_FILE' && err.details?.['corrupted'] !== true,
      );
      assert.throws(
        () => ensureStateFileNotRunning(file),
        (err: unknown) => err instanceof NeatFrpError && err.code === 'E_STATE_FILE' && err.details?.['corrupted'] !== true,
      );
      writeStateAtomic(file, makeRecord({ stateDir: defaultDir, stateFile: file, ...(fp ? { process: fp } : {}) }));
      assert.equal(statSync(defaultDir).mode & 0o777, 0o700);
      assert.equal(readStateFile(file).pid, process.pid);
    });
  } finally {
    rmSync(fakeTmp, { recursive: true, force: true });
  }
});
