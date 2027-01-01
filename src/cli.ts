#!/usr/bin/env node
import { spawn } from 'node:child_process';
import { parseArgs } from 'node:util';
import { startTunnelClient } from './client.js';
import { CAPABILITIES, VERSION, renderHelp } from './commands.js';
import {
  normalizeProxyRule,
  parseHostPort,
  parsePort,
  parsePortRanges,
  parsePositiveInt,
  parseProxySpec,
  readConfigFile,
  redactSecrets,
  resolveToken,
} from './config.js';
import { EXIT_CODES, NeatFrpError, toNeatFrpError, type ErrorPayload } from './errors.js';
import { createLogger, type Logger } from './logger.js';
import type { ProxyRule, RegisteredProxy } from './protocol.js';
import { startTunnelServer } from './server.js';
import {
  ensureStateFileNotRunning,
  readProcessFingerprint,
  readStatus,
  removeStateFileIfOwned,
  resolveStateDir,
  stateFilePath,
  stopByStateFile,
  validateInstanceName,
  writeStateAtomic,
  type RuntimeState,
  type StateRecord,
} from './state.js';

type DetachIpcMessage =
  | { type: 'ready'; payload: Record<string, unknown> }
  | { type: 'error'; payload: ErrorPayload; exitCode: number };

const IS_DETACH_CHILD = process.env['NEATFRP_DETACH_CHILD'] === '1';

// Prevent detached daemons or piped CLIs from crashing or hanging on closed stdout/stderr pipes.
process.stdout.on('error', () => undefined);
process.stderr.on('error', () => undefined);

function notifyParent(msg: DetachIpcMessage): void {
  if (IS_DETACH_CHILD && typeof process.send === 'function' && process.connected) {
    process.send(msg);
  }
}

function asString(value: unknown): string | undefined {
  return typeof value === 'string' && value.length > 0 ? value : undefined;
}

function asNumber(value: unknown): number | undefined {
  return typeof value === 'number' && Number.isFinite(value) ? value : undefined;
}

function parseConfigPositiveInt(value: unknown, label: string, allowZero = false): number | undefined {
  if (value === undefined) return undefined;
  if (typeof value === 'number' && Number.isInteger(value)) {
    return parsePositiveInt(String(value), label, allowZero);
  }
  throw new NeatFrpError('E_CONFIG', `Invalid ${label}: expected an integer`);
}

function asBoolean(value: unknown): boolean | undefined {
  return typeof value === 'boolean' ? value : undefined;
}

function stripDetachFlag(argv: string[]): string[] {
  return argv.filter((arg) => arg !== '--detach');
}

async function spawnDetachedChild(
  rawArgv: string[],
  waitReadyMs: number,
  logger: Logger,
): Promise<void> {
  const entry = process.argv[1];
  if (!entry) {
    throw new NeatFrpError('E_INTERNAL', 'Unable to determine CLI entry path for --detach');
  }

  const childArgs = [entry, ...stripDetachFlag(rawArgv)];
  const child = spawn(process.execPath, childArgs, {
    detached: true,
    stdio: ['ignore', 'ignore', 'ignore', 'ipc'],
    env: { ...process.env, NEATFRP_DETACH_CHILD: '1' },
  });

  await new Promise<void>((resolve, reject) => {
    let settled = false;
    const cleanup = (): void => {
      clearTimeout(timer);
      child.off('message', onMessage);
      child.off('exit', onExit);
      child.off('error', onError);
    };

    const timer = setTimeout(() => {
      if (settled) return;
      settled = true;
      cleanup();
      try {
        if (child.pid) process.kill(child.pid, 'SIGTERM');
      } catch {
        // Ignore if already exited.
      }
      reject(
        new NeatFrpError('E_TIMEOUT', `Detached process did not become ready within ${waitReadyMs}ms`),
      );
    }, waitReadyMs);

    const onMessage = (raw: unknown): void => {
      if (settled || typeof raw !== 'object' || raw === null) return;
      const msg = raw as DetachIpcMessage;
      if (msg.type === 'ready') {
        settled = true;
        cleanup();
        if (child.connected) child.disconnect();
        child.unref();
        const payload = { ok: true, event: 'ready', ts: new Date().toISOString(), ...msg.payload };
        logger.data(payload, formatReadyHuman(payload));
        resolve();
      } else if (msg.type === 'error') {
        settled = true;
        cleanup();
        child.unref();
        reject(
          new NeatFrpError(msg.payload.code, msg.payload.message, {
            hint: msg.payload.hint,
            retryable: msg.payload.retryable,
            ...(msg.payload.details ? { details: msg.payload.details } : {}),
          }),
        );
      }
    };

    const onExit = (code: number | null, signal: NodeJS.Signals | null): void => {
      if (settled) return;
      settled = true;
      cleanup();
      reject(
        new NeatFrpError(
          'E_INTERNAL',
          `Detached process exited prematurely (code=${code ?? 'null'}, signal=${signal ?? 'null'})`,
        ),
      );
    };

    const onError = (err: Error): void => {
      if (settled) return;
      settled = true;
      cleanup();
      reject(toNeatFrpError(err));
    };

    child.on('message', onMessage);
    child.once('exit', onExit);
    child.once('error', onError);
  });
}

function formatProxyLine(p: RegisteredProxy): string {
  return `${p.type} ${p.localHost}:${p.localPort} -> :${p.remotePort}`;
}

function formatReadyHuman(payload: Record<string, unknown>): string {
  const role = String(payload['role'] ?? '');
  const pid = String(payload['pid'] ?? '');
  const stateFile = String(payload['stateFile'] ?? '');
  const lines = [`neatfrp ${role} ready (pid=${pid}, state=${stateFile})`];
  if (typeof payload['endpoint'] === 'string') {
    lines.push(`  control: ${payload['endpoint']}`);
  }
  const proxies = payload['proxies'];
  if (Array.isArray(proxies)) {
    for (const p of proxies) {
      lines.push(`  proxy: ${formatProxyLine(p as RegisteredProxy)}`);
    }
  }
  return lines.join('\n');
}

function resolveConfiguredState(
  cfg: Record<string, unknown>,
  role: 'server' | 'client',
  nameFlag: string | undefined,
  stateDirFlag: string | undefined,
): { name: string; stateDir: string; stateFile: string } {
  if (cfg['stateFile'] !== undefined) {
    throw new NeatFrpError(
      'E_CONFIG',
      'config.stateFile has been removed; use config.stateDir instead',
    );
  }
  if (cfg['name'] !== undefined && typeof cfg['name'] !== 'string') {
    throw new NeatFrpError('E_CONFIG', 'config.name must be a string');
  }
  if (cfg['stateDir'] !== undefined && typeof cfg['stateDir'] !== 'string') {
    throw new NeatFrpError('E_CONFIG', 'config.stateDir must be a string');
  }
  const name =
    nameFlag !== undefined
      ? validateInstanceName(nameFlag)
      : cfg['name'] !== undefined
        ? validateInstanceName(cfg['name'] as string, { label: 'config.name', code: 'E_CONFIG' })
        : 'default';
  const stateDir =
    stateDirFlag !== undefined
      ? resolveStateDir(stateDirFlag)
      : cfg['stateDir'] !== undefined
        ? resolveStateDir(cfg['stateDir'] as string, { label: 'config.stateDir', code: 'E_CONFIG' })
        : resolveStateDir();
  return { name, stateDir, stateFile: stateFilePath(stateDir, role, name) };
}

function parseServerArgs(args: string[]): {
  json: boolean;
  quiet: boolean;
  dryRun: boolean;
  detach: boolean;
  waitReadyMs: number;
  name: string;
  stateDir: string;
  stateFile: string;
  ttlSeconds: number | undefined;
  bind: string;
  port: number;
  proxyBind: string;
  allowPortsRaw: string | undefined;
  maxSessions: number;
  maxProxies: number;
  maxConns: number;
  poolTarget: number;
  heartbeatIntervalMs: number;
  heartbeatTimeoutMs: number;
  token: string | undefined;
  requiresAuth: boolean;
  tlsCert: string | undefined;
  tlsKey: string | undefined;
  tlsCa: string | undefined;
  configPath: string | undefined;
} {
  const { values, positionals } = parseArgs({
    args,
    allowPositionals: true,
    strict: true,
    options: {
      bind: { type: 'string' },
      port: { type: 'string' },
      'proxy-bind': { type: 'string' },
      'allow-ports': { type: 'string' },
      'max-sessions': { type: 'string' },
      'max-proxies': { type: 'string' },
      'max-conns': { type: 'string' },
      'pool-target': { type: 'string' },
      'heartbeat-interval': { type: 'string' },
      'heartbeat-timeout': { type: 'string' },
      token: { type: 'string' },
      'token-env': { type: 'string' },
      'insecure-no-auth': { type: 'boolean' },
      'tls-cert': { type: 'string' },
      'tls-key': { type: 'string' },
      'tls-ca': { type: 'string' },
      config: { type: 'string' },
      name: { type: 'string' },
      'state-dir': { type: 'string' },
      ttl: { type: 'string' },
      detach: { type: 'boolean' },
      'wait-ready-ms': { type: 'string' },
      'dry-run': { type: 'boolean' },
      json: { type: 'boolean' },
      quiet: { type: 'boolean' },
    },
  });

  if (positionals.length > 0) {
    throw new NeatFrpError('E_INVALID_ARGS', `Unexpected positional argument(s): ${positionals.join(', ')}`);
  }

  const cfg = values.config ? readConfigFile(values.config) : {};
  const { name, stateDir, stateFile } = resolveConfiguredState(
    cfg,
    'server',
    values.name,
    values['state-dir'],
  );
  const bind = values.bind ?? asString(cfg['bind']) ?? '0.0.0.0';
  const port =
    values.port !== undefined
      ? parsePort(values.port, '--port', true)
      : asNumber(cfg['port']) !== undefined
        ? parsePort(String(cfg['port']), 'config.port', true)
        : 7000;
  const proxyBind = values['proxy-bind'] ?? asString(cfg['proxyBind']) ?? '0.0.0.0';
  const allowPortsRaw = values['allow-ports'] ?? asString(cfg['allowPorts']);
  const maxSessions =
    values['max-sessions'] !== undefined
      ? parsePositiveInt(values['max-sessions'], '--max-sessions')
      : parseConfigPositiveInt(cfg['maxSessions'], 'config.maxSessions') ?? 64;
  const maxProxies =
    values['max-proxies'] !== undefined
      ? parsePositiveInt(values['max-proxies'], '--max-proxies')
      : parseConfigPositiveInt(cfg['maxProxies'], 'config.maxProxies') ?? 32;
  const maxConns =
    values['max-conns'] !== undefined
      ? parsePositiveInt(values['max-conns'], '--max-conns')
      : parseConfigPositiveInt(cfg['maxConns'], 'config.maxConns') ?? 1024;
  const poolTarget =
    values['pool-target'] !== undefined
      ? parsePositiveInt(values['pool-target'], '--pool-target', true)
      : parseConfigPositiveInt(cfg['poolTarget'], 'config.poolTarget', true) ?? 4;
  const heartbeatIntervalMs =
    values['heartbeat-interval'] !== undefined
      ? parsePositiveInt(values['heartbeat-interval'], '--heartbeat-interval')
      : parseConfigPositiveInt(cfg['heartbeatIntervalMs'], 'config.heartbeatIntervalMs') ?? 10_000;
  const heartbeatTimeoutMs =
    values['heartbeat-timeout'] !== undefined
      ? parsePositiveInt(values['heartbeat-timeout'], '--heartbeat-timeout')
      : parseConfigPositiveInt(cfg['heartbeatTimeoutMs'], 'config.heartbeatTimeoutMs') ?? 30_000;
  if (heartbeatTimeoutMs <= heartbeatIntervalMs) {
    throw new NeatFrpError(
      'E_CONFIG',
      `heartbeatTimeoutMs (${heartbeatTimeoutMs}) must be greater than heartbeatIntervalMs (${heartbeatIntervalMs})`,
    );
  }
  const ttlSeconds =
    values.ttl !== undefined
      ? parsePositiveInt(values.ttl, '--ttl')
      : parseConfigPositiveInt(cfg['ttl'], 'config.ttl');
  const waitReadyMs =
    values['wait-ready-ms'] !== undefined
      ? parsePositiveInt(values['wait-ready-ms'], '--wait-ready-ms')
      : 10_000;
  const tlsCert = values['tls-cert'] ?? asString(cfg['tlsCert']);
  const tlsKey = values['tls-key'] ?? asString(cfg['tlsKey']);
  const tlsCa = values['tls-ca'] ?? asString(cfg['tlsCa']);
  const insecureNoAuth = values['insecure-no-auth'] ?? asBoolean(cfg['insecureNoAuth']) ?? false;

  if ((tlsCert !== undefined) !== (tlsKey !== undefined)) {
    throw new NeatFrpError('E_CONFIG', 'Both --tls-cert and --tls-key must be provided together');
  }

  const { token, requiresAuth } = resolveToken({
    tokenFlag: values.token,
    tokenEnvName: values['token-env'],
    configToken: cfg['token'],
    insecureNoAuth,
  });

  // Eagerly validate allow-ports before starting or dry-run output.
  parsePortRanges(allowPortsRaw);

  return {
    json: values.json ?? false,
    quiet: values.quiet ?? false,
    dryRun: values['dry-run'] ?? false,
    detach: values.detach ?? false,
    waitReadyMs,
    name,
    stateDir,
    stateFile,
    ttlSeconds,
    bind,
    port,
    proxyBind,
    allowPortsRaw,
    maxSessions,
    maxProxies,
    maxConns,
    poolTarget,
    heartbeatIntervalMs,
    heartbeatTimeoutMs,
    token,
    requiresAuth,
    tlsCert,
    tlsKey,
    tlsCa,
    configPath: values.config,
  };
}

function parseClientArgs(args: string[]): {
  json: boolean;
  quiet: boolean;
  dryRun: boolean;
  detach: boolean;
  waitReadyMs: number;
  name: string;
  stateDir: string;
  stateFile: string;
  ttlSeconds: number | undefined;
  serverHost: string;
  serverPort: number;
  proxies: ProxyRule[];
  poolSize: number;
  connectTimeoutMs: number;
  reconnect: boolean;
  token: string | undefined;
  requiresAuth: boolean;
  tls: boolean;
  tlsCa: string | undefined;
  tlsCert: string | undefined;
  tlsKey: string | undefined;
  tlsInsecure: boolean;
  configPath: string | undefined;
} {
  const { values, positionals } = parseArgs({
    args,
    allowPositionals: true,
    strict: true,
    options: {
      server: { type: 'string', short: 's' },
      tcp: { type: 'string', short: 'p', multiple: true },
      'pool-size': { type: 'string' },
      'connect-timeout': { type: 'string' },
      'no-reconnect': { type: 'boolean' },
      token: { type: 'string' },
      'token-env': { type: 'string' },
      'insecure-no-auth': { type: 'boolean' },
      tls: { type: 'boolean' },
      'tls-ca': { type: 'string' },
      'tls-cert': { type: 'string' },
      'tls-key': { type: 'string' },
      'tls-insecure': { type: 'boolean' },
      config: { type: 'string' },
      name: { type: 'string' },
      'state-dir': { type: 'string' },
      ttl: { type: 'string' },
      detach: { type: 'boolean' },
      'wait-ready-ms': { type: 'string' },
      'dry-run': { type: 'boolean' },
      json: { type: 'boolean' },
      quiet: { type: 'boolean' },
    },
  });

  if (positionals.length > 0) {
    throw new NeatFrpError('E_INVALID_ARGS', `Unexpected positional argument(s): ${positionals.join(', ')}`);
  }

  const cfg = values.config ? readConfigFile(values.config) : {};
  const { name, stateDir, stateFile } = resolveConfiguredState(
    cfg,
    'client',
    values.name,
    values['state-dir'],
  );
  const serverRaw = values.server ?? asString(cfg['server']) ?? '127.0.0.1:7000';
  const { host: serverHost, port: serverPort } = parseHostPort(serverRaw, '127.0.0.1', 'server');

  const existingNames = new Set<string>();
  const proxies: ProxyRule[] = [];

  const cfgProxies = cfg['proxies'];
  if (cfgProxies !== undefined) {
    if (!Array.isArray(cfgProxies)) {
      throw new NeatFrpError('E_CONFIG', 'config.proxies must be an array');
    }
    cfgProxies.forEach((raw, idx) => {
      proxies.push(normalizeProxyRule(raw, idx, existingNames));
    });
  }
  for (const spec of values.tcp ?? []) {
    proxies.push(parseProxySpec(spec, existingNames));
  }

  if (proxies.length === 0) {
    throw new NeatFrpError(
      'E_INVALID_ARGS',
      'At least one proxy rule is required (-p/--tcp or config.proxies)',
    );
  }

  const poolSize =
    values['pool-size'] !== undefined
      ? parsePositiveInt(values['pool-size'], '--pool-size', true)
      : parseConfigPositiveInt(cfg['poolSize'], 'config.poolSize', true) ?? 4;
  const connectTimeoutMs =
    values['connect-timeout'] !== undefined
      ? parsePositiveInt(values['connect-timeout'], '--connect-timeout')
      : parseConfigPositiveInt(cfg['connectTimeoutMs'], 'config.connectTimeoutMs') ?? 10_000;
  const reconnect = values['no-reconnect'] ? false : (asBoolean(cfg['reconnect']) ?? true);
  const ttlSeconds =
    values.ttl !== undefined
      ? parsePositiveInt(values.ttl, '--ttl')
      : parseConfigPositiveInt(cfg['ttl'], 'config.ttl');
  const waitReadyMs =
    values['wait-ready-ms'] !== undefined
      ? parsePositiveInt(values['wait-ready-ms'], '--wait-ready-ms')
      : 10_000;
  const tls = values.tls ?? asBoolean(cfg['tls']) ?? false;
  const tlsCa = values['tls-ca'] ?? asString(cfg['tlsCa']);
  const tlsCert = values['tls-cert'] ?? asString(cfg['tlsCert']);
  const tlsKey = values['tls-key'] ?? asString(cfg['tlsKey']);
  const tlsInsecure = values['tls-insecure'] ?? asBoolean(cfg['tlsInsecure']) ?? false;
  const insecureNoAuth = values['insecure-no-auth'] ?? asBoolean(cfg['insecureNoAuth']) ?? false;

  if ((tlsCert !== undefined) !== (tlsKey !== undefined)) {
    throw new NeatFrpError('E_CONFIG', 'Both --tls-cert and --tls-key must be provided together');
  }
  if (!tls && (tlsCa !== undefined || tlsCert !== undefined || tlsKey !== undefined || tlsInsecure)) {
    throw new NeatFrpError(
      'E_CONFIG',
      'TLS options (--tls-ca, --tls-cert, --tls-key, --tls-insecure) require --tls to be enabled',
    );
  }

  const { token, requiresAuth } = resolveToken({
    tokenFlag: values.token,
    tokenEnvName: values['token-env'],
    configToken: cfg['token'],
    insecureNoAuth,
  });

  return {
    json: values.json ?? false,
    quiet: values.quiet ?? false,
    dryRun: values['dry-run'] ?? false,
    detach: values.detach ?? false,
    waitReadyMs,
    name,
    stateDir,
    stateFile,
    ttlSeconds,
    serverHost,
    serverPort,
    proxies,
    poolSize,
    connectTimeoutMs,
    reconnect,
    token,
    requiresAuth,
    tls,
    tlsCa,
    tlsCert,
    tlsKey,
    tlsInsecure,
    configPath: values.config,
  };
}

async function runServerCommand(rawArgs: string[], fullArgv: string[]): Promise<void> {
  const parsed = parseServerArgs(rawArgs);
  const logger = createLogger({ json: parsed.json, quiet: parsed.quiet });

  if (parsed.dryRun) {
    const summary = redactSecrets({
      ok: true,
      dryRun: true,
      role: 'server',
      name: parsed.name,
      stateDir: parsed.stateDir,
      stateFile: parsed.stateFile,
      bind: parsed.bind,
      port: parsed.port,
      proxyBind: parsed.proxyBind,
      allowPorts: parsePortRanges(parsed.allowPortsRaw),
      maxSessions: parsed.maxSessions,
      maxProxies: parsed.maxProxies,
      maxConns: parsed.maxConns,
      poolTarget: parsed.poolTarget,
      heartbeatIntervalMs: parsed.heartbeatIntervalMs,
      heartbeatTimeoutMs: parsed.heartbeatTimeoutMs,
      requiresAuth: parsed.requiresAuth,
      token: parsed.token,
      tls: parsed.tlsCert !== undefined && parsed.tlsKey !== undefined,
      ttlSeconds: parsed.ttlSeconds ?? null,
    });
    logger.data(summary);
    return;
  }

  if (parsed.detach && !IS_DETACH_CHILD) {
    ensureStateFileNotRunning(parsed.stateFile);
    await spawnDetachedChild(fullArgv, parsed.waitReadyMs, logger);
    return;
  }

  ensureStateFileNotRunning(parsed.stateFile);

  const startedAt = new Date().toISOString();
  const processFingerprint = readProcessFingerprint(process.pid);
  const stateOwner = { pid: process.pid, startedAt, process: processFingerprint };
  let state: RuntimeState = 'starting';
  let serverPort = parsed.port;
  let tlsEnabled = parsed.tlsCert !== undefined && parsed.tlsKey !== undefined;
  let currentStats = {
    activeConns: 0,
    totalConns: 0,
    bytesIn: 0,
    bytesOut: 0,
    reconnects: 0,
    errors: 0,
    idlePoolSize: 0,
    activeSessions: 0,
  };
  let getProxies = (): RegisteredProxy[] => [];

  const flushState = (strict = false): void => {
    const record: StateRecord = {
      version: VERSION,
      role: 'server',
      name: parsed.name,
      pid: process.pid,
      ...(processFingerprint ? { process: processFingerprint } : {}),
      state,
      stateDir: parsed.stateDir,
      stateFile: parsed.stateFile,
      startedAt,
      updatedAt: new Date().toISOString(),
      endpoint: `${parsed.bind}:${serverPort}`,
      tls: tlsEnabled,
      requiresAuth: parsed.requiresAuth,
      ...(parsed.ttlSeconds !== undefined ? { ttlSeconds: parsed.ttlSeconds } : {}),
      proxies: getProxies(),
      stats: currentStats,
    };
    try {
      writeStateAtomic(parsed.stateFile, record);
    } catch (err) {
      if (strict) throw err;
      // Avoid crashing active server on transient state-file errors.
    }
  };

  // Fail fast on unsafe/unwritable state directory before binding ports.
  flushState(true);

  let server: Awaited<ReturnType<typeof startTunnelServer>>;
  try {
    server = await startTunnelServer({
      bind: parsed.bind,
      port: parsed.port,
      proxyBind: parsed.proxyBind,
      allowPorts: parsePortRanges(parsed.allowPortsRaw),
      maxSessions: parsed.maxSessions,
      maxProxies: parsed.maxProxies,
      maxConns: parsed.maxConns,
      poolTarget: parsed.poolTarget,
      heartbeatIntervalMs: parsed.heartbeatIntervalMs,
      heartbeatTimeoutMs: parsed.heartbeatTimeoutMs,
      workAcquireTimeoutMs: 10_000,
      token: parsed.token,
      requiresAuth: parsed.requiresAuth,
      tlsCert: parsed.tlsCert,
      tlsKey: parsed.tlsKey,
      tlsCa: parsed.tlsCa,
      logger,
      onStatsChange: () => {
        currentStats = {
          ...server.stats.snapshot(),
          activeSessions: server.stats.activeSessions ?? 0,
        };
        flushState();
      },
    });
  } catch (err) {
    removeStateFileIfOwned(parsed.stateFile, stateOwner);
    throw err;
  }

  serverPort = server.port;
  tlsEnabled = server.tlsEnabled;
  getProxies = () => server.getProxies();
  currentStats = {
    ...server.stats.snapshot(),
    activeSessions: server.stats.activeSessions ?? 0,
  };
  state = 'ready';
  try {
    flushState(true);
  } catch (err) {
    await server.close();
    removeStateFileIfOwned(parsed.stateFile, stateOwner);
    throw err;
  }

  const stateTimer = setInterval(() => {
    currentStats = {
      ...server.stats.snapshot(),
      activeSessions: server.stats.activeSessions ?? 0,
    };
    flushState();
  }, 2000);
  stateTimer.unref?.();

  const readyPayload: Record<string, unknown> = {
    ok: true,
    role: 'server',
    name: parsed.name,
    pid: process.pid,
    stateDir: parsed.stateDir,
    stateFile: parsed.stateFile,
    endpoint: `${parsed.bind}:${serverPort}`,
    port: serverPort,
    tls: tlsEnabled,
    requiresAuth: parsed.requiresAuth,
    proxies: [],
  };

  notifyParent({ type: 'ready', payload: readyPayload });
  logger.event('ready', readyPayload, formatReadyHuman(readyPayload));

  await new Promise<void>((resolve) => {
    let closing = false;
    let ttlTimer: NodeJS.Timeout | undefined;
    const shutdown = (reason: string): void => {
      if (closing) return;
      closing = true;
      state = 'stopping';
      if (ttlTimer) clearTimeout(ttlTimer);
      clearInterval(stateTimer);
      logger.info(`Shutting down server (${reason})`);
      void server.close().finally(() => {
        removeStateFileIfOwned(parsed.stateFile, stateOwner);
        resolve();
      });
    };

    if (parsed.ttlSeconds !== undefined) {
      ttlTimer = setTimeout(() => shutdown('ttl_expired'), parsed.ttlSeconds * 1000);
      ttlTimer.unref?.();
    }
    process.once('SIGINT', () => shutdown('SIGINT'));
    process.once('SIGTERM', () => shutdown('SIGTERM'));
  });
}

async function runClientCommand(rawArgs: string[], fullArgv: string[]): Promise<void> {
  const parsed = parseClientArgs(rawArgs);
  const logger = createLogger({ json: parsed.json, quiet: parsed.quiet });

  if (parsed.dryRun) {
    const summary = redactSecrets({
      ok: true,
      dryRun: true,
      role: 'client',
      name: parsed.name,
      stateDir: parsed.stateDir,
      stateFile: parsed.stateFile,
      server: `${parsed.serverHost}:${parsed.serverPort}`,
      proxies: parsed.proxies,
      poolSize: parsed.poolSize,
      connectTimeoutMs: parsed.connectTimeoutMs,
      reconnect: parsed.reconnect,
      requiresAuth: parsed.requiresAuth,
      token: parsed.token,
      tls: parsed.tls,
      tlsInsecure: parsed.tlsInsecure,
      ttlSeconds: parsed.ttlSeconds ?? null,
    });
    logger.data(summary);
    return;
  }

  if (parsed.detach && !IS_DETACH_CHILD) {
    ensureStateFileNotRunning(parsed.stateFile);
    await spawnDetachedChild(fullArgv, parsed.waitReadyMs, logger);
    return;
  }

  ensureStateFileNotRunning(parsed.stateFile);

  const startedAt = new Date().toISOString();
  const processFingerprint = readProcessFingerprint(process.pid);
  let state: RuntimeState = 'starting';
  let lastError: { code: string; message: string } | undefined;
  let notifiedParentReady = false;
  let activeProxies: RegisteredProxy[] = [];
  let clientHandle: ReturnType<typeof startTunnelClient> | undefined;

  const flushState = (strict = false): void => {
    const record: StateRecord = {
      version: VERSION,
      role: 'client',
      name: parsed.name,
      pid: process.pid,
      ...(processFingerprint ? { process: processFingerprint } : {}),
      state,
      stateDir: parsed.stateDir,
      stateFile: parsed.stateFile,
      startedAt,
      updatedAt: new Date().toISOString(),
      endpoint: `${parsed.serverHost}:${parsed.serverPort}`,
      tls: parsed.tls,
      requiresAuth: parsed.requiresAuth,
      ...(parsed.ttlSeconds !== undefined ? { ttlSeconds: parsed.ttlSeconds } : {}),
      proxies: activeProxies,
      stats: clientHandle?.stats.snapshot() ?? {
        activeConns: 0,
        totalConns: 0,
        bytesIn: 0,
        bytesOut: 0,
        reconnects: 0,
        errors: 0,
        idlePoolSize: 0,
      },
      ...(lastError ? { lastError } : {}),
    };
    try {
      writeStateAtomic(parsed.stateFile, record);
    } catch (err) {
      if (strict) throw err;
      // Avoid crashing active client on transient state-file errors.
    }
  };

  // Fail fast on unsafe/unwritable state directory before opening connections.
  flushState(true);

  clientHandle = startTunnelClient({
    serverHost: parsed.serverHost,
    serverPort: parsed.serverPort,
    proxies: parsed.proxies,
    poolSize: parsed.poolSize,
    connectTimeoutMs: parsed.connectTimeoutMs,
    reconnect: parsed.reconnect,
    token: parsed.token,
    tls: parsed.tls,
    tlsCa: parsed.tlsCa,
    tlsCert: parsed.tlsCert,
    tlsKey: parsed.tlsKey,
    tlsInsecure: parsed.tlsInsecure,
    logger,
    onStateChange: (nextState, err) => {
      state = nextState;
      lastError = err ? { code: err.code, message: err.message } : undefined;
      flushState();
      if (nextState === 'reconnecting' && err) {
        logger.event('reconnecting', { code: err.code, message: err.message });
      }
    },
    onReady: (registered) => {
      activeProxies = registered;
      state = 'ready';
      lastError = undefined;
      flushState();

      const readyPayload: Record<string, unknown> = {
        ok: true,
        role: 'client',
        name: parsed.name,
        pid: process.pid,
        stateDir: parsed.stateDir,
        stateFile: parsed.stateFile,
        endpoint: `${parsed.serverHost}:${parsed.serverPort}`,
        tls: parsed.tls,
        proxies: registered,
      };
      if (!notifiedParentReady) {
        notifiedParentReady = true;
        notifyParent({ type: 'ready', payload: readyPayload });
      }
      logger.event('ready', readyPayload, formatReadyHuman(readyPayload));
    },
  });

  const stateTimer = setInterval(flushState, 2000);
  stateTimer.unref?.();

  let ttlTimer: NodeJS.Timeout | undefined;
  let stopping = false;
  const shutdown = (reason: string): void => {
    if (stopping) return;
    stopping = true;
    if (ttlTimer) clearTimeout(ttlTimer);
    clearInterval(stateTimer);
    logger.info(`Shutting down client (${reason})`);
    void clientHandle?.stop();
  };

  if (parsed.ttlSeconds !== undefined) {
    ttlTimer = setTimeout(() => shutdown('ttl_expired'), parsed.ttlSeconds * 1000);
    ttlTimer.unref?.();
  }
  const onSigInt = (): void => shutdown('SIGINT');
  const onSigTerm = (): void => shutdown('SIGTERM');
  process.once('SIGINT', onSigInt);
  process.once('SIGTERM', onSigTerm);

  try {
    await clientHandle.done;
  } finally {
    clearInterval(stateTimer);
    if (ttlTimer) clearTimeout(ttlTimer);
    process.off('SIGINT', onSigInt);
    process.off('SIGTERM', onSigTerm);
    removeStateFileIfOwned(parsed.stateFile, {
      pid: process.pid,
      startedAt,
      process: processFingerprint,
    });
  }
}

function parseStateTargetArgs(rawArgs: string[], includeTimeout: boolean): {
  stateDir: string;
  stateFile: string;
  json: boolean;
  quiet: boolean;
  timeoutMs: number;
} {
  const { values, positionals } = parseArgs({
    args: rawArgs,
    allowPositionals: true,
    strict: true,
    options: {
      role: { type: 'string' },
      name: { type: 'string' },
      'state-dir': { type: 'string' },
      json: { type: 'boolean' },
      quiet: { type: 'boolean' },
      ...(includeTimeout ? { 'timeout-ms': { type: 'string' as const } } : {}),
    },
  });

  if (positionals.length > 0) {
    throw new NeatFrpError('E_INVALID_ARGS', `Unexpected positional argument(s): ${positionals.join(', ')}`);
  }

  const role = values.role ?? 'client';
  if (role !== 'server' && role !== 'client') {
    throw new NeatFrpError('E_INVALID_ARGS', `Invalid --role: "${role}" (expected "server" or "client")`);
  }
  const name = validateInstanceName(values.name ?? 'default');
  const stateDir = resolveStateDir(values['state-dir']);
  const stateFile = stateFilePath(stateDir, role, name);
  const timeoutRaw = (values as Record<string, unknown>)['timeout-ms'];
  const timeoutMs =
    typeof timeoutRaw === 'string' ? parsePositiveInt(timeoutRaw, '--timeout-ms') : 5000;

  return {
    stateDir,
    stateFile,
    json: values.json ?? false,
    quiet: values.quiet ?? false,
    timeoutMs,
  };
}

async function runStatusCommand(rawArgs: string[]): Promise<void> {
  const { stateFile, json, quiet } = parseStateTargetArgs(rawArgs, false);
  const logger = createLogger({ json, quiet });
  const status = readStatus(stateFile);
  const statusLabel = status.running
    ? status.state
    : status.staleReason === 'pid_reused'
      ? 'stopped (stale: pid reused)'
      : 'stopped';
  const humanLines = [
    `neatfrp ${status.role} (${status.name}) status: ${statusLabel} (pid=${status.pid})`,
    `  stateDir: ${status.stateDir}`,
    `  stateFile: ${status.stateFile}`,
    `  uptime: ${Math.round(status.uptimeMs / 1000)}s`,
    `  conns: active=${status.stats.activeConns} total=${status.stats.totalConns} idlePool=${status.stats.idlePoolSize}`,
    `  bytes: in=${status.stats.bytesIn} out=${status.stats.bytesOut} reconnects=${status.stats.reconnects}`,
    ...status.proxies.map((p) => `  proxy: ${formatProxyLine(p)}`),
  ];
  logger.data(status, humanLines.join('\n'));
}

async function runStopCommand(rawArgs: string[]): Promise<void> {
  const { stateFile, json, quiet, timeoutMs } = parseStateTargetArgs(rawArgs, true);
  const logger = createLogger({ json, quiet });
  const result = await stopByStateFile(stateFile, timeoutMs);
  const human =
    result.alreadyStopped && result.reason === 'pid_reused'
      ? `neatfrp pid=${result.pid} does not match recorded process (pid reused; cleaned stale state file)`
      : result.alreadyStopped
        ? `neatfrp pid=${result.pid} was already stopped (cleaned stale state file)`
        : `neatfrp pid=${result.pid} stopped${result.forced ? ' (forced)' : ''}`;
  logger.data(result, human);
}

async function main(): Promise<void> {
  const argv = process.argv.slice(2);
  const command = argv[0];
  const rest = argv.slice(1);
  const jsonRequested = argv.includes('--json');

  try {
    if (!command || command === 'help' || command === '--help' || command === '-h') {
      if (jsonRequested) {
        process.stdout.write(`${JSON.stringify(CAPABILITIES)}\n`);
      } else {
        process.stdout.write(`${renderHelp()}\n`);
      }
      return;
    }

    if (command === '--version' || command === '-v' || command === 'version') {
      if (jsonRequested) {
        process.stdout.write(`${JSON.stringify({ ok: true, name: 'neatfrp', version: VERSION })}\n`);
      } else {
        process.stdout.write(`${VERSION}\n`);
      }
      return;
    }

    if (command === 'capabilities') {
      process.stdout.write(`${JSON.stringify(CAPABILITIES, null, jsonRequested ? 0 : 2)}\n`);
      return;
    }

    if (command === 'server' || command === 'client' || command === 'status' || command === 'stop') {
      if (rest.includes('--help') || rest.includes('-h')) {
        if (jsonRequested) {
          process.stdout.write(`${JSON.stringify({ ok: true, command, ...CAPABILITIES.commands[command] })}\n`);
        } else {
          const cmdMeta = CAPABILITIES.commands[command];
          const lines = [`neatfrp ${command} - ${cmdMeta.summary}`, '', 'Options:'];
          for (const [flag, desc] of Object.entries(cmdMeta.options)) {
            lines.push(`  ${flag.padEnd(28)} ${desc}`);
          }
          process.stdout.write(`${lines.join('\n')}\n`);
        }
        return;
      }
    }

    if (command === 'server') {
      await runServerCommand(rest, argv);
      return;
    }

    if (command === 'client') {
      await runClientCommand(rest, argv);
      return;
    }

    if (command === 'status') {
      await runStatusCommand(rest);
      return;
    }

    if (command === 'stop') {
      await runStopCommand(rest);
      return;
    }

    throw new NeatFrpError('E_INVALID_ARGS', `Unknown command: "${command}"`, {
      hint: 'Valid commands: server, client, status, stop, capabilities, help.',
    });
  } catch (err) {
    const neatFrpErr =
      err instanceof NeatFrpError
        ? err
        : err instanceof TypeError && 'code' in err && String((err as { code?: unknown }).code).startsWith('ERR_PARSE_ARGS')
          ? new NeatFrpError('E_INVALID_ARGS', err.message, { cause: err })
          : toNeatFrpError(err);

    notifyParent({ type: 'error', payload: neatFrpErr.toJSON(), exitCode: neatFrpErr.exitCode });

    if (jsonRequested) {
      process.stderr.write(`${JSON.stringify(neatFrpErr.toJSON())}\n`);
    } else {
      process.stderr.write(`[neatfrp:error] ${neatFrpErr.code}: ${neatFrpErr.message}\n`);
      process.stderr.write(`[neatfrp:hint] ${neatFrpErr.hint}\n`);
    }
    process.exitCode = neatFrpErr.exitCode;
  }
}

void main();
