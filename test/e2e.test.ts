import assert from 'node:assert/strict';
import { execFile, execFileSync } from 'node:child_process';
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import http from 'node:http';
import net, { type AddressInfo } from 'node:net';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';
import { promisify } from 'node:util';
import { computeControlProof } from '../src/auth.js';
import { startTunnelClient } from '../src/client.js';
import { VERSION } from '../src/commands.js';
import { ERROR_CATALOG, EXIT_CODES, NeatFrpError } from '../src/errors.js';
import { createLogger } from '../src/logger.js';
import { FrameReader, MAX_FRAME_BYTES, sendFrame } from '../src/protocol.js';
import { startTunnelServer } from '../src/server.js';

const execFileAsync = promisify(execFile);
const TEST_DIR = dirname(fileURLToPath(import.meta.url));
const PROJECT_ROOT = resolve(TEST_DIR, '../..');
const CLI_PATH = join(PROJECT_ROOT, 'dist/cli.js');
const SILENT_LOGGER = createLogger({ json: false, quiet: true });

function listen(server: net.Server | http.Server, port = 0): Promise<number> {
  return new Promise((resolvePromise, reject) => {
    server.once('error', reject);
    server.listen({ host: '127.0.0.1', port }, () => {
      const addr = server.address() as AddressInfo;
      resolvePromise(addr.port);
    });
  });
}

function close(server: net.Server | http.Server): Promise<void> {
  return new Promise((resolvePromise) => {
    if (!server.listening) {
      resolvePromise();
      return;
    }
    if (server instanceof http.Server) {
      server.closeAllConnections?.();
    }
    server.close(() => resolvePromise());
  });
}

async function runCli(
  args: string[],
  env: NodeJS.ProcessEnv = {},
): Promise<{ stdout: string; stderr: string; code: number }> {
  try {
    const res = await execFileAsync(process.execPath, [CLI_PATH, ...args], {
      env: { ...process.env, ...env },
      timeout: 15_000,
    });
    return { stdout: res.stdout, stderr: res.stderr, code: 0 };
  } catch (err) {
    const e = err as { stdout?: string; stderr?: string; code?: number };
    return {
      stdout: e.stdout ?? '',
      stderr: e.stderr ?? '',
      code: typeof e.code === 'number' ? e.code : 1,
    };
  }
}

function tcpRoundTrip(port: number, payload: Buffer): Promise<Buffer> {
  return new Promise((resolvePromise, reject) => {
    const socket = net.connect({ host: '127.0.0.1', port });
    const chunks: Buffer[] = [];
    let received = 0;

    socket.once('error', reject);
    socket.once('connect', () => {
      socket.write(payload);
    });
    socket.on('data', (chunk: Buffer) => {
      chunks.push(chunk);
      received += chunk.length;
      if (received >= payload.length) {
        socket.end();
        resolvePromise(Buffer.concat(chunks, received));
      }
    });
  });
}

function waitForReady<T>(start: (onReady: (value: T) => void) => void): Promise<T> {
  return new Promise((resolvePromise) => start(resolvePromise));
}

test('TCP tunnel forwards concurrent connections and large payloads intact', async () => {
  const echoServer = net.createServer((sock) => {
    sock.pipe(sock);
  });
  const localPort = await listen(echoServer);

  const server = await startTunnelServer({
    bind: '127.0.0.1',
    port: 0,
    proxyBind: '127.0.0.1',
    allowPorts: [],
    maxSessions: 8,
    maxProxies: 8,
    maxConns: 64,
    poolTarget: 4,
    heartbeatIntervalMs: 5000,
    heartbeatTimeoutMs: 15000,
    workAcquireTimeoutMs: 5000,
    token: 'tcp-secret',
    requiresAuth: true,
    logger: SILENT_LOGGER,
  });

  let client: ReturnType<typeof startTunnelClient> | undefined;
  try {
    const registered = await waitForReady<Array<{ remotePort: number }>>((onReady) => {
      client = startTunnelClient({
        serverHost: '127.0.0.1',
        serverPort: server.port,
        proxies: [
          {
            name: 'echo',
            type: 'tcp',
            localHost: '127.0.0.1',
            localPort,
            remotePort: 0,
          },
        ],
        poolSize: 4,
        connectTimeoutMs: 5000,
        reconnect: false,
        token: 'tcp-secret',
        tls: false,
        logger: SILENT_LOGGER,
        onReady,
      });
    });

    const remotePort = registered[0]!.remotePort;
    assert.ok(remotePort > 0);

    const payloads = [
      Buffer.from('hello neatfrp'),
      Buffer.alloc(512 * 1024, 0x61),
      Buffer.alloc(512 * 1024, 0x42),
      Buffer.from('concurrent-check'),
    ];
    const results = await Promise.all(payloads.map((p) => tcpRoundTrip(remotePort, p)));
    for (let i = 0; i < payloads.length; i += 1) {
      assert.deepEqual(results[i], payloads[i]);
    }
    assert.ok(server.stats.totalConns >= 4);
  } finally {
    await client?.stop();
    await server.close();
    await close(echoServer);
  }
});

test('TCP tunnel forwards HTTP, WebSocket upgrade, and closes on unreachable target', async () => {
  const localHttp = http.createServer((req, res) => {
    const chunks: Buffer[] = [];
    req.on('data', (c: Buffer) => chunks.push(c));
    req.on('end', () => {
      res.setHeader('content-type', 'application/json');
      res.end(
        JSON.stringify({
          method: req.method,
          url: req.url,
          host: req.headers.host,
          body: Buffer.concat(chunks).toString('utf8'),
        }),
      );
    });
  });

  const upgradeSockets = new Set<net.Socket>();
  localHttp.on('upgrade', (req, socket) => {
    const netSock = socket as net.Socket;
    upgradeSockets.add(netSock);
    netSock.once('close', () => upgradeSockets.delete(netSock));
    netSock.once('error', () => netSock.destroy());
    netSock.write(
      'HTTP/1.1 101 Switching Protocols\r\n' +
        'Upgrade: websocket\r\n' +
        'Connection: Upgrade\r\n' +
        `X-Upstream-Host: ${req.headers.host ?? ''}\r\n` +
        '\r\n',
    );
    netSock.on('data', (buf: Buffer) => {
      netSock.write(`echo:${buf.toString('utf8')}`);
    });
  });

  const localPort = await listen(localHttp);

  const server = await startTunnelServer({
    bind: '127.0.0.1',
    port: 0,
    proxyBind: '127.0.0.1',
    allowPorts: [],
    maxSessions: 8,
    maxProxies: 8,
    maxConns: 64,
    poolTarget: 2,
    heartbeatIntervalMs: 5000,
    heartbeatTimeoutMs: 15000,
    workAcquireTimeoutMs: 5000,
    requiresAuth: false,
    logger: SILENT_LOGGER,
  });

  const temp = net.createServer();
  const deadLocalPort = await listen(temp);
  await close(temp);

  let client: ReturnType<typeof startTunnelClient> | undefined;
  try {
    const registered = await waitForReady<Array<{ name: string; remotePort: number }>>((onReady) => {
      client = startTunnelClient({
        serverHost: '127.0.0.1',
        serverPort: server.port,
        proxies: [
          {
            name: 'web',
            type: 'tcp',
            localHost: '127.0.0.1',
            localPort,
            remotePort: 0,
          },
          {
            name: 'dead',
            type: 'tcp',
            localHost: '127.0.0.1',
            localPort: deadLocalPort,
            remotePort: 0,
          },
        ],
        poolSize: 2,
        connectTimeoutMs: 5000,
        reconnect: false,
        tls: false,
        logger: SILENT_LOGGER,
        onReady,
      });
    });

    const web = registered.find((p) => p.name === 'web')!;
    const dead = registered.find((p) => p.name === 'dead')!;

    const postRes = await fetch(`http://127.0.0.1:${web.remotePort}/api/echo?x=1`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ msg: 'hi' }),
    });
    assert.equal(postRes.status, 200);
    const body = (await postRes.json()) as Record<string, unknown>;
    assert.equal(body['method'], 'POST');
    assert.equal(body['url'], '/api/echo?x=1');
    assert.equal(body['host'], `127.0.0.1:${web.remotePort}`);
    assert.equal(body['body'], JSON.stringify({ msg: 'hi' }));

    // Unreachable local target closes the forwarded TCP connection cleanly.
    await assert.rejects(() => fetch(`http://127.0.0.1:${dead.remotePort}/`));

    // WebSocket / HTTP Upgrade passes through transparently over TCP.
    const upgradeReply = await new Promise<string>((resolvePromise, reject) => {
      const sock = net.connect({ host: '127.0.0.1', port: web.remotePort });
      let buf = '';
      sock.once('error', reject);
      sock.once('connect', () => {
        sock.write(
          'GET /ws HTTP/1.1\r\n' +
            `Host: 127.0.0.1:${web.remotePort}\r\n` +
            'Upgrade: websocket\r\n' +
            'Connection: Upgrade\r\n' +
            '\r\n',
        );
      });
      let sentMsg = false;
      sock.on('data', (chunk: Buffer) => {
        buf += chunk.toString('utf8');
        if (!sentMsg && buf.includes('\r\n\r\n')) {
          sentMsg = true;
          sock.write('ping-ws');
        }
        if (buf.includes('echo:ping-ws')) {
          sock.end();
          resolvePromise(buf);
        }
      });
    });
    assert.ok(upgradeReply.includes('101 Switching Protocols'));
    assert.ok(upgradeReply.includes(`X-Upstream-Host: 127.0.0.1:${web.remotePort}`));
    assert.ok(upgradeReply.includes('echo:ping-ws'));
  } finally {
    await client?.stop();
    await server.close();
    for (const s of upgradeSockets) s.destroy();
    await close(localHttp);
  }
});

test('server rejects invalid tokens and out-of-range ports with semantic error codes', async () => {
  const server = await startTunnelServer({
    bind: '127.0.0.1',
    port: 0,
    proxyBind: '127.0.0.1',
    allowPorts: [{ min: 25000, max: 25020 }],
    maxSessions: 4,
    maxProxies: 4,
    maxConns: 16,
    poolTarget: 1,
    heartbeatIntervalMs: 5000,
    heartbeatTimeoutMs: 15000,
    workAcquireTimeoutMs: 3000,
    token: 'good-secret',
    requiresAuth: true,
    logger: SILENT_LOGGER,
  });

  try {
    const badAuth = startTunnelClient({
      serverHost: '127.0.0.1',
      serverPort: server.port,
      proxies: [
        { name: 'a', type: 'tcp', localHost: '127.0.0.1', localPort: 3000, remotePort: 0 },
      ],
      poolSize: 1,
      connectTimeoutMs: 3000,
      reconnect: true,
      token: 'wrong-secret',
      tls: false,
      logger: SILENT_LOGGER,
    });
    await assert.rejects(
      () => badAuth.done,
      (err: unknown) => err instanceof NeatFrpError && err.code === 'E_AUTH_FAILED' && err.exitCode === EXIT_CODES.AUTH,
    );

    // Client without token connecting to auth-enabled server fails with E_MISSING_TOKEN.
    const missingToken = startTunnelClient({
      serverHost: '127.0.0.1',
      serverPort: server.port,
      proxies: [
        { name: 'no-tok', type: 'tcp', localHost: '127.0.0.1', localPort: 3000, remotePort: 0 },
      ],
      poolSize: 1,
      connectTimeoutMs: 3000,
      reconnect: false,
      tls: false,
      logger: SILENT_LOGGER,
    });
    await assert.rejects(
      () => missingToken.done,
      (err: unknown) =>
        err instanceof NeatFrpError && err.code === 'E_MISSING_TOKEN' && err.exitCode === EXIT_CODES.USAGE,
    );

    const forbiddenPort = startTunnelClient({
      serverHost: '127.0.0.1',
      serverPort: server.port,
      proxies: [
        { name: 'b', type: 'tcp', localHost: '127.0.0.1', localPort: 3000, remotePort: 29999 },
      ],
      poolSize: 1,
      connectTimeoutMs: 3000,
      reconnect: false,
      token: 'good-secret',
      tls: false,
      logger: SILENT_LOGGER,
    });
    await assert.rejects(
      () => forbiddenPort.done,
      (err: unknown) =>
        err instanceof NeatFrpError &&
        err.code === 'E_PORT_FORBIDDEN' &&
        err.exitCode === EXIT_CODES.PORT_OR_LIMIT,
    );

    // Dynamic remotePort 0 must stay inside --allow-ports.
    let okClient: ReturnType<typeof startTunnelClient> | undefined;
    try {
      const reg = await waitForReady<Array<{ remotePort: number }>>((onReady) => {
        okClient = startTunnelClient({
          serverHost: '127.0.0.1',
          serverPort: server.port,
          proxies: [
            { name: 'c', type: 'tcp', localHost: '127.0.0.1', localPort: 3000, remotePort: 0 },
          ],
          poolSize: 1,
          connectTimeoutMs: 3000,
          reconnect: false,
          token: 'good-secret',
          tls: false,
          logger: SILENT_LOGGER,
          onReady,
        });
      });
      const port = reg[0]!.remotePort;
      assert.ok(port >= 25000 && port <= 25020, `expected port in 25000-25020, got ${port}`);
    } finally {
      await okClient?.stop();
    }
  } finally {
    await server.close();
  }
});

test('TLS tunnel works with CA-verified certificates', async () => {
  let hasOpenSsl = true;
  try {
    execFileSync('openssl', ['version'], { stdio: 'ignore' });
  } catch {
    hasOpenSsl = false;
  }
  if (!hasOpenSsl) return;

  const certDir = mkdtempSync(join(tmpdir(), 'neatfrp-tls-'));
  const keyPath = join(certDir, 'server.key');
  const certPath = join(certDir, 'server.crt');

  execFileSync(
    'openssl',
    [
      'req',
      '-x509',
      '-newkey',
      'rsa:2048',
      '-keyout',
      keyPath,
      '-out',
      certPath,
      '-days',
      '1',
      '-nodes',
      '-subj',
      '/CN=127.0.0.1',
      '-addext',
      'subjectAltName=IP:127.0.0.1',
    ],
    { stdio: 'ignore' },
  );

  const localHttp = http.createServer((_req, res) => {
    res.end('over-tls');
  });
  const localPort = await listen(localHttp);

  const server = await startTunnelServer({
    bind: '127.0.0.1',
    port: 0,
    proxyBind: '127.0.0.1',
    allowPorts: [],
    maxSessions: 4,
    maxProxies: 4,
    maxConns: 16,
    poolTarget: 2,
    heartbeatIntervalMs: 5000,
    heartbeatTimeoutMs: 15000,
    workAcquireTimeoutMs: 3000,
    token: 'tls-secret',
    requiresAuth: true,
    tlsCert: certPath,
    tlsKey: keyPath,
    logger: SILENT_LOGGER,
  });

  let client: ReturnType<typeof startTunnelClient> | undefined;
  try {
    const reg = await waitForReady<Array<{ remotePort: number }>>((onReady) => {
      client = startTunnelClient({
        serverHost: '127.0.0.1',
        serverPort: server.port,
        proxies: [
          {
            name: 'tls-tcp',
            type: 'tcp',
            localHost: '127.0.0.1',
            localPort,
            remotePort: 0,
          },
        ],
        poolSize: 2,
        connectTimeoutMs: 3000,
        reconnect: false,
        token: 'tls-secret',
        tls: true,
        tlsCa: certPath,
        logger: SILENT_LOGGER,
        onReady,
      });
    });

    const res = await fetch(`http://127.0.0.1:${reg[0]!.remotePort}/`);
    assert.equal(await res.text(), 'over-tls');
  } finally {
    await client?.stop();
    await server.close();
    await close(localHttp);
    rmSync(certDir, { recursive: true, force: true });
  }
});

test('CLI supports capabilities, optional token, dry-run redaction, and detach/status/stop lifecycle', async () => {
  // capabilities --json
  const capRes = await runCli(['capabilities', '--json']);
  assert.equal(capRes.code, 0);
  const caps = JSON.parse(capRes.stdout) as Record<string, unknown>;
  assert.equal(caps['name'], 'neatfrp');
  assert.deepEqual(caps['transports'], ['tcp']);
  assert.ok(caps['exitCodes']);
  assert.ok(caps['errors']);

  // Missing token is allowed by default (requiresAuth: false).
  const noTokenDry = await runCli(['server', '--port', '0', '--dry-run', '--json'], { NEATFRP_TOKEN: '' });
  assert.equal(noTokenDry.code, 0, noTokenDry.stderr);
  const noTokenJson = JSON.parse(noTokenDry.stdout) as Record<string, unknown>;
  assert.equal(noTokenJson['requiresAuth'], false);

  // --insecure-no-auth disables auth even if NEATFRP_TOKEN is set.
  const noAuthOverride = await runCli(
    ['server', '--port', '0', '--insecure-no-auth', '--dry-run', '--json'],
    { NEATFRP_TOKEN: 'should-be-ignored' },
  );
  assert.equal(noAuthOverride.code, 0, noAuthOverride.stderr);
  const noAuthJson = JSON.parse(noAuthOverride.stdout) as Record<string, unknown>;
  assert.equal(noAuthJson['requiresAuth'], false);
  assert.ok(!noAuthOverride.stdout.includes('should-be-ignored'));

  // dry-run redacts secret token
  const dryRes = await runCli(
    ['client', '-s', '127.0.0.1:7000', '-p', '3000', '--dry-run', '--json'],
    { NEATFRP_TOKEN: 'super-secret-value' },
  );
  assert.equal(dryRes.code, 0);
  assert.ok(!dryRes.stdout.includes('super-secret-value'));
  const dryJson = JSON.parse(dryRes.stdout) as Record<string, unknown>;
  assert.equal(dryJson['token'], '[REDACTED]');
  assert.equal(dryJson['dryRun'], true);
  assert.equal(dryJson['requiresAuth'], true);

  // Full --detach (without NEATFRP_TOKEN) -> HTTP fetch over TCP -> status -> stop lifecycle
  const dir = mkdtempSync(join(tmpdir(), 'neatfrp-cli-'));
  const localHttp = http.createServer((_req, res) => {
    res.setHeader('content-type', 'application/json');
    res.end(JSON.stringify({ ok: true, source: 'local-app' }));
  });
  const localPort = await listen(localHttp);

  try {
    const serverStart = await runCli(
      [
        'server',
        '--bind',
        '127.0.0.1',
        '--proxy-bind',
        '127.0.0.1',
        '--port',
        '0',
        '--name',
        'srv-1',
        '--state-dir',
        dir,
        '--detach',
        '--json',
      ],
      { NEATFRP_TOKEN: '' },
    );
    assert.equal(serverStart.code, 0, serverStart.stderr);
    const serverReady = JSON.parse(serverStart.stdout) as {
      ok: boolean;
      event: string;
      port: number;
      pid: number;
      stateDir: string;
      stateFile: string;
      requiresAuth: boolean;
    };
    assert.equal(serverReady.ok, true);
    assert.equal(serverReady.event, 'ready');
    assert.equal(serverReady.requiresAuth, false);
    assert.equal(serverReady.stateDir, dir);
    assert.equal(serverReady.stateFile, join(dir, 'server-srv-1.json'));
    assert.ok(serverReady.port > 0);

    // Duplicate --detach on the same role/name/state-dir must fail cleanly instead of orphaning the old PID.
    const dupStart = await runCli(
      [
        'server',
        '--bind',
        '127.0.0.1',
        '--port',
        '0',
        '--name',
        'srv-1',
        '--state-dir',
        dir,
        '--detach',
        '--json',
      ],
      { NEATFRP_TOKEN: '' },
    );
    assert.equal(dupStart.code, EXIT_CODES.STATE);
    const dupErr = JSON.parse(dupStart.stderr) as { code: string };
    assert.equal(dupErr.code, 'E_STATE_FILE');

    const clientStart = await runCli(
      [
        'client',
        '-s',
        `127.0.0.1:${serverReady.port}`,
        '-p',
        `${localPort}:0`,
        '--name',
        'cli-1',
        '--state-dir',
        dir,
        '--detach',
        '--json',
      ],
      { NEATFRP_TOKEN: '' },
    );
    assert.equal(clientStart.code, 0, clientStart.stderr);
    const clientReady = JSON.parse(clientStart.stdout) as {
      ok: boolean;
      event: string;
      pid: number;
      stateDir: string;
      stateFile: string;
      proxies: Array<{ type: string; remotePort: number }>;
    };
    assert.equal(clientReady.ok, true);
    assert.equal(clientReady.event, 'ready');
    assert.equal(clientReady.stateDir, dir);
    assert.equal(clientReady.stateFile, join(dir, 'client-cli-1.json'));
    assert.equal(clientReady.proxies[0]!.type, 'tcp');
    const remotePort = clientReady.proxies[0]!.remotePort;
    assert.ok(remotePort > 0);

    const httpRes = await fetch(`http://127.0.0.1:${remotePort}/`);
    assert.equal(httpRes.status, 200);
    assert.deepEqual(await httpRes.json(), { ok: true, source: 'local-app' });

    const statusRes = await runCli(['status', '--role', 'client', '--name', 'cli-1', '--json'], {
      NEATFRP_STATE_DIR: dir,
    });
    assert.equal(statusRes.code, 0);
    const statusJson = JSON.parse(statusRes.stdout) as {
      running: boolean;
      state: string;
      stateDir: string;
      stateFile: string;
      proxies: Array<{ remotePort: number }>;
    };
    assert.equal(statusJson.running, true);
    assert.equal(statusJson.state, 'ready');
    assert.equal(statusJson.stateDir, dir);
    assert.equal(statusJson.stateFile, join(dir, 'client-cli-1.json'));
    assert.equal(statusJson.proxies[0]!.remotePort, remotePort);

    const stopClient = await runCli([
      'stop',
      '--role',
      'client',
      '--name',
      'cli-1',
      '--state-dir',
      dir,
      '--json',
    ]);
    assert.equal(stopClient.code, 0);
    const stoppedClientJson = JSON.parse(stopClient.stdout) as { ok: boolean; alreadyStopped: boolean };
    assert.equal(stoppedClientJson.ok, true);
    assert.equal(stoppedClientJson.alreadyStopped, false);

    const stopServer = await runCli(['stop', '--role', 'server', '--name', 'srv-1', '--json'], {
      NEATFRP_STATE_DIR: dir,
    });
    assert.equal(stopServer.code, 0);

    // Stopping a missing state file returns E_NOT_RUNNING (exit code 6).
    const stopAgain = await runCli([
      'stop',
      '--role',
      'server',
      '--name',
      'srv-1',
      '--state-dir',
      dir,
      '--json',
    ]);
    assert.equal(stopAgain.code, EXIT_CODES.STATE);
    const stopErr = JSON.parse(stopAgain.stderr) as { code: string };
    assert.equal(stopErr.code, 'E_NOT_RUNNING');
  } finally {
    await runCli(['stop', '--role', 'client', '--name', 'cli-1', '--state-dir', dir, '--json']);
    await runCli(['stop', '--role', 'server', '--name', 'srv-1', '--state-dir', dir, '--json']);
    await close(localHttp);
    rmSync(dir, { recursive: true, force: true });
  }
});

test('client automatically reconnects after server restart', async () => {
  const localHttp = http.createServer((_req, res) => {
    res.end('alive-after-reconnect');
  });
  const localPort = await listen(localHttp);

  const makeServer = (controlPort: number) =>
    startTunnelServer({
      bind: '127.0.0.1',
      port: controlPort,
      proxyBind: '127.0.0.1',
      allowPorts: [],
      maxSessions: 4,
      maxProxies: 4,
      maxConns: 16,
      poolTarget: 2,
      heartbeatIntervalMs: 5000,
      heartbeatTimeoutMs: 15000,
      workAcquireTimeoutMs: 3000,
      token: 'reconn-secret',
      requiresAuth: true,
      logger: SILENT_LOGGER,
    });

  let server = await makeServer(0);
  const controlPort = server.port;
  const fixedRemotePort = await (async () => {
    const tmp = net.createServer();
    const p = await listen(tmp);
    await close(tmp);
    return p;
  })();

  let readyCount = 0;
  let resolveSecondReady: (() => void) | undefined;
  const secondReady = new Promise<void>((r) => {
    resolveSecondReady = r;
  });

  const client = startTunnelClient({
    serverHost: '127.0.0.1',
    serverPort: controlPort,
    proxies: [
      {
        name: 'reconn',
        type: 'tcp',
        localHost: '127.0.0.1',
        localPort,
        remotePort: fixedRemotePort,
      },
    ],
    poolSize: 2,
    connectTimeoutMs: 2000,
    reconnect: true,
    token: 'reconn-secret',
    tls: false,
    logger: SILENT_LOGGER,
    onReady: () => {
      readyCount += 1;
      if (readyCount === 2) resolveSecondReady?.();
    },
  });

  try {
    const first = await new Promise<void>((resolvePromise) => {
      const check = setInterval(() => {
        if (readyCount >= 1) {
          clearInterval(check);
          resolvePromise();
        }
      }, 20);
    });
    void first;

    const r1 = await fetch(`http://127.0.0.1:${fixedRemotePort}/`);
    assert.equal(await r1.text(), 'alive-after-reconnect');

    await server.close();
    server = await makeServer(controlPort);
    await secondReady;

    const r2 = await fetch(`http://127.0.0.1:${fixedRemotePort}/`);
    assert.equal(await r2.text(), 'alive-after-reconnect');
    assert.ok(client.stats.reconnects >= 1);
  } finally {
    await client.stop();
    await server.close();
    await close(localHttp);
  }
});

test('review regressions: version sync, error catalog, removed HTTP flags, TLS/config validation, subcommand help, protocol validation', async () => {
  // L4: VERSION matches package.json
  const pkg = JSON.parse(readFileSync(join(PROJECT_ROOT, 'package.json'), 'utf8')) as { version: string };
  assert.equal(VERSION, pkg.version);

  // L1: E_LIMIT_EXCEEDED retryable matches client behavior
  assert.equal(ERROR_CATALOG.E_LIMIT_EXCEEDED.retryable, false);

  // L3: subcommand --help returns exit 0
  const helpRes = await runCli(['server', '--help']);
  assert.equal(helpRes.code, 0);
  assert.ok(helpRes.stdout.includes('neatfrp server'));
  const helpJsonRes = await runCli(['client', '--help', '--json']);
  assert.equal(helpJsonRes.code, 0);
  const helpJson = JSON.parse(helpJsonRes.stdout) as { ok: boolean; command: string };
  assert.equal(helpJson.ok, true);
  assert.equal(helpJson.command, 'client');

  // M6: client rejects TLS flags without --tls and mismatched cert/key
  const badTlsFlag = await runCli(
    ['client', '-s', '127.0.0.1:7000', '-p', '3000:0', '--tls-insecure', '--json'],
    { NEATFRP_TOKEN: 'secret' },
  );
  assert.equal(badTlsFlag.code, EXIT_CODES.USAGE);
  assert.equal((JSON.parse(badTlsFlag.stderr) as { code: string }).code, 'E_CONFIG');

  const badMtls = await runCli(
    ['client', '-s', '127.0.0.1:7000', '-p', '3000:0', '--tls', '--tls-cert', '/nope.pem', '--json'],
    { NEATFRP_TOKEN: 'secret' },
  );
  assert.equal(badMtls.code, EXIT_CODES.USAGE);
  assert.equal((JSON.parse(badMtls.stderr) as { code: string }).code, 'E_CONFIG');

  // M5: config file numeric validation and heartbeatTimeoutMs > heartbeatIntervalMs
  const cfgDir = mkdtempSync(join(tmpdir(), 'neatfrp-cfg-'));
  try {
    const badHbPath = join(cfgDir, 'bad-hb.json');
    writeFileSync(badHbPath, JSON.stringify({ heartbeatIntervalMs: 5000, heartbeatTimeoutMs: 5000 }));
    const badHbRes = await runCli(['server', '--config', badHbPath, '--json'], { NEATFRP_TOKEN: 'secret' });
    assert.equal(badHbRes.code, EXIT_CODES.USAGE);
    assert.equal((JSON.parse(badHbRes.stderr) as { code: string }).code, 'E_CONFIG');

    const zeroHbPath = join(cfgDir, 'zero-hb.json');
    writeFileSync(zeroHbPath, JSON.stringify({ heartbeatIntervalMs: 0 }));
    const zeroHbRes = await runCli(['server', '--config', zeroHbPath, '--json'], { NEATFRP_TOKEN: 'secret' });
    assert.equal(zeroHbRes.code, EXIT_CODES.USAGE);
    assert.equal((JSON.parse(zeroHbRes.stderr) as { code: string }).code, 'E_INVALID_ARGS');

    // Legacy config.stateFile is explicitly rejected with E_CONFIG.
    const oldStateCfg = join(cfgDir, 'old-state.json');
    writeFileSync(oldStateCfg, JSON.stringify({ stateFile: join(cfgDir, 'legacy.json') }));
    const oldStateRes = await runCli(['server', '--config', oldStateCfg, '--json'], { NEATFRP_TOKEN: '' });
    assert.equal(oldStateRes.code, EXIT_CODES.USAGE);
    assert.equal((JSON.parse(oldStateRes.stderr) as { code: string }).code, 'E_CONFIG');

    // Invalid config.name and empty config.stateDir fail with E_CONFIG referencing config keys.
    const badNameCfg = join(cfgDir, 'bad-name.json');
    writeFileSync(badNameCfg, JSON.stringify({ name: 'foo/bar' }));
    const badNameRes = await runCli(['server', '--config', badNameCfg, '--json'], { NEATFRP_TOKEN: '' });
    assert.equal(badNameRes.code, EXIT_CODES.USAGE);
    const badNameErr = JSON.parse(badNameRes.stderr) as { code: string; message: string };
    assert.equal(badNameErr.code, 'E_CONFIG');
    assert.ok(badNameErr.message.includes('config.name'));

    const emptyDirCfg = join(cfgDir, 'empty-dir.json');
    writeFileSync(emptyDirCfg, JSON.stringify({ stateDir: '   ' }));
    const emptyDirRes = await runCli(['client', '-s', '127.0.0.1:7000', '-p', '3000', '--config', emptyDirCfg, '--json'], {
      NEATFRP_TOKEN: '',
    });
    assert.equal(emptyDirRes.code, EXIT_CODES.USAGE);
    const emptyDirErr = JSON.parse(emptyDirRes.stderr) as { code: string; message: string };
    assert.equal(emptyDirErr.code, 'E_CONFIG');
    assert.ok(emptyDirErr.message.includes('config.stateDir'));

    // Startup fails fast with E_STATE_FILE when --state-dir points to an existing regular file.
    const fileAsDir = join(cfgDir, 'not-a-dir');
    writeFileSync(fileAsDir, 'blocker');
    for (const args of [
      ['server', '--bind', '127.0.0.1', '--port', '0', '--state-dir', fileAsDir, '--json'],
      ['client', '-s', '127.0.0.1:1', '-p', '3000', '--state-dir', fileAsDir, '--no-reconnect', '--json'],
    ]) {
      const failStateRes = await runCli(args, { NEATFRP_TOKEN: '' });
      assert.equal(failStateRes.code, EXIT_CODES.STATE, `expected exit 6 for ${args.join(' ')}`);
      assert.equal((JSON.parse(failStateRes.stderr) as { code: string }).code, 'E_STATE_FILE');
    }

    // config.stateDir works and --dry-run does not create a nonexistent directory.
    const cfgStateDir = join(cfgDir, 'from-config-never-created');
    const goodStateCfg = join(cfgDir, 'good-state.json');
    writeFileSync(goodStateCfg, JSON.stringify({ stateDir: cfgStateDir, name: 'cfg-inst' }));
    const dryCfgRes = await runCli(['server', '--config', goodStateCfg, '--dry-run', '--json'], {
      NEATFRP_TOKEN: '',
    });
    assert.equal(dryCfgRes.code, 0, dryCfgRes.stderr);
    const dryCfgJson = JSON.parse(dryCfgRes.stdout) as { stateDir: string; stateFile: string };
    assert.equal(dryCfgJson.stateDir, cfgStateDir);
    assert.equal(dryCfgJson.stateFile, join(cfgStateDir, 'server-cfg-inst.json'));
    assert.equal(existsSync(cfgStateDir), false);
  } finally {
    rmSync(cfgDir, { recursive: true, force: true });
  }

  // Removed --state-file CLI flag and invalid --name / --state-dir values are rejected with E_INVALID_ARGS.
  for (const args of [
    ['server', '--state-file', '/tmp/a.json', '--json'],
    ['client', '-s', '127.0.0.1:7000', '-p', '3000', '--state-file', '/tmp/a.json', '--json'],
    ['status', '--state-file', '/tmp/a.json', '--json'],
    ['stop', '--state-file', '/tmp/a.json', '--json'],
    ['server', '--name', 'foo/bar', '--json'],
    ['server', '--name', '..', '--json'],
    ['server', '--name', '', '--json'],
    ['server', '--name', 'a'.repeat(65), '--json'],
    ['server', '--state-dir', '   ', '--json'],
    ['status', '--name', 'bad:name', '--json'],
  ]) {
    const res = await runCli(args, { NEATFRP_TOKEN: '' });
    assert.equal(res.code, EXIT_CODES.USAGE, `expected exit 2 for ${args.join(' ')}`);
    assert.equal((JSON.parse(res.stderr) as { code: string }).code, 'E_INVALID_ARGS');
  }

  // Removed HTTP-only CLI flags are rejected with E_INVALID_ARGS.
  for (const args of [
    ['client', '-s', '127.0.0.1:7000', '--http', '3000', '--json'],
    ['client', '-s', '127.0.0.1:7000', '-p', '3000', '--rewrite-host', '--json'],
    ['server', '--port', '0', '--public-host', '127.0.0.1', '--json'],
  ]) {
    const res = await runCli(args, { NEATFRP_TOKEN: '' });
    assert.equal(res.code, EXIT_CODES.USAGE);
    assert.equal((JSON.parse(res.stderr) as { code: string }).code, 'E_INVALID_ARGS');
  }

  // Server rejects legacy type: 'http', CRLF localHost, and duplicate proxy names with E_PROTOCOL.
  const server = await startTunnelServer({
    bind: '127.0.0.1',
    port: 0,
    proxyBind: '127.0.0.1',
    allowPorts: [],
    maxSessions: 4,
    maxProxies: 4,
    maxConns: 16,
    poolTarget: 2,
    heartbeatIntervalMs: 5000,
    heartbeatTimeoutMs: 15000,
    workAcquireTimeoutMs: 3000,
    token: 'reg-secret',
    requiresAuth: true,
    logger: SILENT_LOGGER,
  });

  try {
    const registerExpectError = (proxies: Array<Record<string, unknown>>) =>
      new Promise<{ t: string; code?: string }>((resolvePromise, reject) => {
        const sock = net.connect({ host: '127.0.0.1', port: server.port });
        sock.once('error', reject);
        new FrameReader(
          sock,
          (msg) => {
            if (msg.t === 'challenge') {
              sendFrame(sock, {
                t: 'auth',
                role: 'control',
                v: 1,
                proof: computeControlProof('reg-secret', msg.nonce),
              });
            } else if (msg.t === 'auth_ok') {
              sendFrame(sock, {
                t: 'register',
                proxies: proxies as never,
              });
            } else if (msg.t === 'register_err') {
              sock.destroy();
              resolvePromise({ t: msg.t, code: msg.code });
            }
          },
          reject,
        );
      });

    const httpTypeResult = await registerExpectError([
      { name: 'legacy-http', type: 'http', localHost: '127.0.0.1', localPort: 80, remotePort: 0 },
    ]);
    assert.equal(httpTypeResult.code, 'E_PROTOCOL');

    const badRegResult = await registerExpectError([
      { name: 'dup', type: 'tcp', localHost: '127.0.0.1\r\nX-Injected: 1', localPort: 80, remotePort: 0 },
    ]);
    assert.equal(badRegResult.code, 'E_PROTOCOL');

    const dupNameResult = await registerExpectError([
      { name: 'same', type: 'tcp', localHost: '127.0.0.1', localPort: 80, remotePort: 0 },
      { name: 'same', type: 'tcp', localHost: '127.0.0.1', localPort: 81, remotePort: 0 },
    ]);
    assert.equal(dupNameResult.code, 'E_PROTOCOL');

    // M4: FrameReader rejects oversized chunk before unbounded buffering
    const dummySocket = new net.Socket();
    let frameErr: NeatFrpError | undefined;
    new FrameReader(
      dummySocket,
      () => undefined,
      (err) => {
        frameErr = err;
      },
    );
    dummySocket.emit('data', Buffer.alloc(MAX_FRAME_BYTES * 3));
    assert.ok(frameErr instanceof NeatFrpError && frameErr.code === 'E_PROTOCOL');
    dummySocket.destroy();
  } finally {
    await server.close();
  }
});
