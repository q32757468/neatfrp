import { randomInt } from 'node:crypto';
import http, { type IncomingHttpHeaders, type IncomingMessage, type ServerResponse } from 'node:http';
import net, { type AddressInfo, type Server as NetServer, type Socket } from 'node:net';
import tls from 'node:tls';
import {
  computeControlProof,
  computeWorkProof,
  generateNonce,
  generateSessionId,
  loadServerTlsOptions,
  verifyProof,
} from './auth.js';
import { formatHttpUrl, isPortAllowed, type PortRange } from './config.js';
import { NeatFrpError, getErrnoCode } from './errors.js';
import type { Logger } from './logger.js';
import {
  FrameReader,
  PROTOCOL_VERSION,
  sendFrame,
  type ClientMessage,
  type ProxyRule,
  type RegisteredProxy,
} from './protocol.js';
import { StatsCounter, bridgeSockets } from './stats.js';

export interface ServerOptions {
  bind: string;
  port: number;
  proxyBind: string;
  publicHost?: string | undefined;
  allowPorts: PortRange[];
  maxSessions: number;
  maxProxies: number;
  maxConns: number;
  poolTarget: number;
  heartbeatIntervalMs: number;
  heartbeatTimeoutMs: number;
  workAcquireTimeoutMs: number;
  token?: string | undefined;
  requiresAuth: boolean;
  tlsCert?: string | undefined;
  tlsKey?: string | undefined;
  tlsCa?: string | undefined;
  logger: Logger;
  onStatsChange?: () => void;
}

interface PendingWaiter {
  proxyName: string;
  remoteAddr: string;
  resolve: (socket: Socket) => void;
  reject: (err: NeatFrpError) => void;
  timer: NodeJS.Timeout;
  cancelled: boolean;
}

interface ActiveProxy {
  info: RegisteredProxy;
  server: NetServer | http.Server;
  activeSockets: Set<Socket>;
}

export interface TunnelServerHandle {
  readonly port: number;
  readonly tlsEnabled: boolean;
  readonly stats: StatsCounter;
  getProxies(): RegisteredProxy[];
  close(): Promise<void>;
}

const HANDSHAKE_TIMEOUT_MS = 10_000;
const MAX_IDLE_POOL_FACTOR = 4;

function formatHostHeader(host: string, port: number): string {
  const formatted = host.includes(':') && !host.startsWith('[') ? `[${host}]` : host;
  return `${formatted}:${port}`;
}

function appendForwardedFor(existing: string | string[] | undefined, remoteIp: string): string {
  if (!remoteIp) {
    return Array.isArray(existing) ? existing.join(', ') : (existing ?? '');
  }
  if (!existing) return remoteIp;
  const base = Array.isArray(existing) ? existing.join(', ') : existing;
  return base ? `${base}, ${remoteIp}` : remoteIp;
}

const HOP_BY_HOP_HEADERS = new Set([
  'connection',
  'keep-alive',
  'proxy-connection',
  'proxy-authenticate',
  'proxy-authorization',
  'te',
  'trailer',
]);

function buildProxyHeaders(req: IncomingMessage, proxy: RegisteredProxy): IncomingHttpHeaders {
  const headers: IncomingHttpHeaders = { ...req.headers };
  const connHeader = headers['connection'];
  if (connHeader !== undefined) {
    const rawList = Array.isArray(connHeader) ? connHeader.join(',') : connHeader;
    for (const token of rawList.split(',')) {
      const lower = token.trim().toLowerCase();
      if (lower && lower !== 'transfer-encoding') {
        delete headers[lower];
      }
    }
  }
  for (const hop of HOP_BY_HOP_HEADERS) {
    delete headers[hop];
  }
  headers['connection'] = 'close';

  const remoteIp = req.socket.remoteAddress ?? '';
  const xff = appendForwardedFor(headers['x-forwarded-for'], remoteIp);
  if (xff) headers['x-forwarded-for'] = xff;
  if (!headers['x-forwarded-proto']) {
    headers['x-forwarded-proto'] = 'http';
  }
  if (!headers['x-forwarded-host'] && req.headers.host) {
    headers['x-forwarded-host'] = req.headers.host;
  }
  if (proxy.rewriteHost) {
    headers['host'] = formatHostHeader(proxy.localHost, proxy.localPort);
  }
  return headers;
}

function buildRawUpgradeRequest(req: IncomingMessage, proxy: RegisteredProxy): string {
  const lines: string[] = [`${req.method ?? 'GET'} ${req.url ?? '/'} HTTP/${req.httpVersion || '1.1'}`];
  const existingXff: string[] = [];
  let hasXfp = false;
  let hasXfh = false;
  const remoteIp = req.socket.remoteAddress ?? '';
  const origHost = req.headers.host;

  for (let i = 0; i + 1 < req.rawHeaders.length; i += 2) {
    const key = req.rawHeaders[i] ?? '';
    const value = req.rawHeaders[i + 1] ?? '';
    const lower = key.toLowerCase();
    if (lower === 'host' && proxy.rewriteHost) {
      lines.push(`Host: ${formatHostHeader(proxy.localHost, proxy.localPort)}`);
      continue;
    }
    if (lower === 'x-forwarded-for') {
      if (value.trim()) existingXff.push(value.trim());
      continue;
    }
    if (lower === 'x-forwarded-proto') hasXfp = true;
    if (lower === 'x-forwarded-host') hasXfh = true;
    lines.push(`${key}: ${value}`);
  }

  if (proxy.rewriteHost && origHost === undefined) {
    lines.push(`Host: ${formatHostHeader(proxy.localHost, proxy.localPort)}`);
  }
  const mergedXff = appendForwardedFor(existingXff.length > 0 ? existingXff.join(', ') : undefined, remoteIp);
  if (mergedXff) lines.push(`X-Forwarded-For: ${mergedXff}`);
  if (!hasXfp) lines.push('X-Forwarded-Proto: http');
  if (!hasXfh && origHost) lines.push(`X-Forwarded-Host: ${origHost}`);

  return `${lines.join('\r\n')}\r\n\r\n`;
}

function listenOnPort(server: NetServer | http.Server, host: string, port: number): Promise<number> {
  return new Promise((resolve, reject) => {
    const onError = (err: Error): void => {
      server.off('listening', onListening);
      reject(err);
    };
    const onListening = (): void => {
      server.off('error', onError);
      const addr = server.address();
      if (addr && typeof addr === 'object') {
        resolve((addr as AddressInfo).port);
      } else {
        reject(new NeatFrpError('E_INTERNAL', 'Failed to read bound server address'));
      }
    };
    server.once('error', onError);
    server.once('listening', onListening);
    server.listen({ host, port });
  });
}

async function bindWithPolicy(
  server: NetServer | http.Server,
  host: string,
  requestedPort: number,
  allowPorts: PortRange[],
  usedPorts: Set<number>,
): Promise<number> {
  if (requestedPort > 0) {
    if (!isPortAllowed(requestedPort, allowPorts)) {
      throw new NeatFrpError(
        'E_PORT_FORBIDDEN',
        `Remote port ${requestedPort} is outside --allow-ports policy`,
        { details: { remotePort: requestedPort } },
      );
    }
    if (usedPorts.has(requestedPort)) {
      throw new NeatFrpError('E_PORT_IN_USE', `Remote port ${requestedPort} is already registered by another proxy`, {
        details: { remotePort: requestedPort },
      });
    }
    try {
      return await listenOnPort(server, host, requestedPort);
    } catch (err) {
      if (getErrnoCode(err) === 'EADDRINUSE') {
        throw new NeatFrpError('E_PORT_IN_USE', `Remote port ${requestedPort} is already in use`, {
          details: { remotePort: requestedPort },
          cause: err,
        });
      }
      if (getErrnoCode(err) === 'EACCES') {
        throw new NeatFrpError('E_PORT_FORBIDDEN', `Permission denied binding port ${requestedPort}`, {
          details: { remotePort: requestedPort },
          cause: err,
        });
      }
      throw err;
    }
  }

  // Dynamic allocation (requestedPort === 0)
  if (allowPorts.length === 0) {
    return listenOnPort(server, host, 0);
  }

  const totalCandidates = allowPorts.reduce((sum, r) => sum + (r.max - r.min + 1), 0);
  const maxAttempts = Math.min(totalCandidates, 256);
  const tried = new Set<number>();

  const pickPort = (attempt: number): number => {
    if (totalCandidates <= 256) {
      let idx = attempt;
      for (const r of allowPorts) {
        const span = r.max - r.min + 1;
        if (idx < span) return r.min + idx;
        idx -= span;
      }
    }
    const r = allowPorts[randomInt(0, allowPorts.length)]!;
    return randomInt(r.min, r.max + 1);
  };

  for (let i = 0; i < maxAttempts; i += 1) {
    const candidate = pickPort(i);
    if (tried.has(candidate) || usedPorts.has(candidate)) continue;
    tried.add(candidate);
    try {
      return await listenOnPort(server, host, candidate);
    } catch (err) {
      const code = getErrnoCode(err);
      if (code === 'EADDRINUSE' || code === 'EACCES') continue;
      throw err;
    }
  }

  throw new NeatFrpError('E_PORT_IN_USE', 'No free remote port available within --allow-ports ranges');
}

function closeServer(server: NetServer | http.Server): Promise<void> {
  return new Promise((resolve) => {
    if (!server.listening) {
      resolve();
      return;
    }
    if (server instanceof http.Server) {
      server.closeAllConnections?.();
    }
    server.close(() => resolve());
  });
}

class ClientSession {
  readonly id: string;
  readonly controlSocket: Socket;
  readonly idlePool: Socket[] = [];
  readonly waiters: PendingWaiter[] = [];
  readonly proxies: ActiveProxy[] = [];
  lastSeen = Date.now();
  closed = false;
  private registerChain: Promise<void> = Promise.resolve();
  private destroyPromise: Promise<void> | undefined;
  private readonly idleCleanup = new WeakMap<Socket, () => void>();
  private heartbeatTimer: NodeJS.Timeout;
  private connCounter = 0;
  private readonly maxIdlePool: number;
  private readonly opts: ServerOptions;
  private readonly stats: StatsCounter;
  private readonly onDestroy: (session: ClientSession) => void;
  private readonly usedPorts: Set<number>;
  private readonly countTotalProxies: () => number;

  constructor(
    id: string,
    controlSocket: Socket,
    opts: ServerOptions,
    stats: StatsCounter,
    usedPorts: Set<number>,
    countTotalProxies: () => number,
    onDestroy: (session: ClientSession) => void,
  ) {
    this.id = id;
    this.controlSocket = controlSocket;
    this.opts = opts;
    this.stats = stats;
    this.usedPorts = usedPorts;
    this.countTotalProxies = countTotalProxies;
    this.onDestroy = onDestroy;
    this.maxIdlePool = Math.max(opts.poolTarget * MAX_IDLE_POOL_FACTOR, 16);

    this.heartbeatTimer = setInterval(() => {
      if (this.closed) return;
      if (Date.now() - this.lastSeen > this.opts.heartbeatTimeoutMs) {
        this.opts.logger.warn(`Session ${this.id.slice(0, 8)} timed out`);
        sendFrame(this.controlSocket, { t: 'bye', reason: 'heartbeat_timeout' });
        this.destroy();
        return;
      }
      sendFrame(this.controlSocket, { t: 'ping', ts: Date.now() });
    }, this.opts.heartbeatIntervalMs);
    this.heartbeatTimer.unref?.();
  }

  touch(): void {
    this.lastSeen = Date.now();
  }

  nextConnId(): string {
    this.connCounter += 1;
    return `${this.id.slice(0, 8)}-${this.connCounter}`;
  }

  addWorkConn(socket: Socket): void {
    if (this.closed) {
      socket.destroy();
      return;
    }
    this.touch();
    socket.setNoDelay(true);

    while (this.waiters.length > 0) {
      const waiter = this.waiters[0]!;
      if (waiter.cancelled) {
        this.waiters.shift();
        continue;
      }
      if (socket.destroyed || !socket.writable) {
        socket.destroy();
        return;
      }
      const started = sendFrame(socket, {
        t: 'start_work',
        proxyName: waiter.proxyName,
        connId: this.nextConnId(),
        remoteAddr: waiter.remoteAddr,
      });
      if (!started) {
        socket.destroy();
        return;
      }
      this.waiters.shift();
      clearTimeout(waiter.timer);
      waiter.resolve(socket);
      this.requestWorkIfLow();
      return;
    }

    if (this.idlePool.length >= this.maxIdlePool) {
      socket.destroy();
      return;
    }

    const onClose = (): void => {
      const idx = this.idlePool.indexOf(socket);
      if (idx !== -1) {
        this.idlePool.splice(idx, 1);
        this.stats.idlePoolSize = Math.max(0, this.stats.idlePoolSize - 1);
      }
    };
    const onError = (): void => {
      onClose();
      socket.destroy();
    };
    const detachIdleListeners = (): void => {
      socket.off('close', onClose);
      socket.off('error', onError);
      this.idleCleanup.delete(socket);
    };

    socket.once('close', onClose);
    socket.once('error', onError);
    this.idleCleanup.set(socket, detachIdleListeners);
    if (!sendFrame(socket, { t: 'work_idle' })) {
      detachIdleListeners();
      socket.destroy();
      return;
    }
    this.idlePool.push(socket);
    this.stats.idlePoolSize += 1;
  }

  acquireWorkConn(
    proxyName: string,
    remoteAddr: string,
  ): { promise: Promise<Socket>; cancel: () => void } {
    if (this.closed) {
      return {
        promise: Promise.reject(new NeatFrpError('E_SESSION_CLOSED', 'Client session is closed')),
        cancel: () => undefined,
      };
    }

    while (this.idlePool.length > 0) {
      const socket = this.idlePool.shift()!;
      this.stats.idlePoolSize = Math.max(0, this.stats.idlePoolSize - 1);
      this.idleCleanup.get(socket)?.();
      if (socket.destroyed || !socket.writable) continue;
      const started = sendFrame(socket, {
        t: 'start_work',
        proxyName,
        connId: this.nextConnId(),
        remoteAddr,
      });
      if (!started) {
        socket.destroy();
        continue;
      }
      this.requestWorkIfLow();
      return { promise: Promise.resolve(socket), cancel: () => undefined };
    }

    // No idle connection available: ask client to open one immediately.
    const deficit = Math.max(1, this.opts.poolTarget - this.idlePool.length);
    sendFrame(this.controlSocket, { t: 'req_work', count: deficit });

    let waiterRef: PendingWaiter | undefined;
    const promise = new Promise<Socket>((resolve, reject) => {
      const timer = setTimeout(() => {
        if (waiterRef) {
          waiterRef.cancelled = true;
          const idx = this.waiters.indexOf(waiterRef);
          if (idx !== -1) this.waiters.splice(idx, 1);
        }
        reject(new NeatFrpError('E_TIMEOUT', 'Timed out waiting for work connection from client'));
      }, this.opts.workAcquireTimeoutMs);

      waiterRef = {
        proxyName,
        remoteAddr,
        resolve,
        reject,
        timer,
        cancelled: false,
      };
      this.waiters.push(waiterRef);
    });

    const cancel = (): void => {
      if (!waiterRef || waiterRef.cancelled) return;
      waiterRef.cancelled = true;
      clearTimeout(waiterRef.timer);
      const idx = this.waiters.indexOf(waiterRef);
      if (idx !== -1) this.waiters.splice(idx, 1);
    };

    return { promise, cancel };
  }

  private requestWorkIfLow(): void {
    if (this.closed) return;
    if (this.idlePool.length < this.opts.poolTarget) {
      const need = this.opts.poolTarget - this.idlePool.length;
      sendFrame(this.controlSocket, { t: 'req_work', count: need });
    }
  }

  registerProxies(rules: ProxyRule[]): Promise<RegisteredProxy[]> {
    const run = (): Promise<RegisteredProxy[]> => this.registerProxiesSerial(rules);
    const result = this.registerChain.then(run, run);
    this.registerChain = result.then(
      () => undefined,
      () => undefined,
    );
    return result;
  }

  private async registerProxiesSerial(rules: ProxyRule[]): Promise<RegisteredProxy[]> {
    if (this.closed) {
      throw new NeatFrpError('E_SESSION_CLOSED', 'Session is closed');
    }
    if (!Array.isArray(rules) || rules.length === 0) {
      throw new NeatFrpError('E_PROTOCOL', 'Client requested registration with invalid or empty proxy list');
    }
    const seenNames = new Set<string>();
    for (const rule of rules) {
      this.validateRule(rule);
      if (seenNames.has(rule.name)) {
        throw new NeatFrpError('E_PROTOCOL', `Duplicate proxy name in register request: "${rule.name}"`);
      }
      seenNames.add(rule.name);
    }
    const existingCount = this.countTotalProxies() - this.proxies.length;
    if (existingCount + rules.length > this.opts.maxProxies) {
      throw new NeatFrpError(
        'E_LIMIT_EXCEEDED',
        `Proxy limit exceeded (max ${this.opts.maxProxies})`,
      );
    }

    await this.clearProxies();
    if (this.closed) {
      throw new NeatFrpError('E_SESSION_CLOSED', 'Session closed during proxy registration');
    }

    const bound: ActiveProxy[] = [];
    const registered: RegisteredProxy[] = [];
    try {
      for (const rule of rules) {
        if (this.closed) {
          throw new NeatFrpError('E_SESSION_CLOSED', 'Session closed during proxy registration');
        }
        const info: RegisteredProxy = {
          name: rule.name,
          type: rule.type,
          localHost: rule.localHost,
          localPort: rule.localPort,
          remotePort: rule.remotePort,
          rewriteHost: rule.rewriteHost,
        };
        const activeSockets = new Set<Socket>();
        const server =
          rule.type === 'http'
            ? this.createHttpProxyServer(info, activeSockets)
            : this.createTcpProxyServer(info, activeSockets);
        const actualPort = await bindWithPolicy(
          server,
          this.opts.proxyBind,
          rule.remotePort,
          this.opts.allowPorts,
          this.usedPorts,
        );
        if (this.closed) {
          for (const sock of activeSockets) sock.destroy();
          await closeServer(server);
          throw new NeatFrpError('E_SESSION_CLOSED', 'Session closed during proxy registration');
        }
        info.remotePort = actualPort;
        if (rule.type === 'http' && this.opts.publicHost) {
          info.url = formatHttpUrl(this.opts.publicHost, actualPort);
        }
        this.usedPorts.add(actualPort);
        bound.push({ info, server, activeSockets });
        registered.push(info);
      }
    } catch (err) {
      for (const p of bound) {
        this.usedPorts.delete(p.info.remotePort);
        for (const sock of p.activeSockets) sock.destroy();
        await closeServer(p.server);
      }
      throw err;
    }

    if (this.closed) {
      for (const p of bound) {
        this.usedPorts.delete(p.info.remotePort);
        for (const sock of p.activeSockets) sock.destroy();
        await closeServer(p.server);
      }
      throw new NeatFrpError('E_SESSION_CLOSED', 'Session closed during proxy registration');
    }

    this.proxies.push(...bound);
    this.opts.onStatsChange?.();
    return registered;
  }

  private validateRule(rule: ProxyRule): void {
    if (
      typeof rule !== 'object' ||
      rule === null ||
      typeof rule.name !== 'string' ||
      !rule.name ||
      (rule.type !== 'tcp' && rule.type !== 'http') ||
      typeof rule.localHost !== 'string' ||
      !rule.localHost ||
      rule.localHost.length > 253 ||
      /[\s\x00-\x1f\x7f]/.test(rule.localHost) ||
      typeof rule.rewriteHost !== 'boolean' ||
      !Number.isInteger(rule.localPort) ||
      rule.localPort < 1 ||
      rule.localPort > 65535 ||
      !Number.isInteger(rule.remotePort) ||
      rule.remotePort < 0 ||
      rule.remotePort > 65535
    ) {
      throw new NeatFrpError('E_PROTOCOL', 'Invalid proxy rule payload');
    }
  }

  private createTcpProxyServer(proxy: RegisteredProxy, activeSockets: Set<Socket>): NetServer {
    const server = net.createServer((externalSocket) => {
      if (this.closed || this.stats.activeConns >= this.opts.maxConns) {
        externalSocket.destroy();
        return;
      }
      activeSockets.add(externalSocket);
      externalSocket.once('close', () => activeSockets.delete(externalSocket));
      externalSocket.setNoDelay(true);
      externalSocket.pause();
      const remoteAddr = `${externalSocket.remoteAddress ?? ''}:${externalSocket.remotePort ?? ''}`;
      const { promise, cancel } = this.acquireWorkConn(proxy.name, remoteAddr);
      let externalClosed = false;

      const onEarlyClose = (): void => {
        externalClosed = true;
        cancel();
      };
      externalSocket.once('close', onEarlyClose);
      externalSocket.once('error', onEarlyClose);

      promise.then(
        (workConn) => {
          externalSocket.off('close', onEarlyClose);
          externalSocket.off('error', onEarlyClose);
          if (externalClosed || externalSocket.destroyed) {
            workConn.destroy();
            return;
          }
          bridgeSockets(externalSocket, workConn, this.stats);
          externalSocket.resume();
        },
        () => {
          externalSocket.off('close', onEarlyClose);
          externalSocket.off('error', onEarlyClose);
          externalSocket.destroy();
        },
      );
    });
    server.on('error', (err) => {
      this.opts.logger.warn(`TCP proxy ${proxy.name} error: ${err.message}`);
    });
    return server;
  }

  private createHttpProxyServer(proxy: RegisteredProxy, activeSockets: Set<Socket>): http.Server {
    const server = http.createServer((req: IncomingMessage, res: ServerResponse) => {
      if (this.closed || this.stats.activeConns >= this.opts.maxConns) {
        res.statusCode = 503;
        res.setHeader('content-type', 'text/plain; charset=utf-8');
        res.end('Service Unavailable');
        return;
      }

      const remoteAddr = `${req.socket.remoteAddress ?? ''}:${req.socket.remotePort ?? ''}`;
      const headers = buildProxyHeaders(req, proxy);
      let finished = false;
      let activeCounted = false;
      let activeWorkConn: Socket | undefined;
      let cancelAcquire: (() => void) | undefined;

      const done = (): void => {
        if (finished) return;
        finished = true;
        cancelAcquire?.();
        if (activeWorkConn && !activeWorkConn.destroyed) {
          activeWorkConn.destroy();
        }
        if (activeCounted) {
          this.stats.activeConns = Math.max(0, this.stats.activeConns - 1);
          activeCounted = false;
        }
      };

      this.stats.activeConns += 1;
      this.stats.totalConns += 1;
      activeCounted = true;

      const sendBadGateway = (msg: string): void => {
        if (!res.headersSent && !res.writableEnded) {
          res.statusCode = 502;
          res.setHeader('content-type', 'text/plain; charset=utf-8');
          res.end(`Bad Gateway: ${msg}`);
        } else if (!res.destroyed) {
          res.destroy();
        }
      };

      const acquired = this.acquireWorkConn(proxy.name, remoteAddr);
      cancelAcquire = acquired.cancel;

      const onEarlyAbort = (): void => {
        if (!res.writableEnded) {
          cancelAcquire?.();
          activeWorkConn?.destroy();
        }
        done();
      };
      req.once('error', onEarlyAbort);
      res.once('close', onEarlyAbort);

      acquired.promise.then(
        (workConn) => {
          if (finished || req.destroyed || res.destroyed) {
            workConn.destroy();
            done();
            return;
          }
          activeWorkConn = workConn;
          const proxyReq = http.request({
            host: proxy.localHost,
            port: proxy.localPort,
            method: req.method ?? 'GET',
            path: req.url ?? '/',
            headers,
            agent: false,
            createConnection: () => workConn,
          });

          proxyReq.on('response', (proxyRes) => {
            if (res.headersSent || res.destroyed) {
              proxyRes.resume();
              return;
            }
            res.writeHead(proxyRes.statusCode ?? 502, proxyRes.statusMessage, proxyRes.headers);
            proxyRes.on('data', (chunk: Buffer) => {
              this.stats.bytesOut += chunk.length;
            });
            proxyRes.on('error', () => {
              this.stats.errors += 1;
              res.destroy();
              done();
            });
            proxyRes.pipe(res);
          });

          proxyReq.on('error', (err) => {
            this.stats.errors += 1;
            sendBadGateway(err.message);
            done();
          });

          res.once('finish', done);
          res.off('close', onEarlyAbort);
          req.off('error', onEarlyAbort);
          res.once('close', () => {
            if (!res.writableEnded) {
              proxyReq.destroy();
              workConn.destroy();
            }
            done();
          });
          req.once('error', () => {
            proxyReq.destroy();
            workConn.destroy();
            done();
          });

          req.on('data', (chunk: Buffer) => {
            this.stats.bytesIn += chunk.length;
          });
          req.pipe(proxyReq);
        },
        (err: unknown) => {
          res.off('close', onEarlyAbort);
          req.off('error', onEarlyAbort);
          this.stats.errors += 1;
          const msg = err instanceof Error ? err.message : String(err);
          sendBadGateway(msg);
          done();
        },
      );
    });

    // Support WebSocket / HTTP Upgrade transparently through the tunnel.
    server.on('upgrade', (req: IncomingMessage, clientSocket: Socket, head: Buffer) => {
      if (this.closed || this.stats.activeConns >= this.opts.maxConns) {
        clientSocket.destroy();
        return;
      }
      activeSockets.add(clientSocket);
      clientSocket.once('close', () => activeSockets.delete(clientSocket));
      clientSocket.setNoDelay(true);
      clientSocket.pause();
      const remoteAddr = `${clientSocket.remoteAddress ?? ''}:${clientSocket.remotePort ?? ''}`;
      const { promise, cancel } = this.acquireWorkConn(proxy.name, remoteAddr);
      let clientClosed = false;

      const onEarlyClose = (): void => {
        clientClosed = true;
        cancel();
      };
      clientSocket.once('close', onEarlyClose);
      clientSocket.once('error', onEarlyClose);

      promise.then(
        (workConn) => {
          clientSocket.off('close', onEarlyClose);
          clientSocket.off('error', onEarlyClose);
          if (clientClosed || clientSocket.destroyed) {
            workConn.destroy();
            return;
          }
          const rawReq = buildRawUpgradeRequest(req, proxy);
          workConn.write(rawReq);
          if (head.length > 0) workConn.write(head);
          bridgeSockets(clientSocket, workConn, this.stats);
          clientSocket.resume();
        },
        () => {
          clientSocket.off('close', onEarlyClose);
          clientSocket.off('error', onEarlyClose);
          if (!clientSocket.destroyed) {
            clientSocket.end('HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\n\r\n');
          }
        },
      );
    });

    server.on('error', (err) => {
      this.opts.logger.warn(`HTTP proxy ${proxy.name} error: ${err.message}`);
    });
    return server;
  }

  async clearProxies(): Promise<void> {
    const old = this.proxies.splice(0, this.proxies.length);
    for (const p of old) {
      this.usedPorts.delete(p.info.remotePort);
      for (const sock of p.activeSockets) {
        if (!sock.destroyed) sock.destroy();
      }
      p.activeSockets.clear();
      await closeServer(p.server);
    }
  }

  destroyAsync(): Promise<void> {
    if (this.destroyPromise) return this.destroyPromise;
    this.closed = true;
    clearInterval(this.heartbeatTimer);

    while (this.waiters.length > 0) {
      const w = this.waiters.shift()!;
      if (!w.cancelled) {
        w.cancelled = true;
        clearTimeout(w.timer);
        w.reject(new NeatFrpError('E_SESSION_CLOSED', 'Session closed'));
      }
    }

    while (this.idlePool.length > 0) {
      const s = this.idlePool.shift()!;
      this.stats.idlePoolSize = Math.max(0, this.stats.idlePoolSize - 1);
      s.destroy();
    }

    if (!this.controlSocket.destroyed) {
      this.controlSocket.destroy();
    }

    this.destroyPromise = this.registerChain
      .then(
        () => this.clearProxies(),
        () => this.clearProxies(),
      )
      .finally(() => {
        this.onDestroy(this);
      });
    return this.destroyPromise;
  }

  destroy(): void {
    void this.destroyAsync();
  }
}

export async function startTunnelServer(opts: ServerOptions): Promise<TunnelServerHandle> {
  const stats = new StatsCounter();
  stats.activeSessions = 0;
  const sessions = new Map<string, ClientSession>();
  const usedPorts = new Set<number>();
  const tlsEnabled = opts.tlsCert !== undefined && opts.tlsKey !== undefined;

  if ((opts.tlsCert !== undefined) !== (opts.tlsKey !== undefined)) {
    throw new NeatFrpError('E_CONFIG', 'Both --tls-cert and --tls-key must be provided together');
  }

  const countTotalProxies = (): number => {
    let total = 0;
    for (const s of sessions.values()) total += s.proxies.length;
    return total;
  };

  const getProxies = (): RegisteredProxy[] => {
    const list: RegisteredProxy[] = [];
    for (const s of sessions.values()) {
      for (const p of s.proxies) list.push(p.info);
    }
    return list;
  };

  const handleConnection = (socket: Socket): void => {
    socket.setNoDelay(true);
    const nonce = generateNonce();
    let authed = false;
    let activeSession: ClientSession | undefined;

    const handshakeTimer = setTimeout(() => {
      if (!authed && !socket.destroyed) {
        sendFrame(socket, { t: 'bye', reason: 'handshake_timeout' });
        socket.destroy();
      }
    }, HANDSHAKE_TIMEOUT_MS);
    handshakeTimer.unref?.();

    const failAndClose = (code: NeatFrpError['code'], message: string, hint: string): void => {
      clearTimeout(handshakeTimer);
      sendFrame(socket, { t: 'auth_err', code, message, hint });
      socket.end();
    };

    const reader = new FrameReader<ClientMessage>(
      socket,
      (msg) => {
        if (!authed) {
          if (msg.t !== 'auth' || msg.v !== PROTOCOL_VERSION) {
            failAndClose('E_PROTOCOL', 'Expected auth frame', 'Ensure client and server versions match.');
            return;
          }

          if (msg.role === 'control') {
            if (opts.requiresAuth) {
              const expected = computeControlProof(opts.token ?? '', nonce);
              if (!verifyProof(expected, msg.proof)) {
                failAndClose('E_AUTH_FAILED', 'Invalid authentication token', 'Check client and server tokens.');
                return;
              }
            }
            if (sessions.size >= opts.maxSessions) {
              failAndClose(
                'E_LIMIT_EXCEEDED',
                `Max sessions limit (${opts.maxSessions}) reached`,
                'Wait for idle sessions to close or raise --max-sessions.',
              );
              return;
            }
            authed = true;
            clearTimeout(handshakeTimer);
            const sessionId = generateSessionId();
            const session = new ClientSession(
              sessionId,
              socket,
              opts,
              stats,
              usedPorts,
              countTotalProxies,
              (destroyed) => {
                if (sessions.delete(destroyed.id)) {
                  stats.activeSessions = sessions.size;
                  opts.onStatsChange?.();
                  opts.logger.info(`Session ${destroyed.id.slice(0, 8)} closed`);
                }
              },
            );
            activeSession = session;
            sessions.set(sessionId, session);
            stats.activeSessions = sessions.size;
            opts.onStatsChange?.();

            socket.once('close', () => session.destroy());
            socket.once('error', () => session.destroy());

            const authOkPayload = {
              t: 'auth_ok' as const,
              sessionId,
              poolTarget: opts.poolTarget,
              heartbeatIntervalMs: opts.heartbeatIntervalMs,
              ...(opts.publicHost ? { publicHost: opts.publicHost } : {}),
            };
            sendFrame(socket, authOkPayload);
            opts.logger.info(`Session ${sessionId.slice(0, 8)} authenticated`);
            return;
          }

          if (msg.role === 'work') {
            const session = sessions.get(msg.sessionId);
            if (!session || session.closed) {
              failAndClose('E_SESSION_CLOSED', 'Unknown or closed sessionId', 'Reconnect control channel first.');
              return;
            }
            if (opts.requiresAuth) {
              const expected = computeWorkProof(opts.token ?? '', msg.sessionId, nonce);
              if (!verifyProof(expected, msg.proof)) {
                failAndClose('E_AUTH_FAILED', 'Invalid work connection proof', 'Check client and server tokens.');
                return;
              }
            }
            authed = true;
            clearTimeout(handshakeTimer);
            const remainder = reader.detach();
            if (remainder.length > 0) {
              socket.destroy();
              return;
            }
            session.addWorkConn(socket);
            return;
          }

          failAndClose('E_PROTOCOL', 'Invalid auth role', 'Expected role "control" or "work".');
          return;
        }

        if (!activeSession || activeSession.closed) return;
        activeSession.touch();

        if (msg.t === 'pong') return;
        if (msg.t === 'ping') {
          sendFrame(socket, { t: 'pong', ts: msg.ts });
          return;
        }
        if (msg.t === 'register') {
          if (!Array.isArray(msg.proxies)) {
            sendFrame(socket, {
              t: 'register_err',
              code: 'E_PROTOCOL',
              message: 'register.proxies must be an array',
              hint: 'Ensure client and server versions match.',
            });
            return;
          }
          void activeSession.registerProxies(msg.proxies).then(
            (registered) => {
              sendFrame(socket, { t: 'register_ok', proxies: registered });
              opts.logger.info(
                `Session ${activeSession!.id.slice(0, 8)} registered ${registered.length} proxy rule(s)`,
              );
            },
            (err: unknown) => {
              const neatFrpErr =
                err instanceof NeatFrpError
                  ? err
                  : new NeatFrpError('E_INTERNAL', err instanceof Error ? err.message : String(err));
              sendFrame(socket, {
                t: 'register_err',
                code: neatFrpErr.code,
                message: neatFrpErr.message,
                hint: neatFrpErr.hint,
              });
            },
          );
        }
      },
      (err) => {
        opts.logger.warn(`Control frame error: ${err.message}`);
        socket.destroy();
      },
    );

    socket.once('close', () => clearTimeout(handshakeTimer));
    socket.once('error', () => {
      clearTimeout(handshakeTimer);
      socket.destroy();
    });

    sendFrame(socket, {
      t: 'challenge',
      v: PROTOCOL_VERSION,
      nonce,
      requiresAuth: opts.requiresAuth,
    });
  };

  const controlServer: NetServer = tlsEnabled
    ? tls.createServer(loadServerTlsOptions(opts.tlsCert!, opts.tlsKey!, opts.tlsCa), handleConnection)
    : net.createServer(handleConnection);
  controlServer.maxConnections = Math.max(opts.maxSessions * 8, 256);

  let boundPort: number;
  try {
    boundPort = await listenOnPort(controlServer, opts.bind, opts.port);
  } catch (err) {
    if (getErrnoCode(err) === 'EADDRINUSE') {
      throw new NeatFrpError('E_PORT_IN_USE', `Control port ${opts.port} is already in use`, { cause: err });
    }
    throw err;
  }

  controlServer.on('error', (err) => {
    opts.logger.error(`Control server error: ${err.message}`);
  });
  if (tlsEnabled) {
    controlServer.on('tlsClientError', (err: Error) => {
      opts.logger.warn(`TLS client handshake error: ${err.message}`);
    });
  }

  return {
    port: boundPort,
    tlsEnabled,
    stats,
    getProxies,
    async close() {
      const active = [...sessions.values()];
      await Promise.all(
        active.map((s) => {
          sendFrame(s.controlSocket, { t: 'bye', reason: 'server_shutdown' });
          return s.destroyAsync();
        }),
      );
      sessions.clear();
      stats.activeSessions = 0;
      await closeServer(controlServer);
    },
  };
}
