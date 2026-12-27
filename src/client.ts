import net, { type Socket } from 'node:net';
import tls from 'node:tls';
import { buildClientTlsOptions, computeControlProof, computeWorkProof } from './auth.js';
import { formatHttpUrl } from './config.js';
import { NeatFrpError, toNeatFrpError } from './errors.js';
import type { Logger } from './logger.js';
import {
  FrameReader,
  PROTOCOL_VERSION,
  sendFrame,
  type ProxyRule,
  type RegisteredProxy,
  type ServerMessage,
} from './protocol.js';
import { StatsCounter, bridgeSockets } from './stats.js';

export interface ClientOptions {
  serverHost: string;
  serverPort: number;
  proxies: ProxyRule[];
  poolSize: number;
  connectTimeoutMs: number;
  reconnect: boolean;
  token?: string | undefined;
  tls: boolean;
  tlsCa?: string | undefined;
  tlsCert?: string | undefined;
  tlsKey?: string | undefined;
  tlsInsecure?: boolean | undefined;
  logger: Logger;
  onReady?: (proxies: RegisteredProxy[]) => void;
  onStateChange?: (state: 'starting' | 'ready' | 'reconnecting' | 'stopping', lastError?: NeatFrpError) => void;
}

export interface TunnelClientHandle {
  readonly stats: StatsCounter;
  getProxies(): RegisteredProxy[];
  stop(): Promise<void>;
  readonly done: Promise<void>;
}

const INITIAL_BACKOFF_MS = 500;
const MAX_BACKOFF_MS = 15_000;

function isNonRetryableCode(code: NeatFrpError['code']): boolean {
  return (
    code === 'E_AUTH_FAILED' ||
    code === 'E_PORT_IN_USE' ||
    code === 'E_PORT_FORBIDDEN' ||
    code === 'E_LIMIT_EXCEEDED' ||
    code === 'E_PROTOCOL' ||
    code === 'E_CONFIG' ||
    code === 'E_INVALID_ARGS' ||
    code === 'E_MISSING_TOKEN'
  );
}

function connectSocket(opts: ClientOptions): Promise<Socket> {
  return new Promise((resolve, reject) => {
    let settled = false;
    const finish = (err?: unknown, sock?: Socket): void => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      if (err) {
        sock?.destroy();
        reject(toNeatFrpError(err));
      } else {
        resolve(sock!);
      }
    };

    let socket: Socket;
    try {
      if (opts.tls) {
        const tlsOpts = buildClientTlsOptions(opts.serverHost, opts.serverPort, {
          ...(opts.tlsCa !== undefined ? { caPath: opts.tlsCa } : {}),
          ...(opts.tlsCert !== undefined ? { certPath: opts.tlsCert } : {}),
          ...(opts.tlsKey !== undefined ? { keyPath: opts.tlsKey } : {}),
          ...(opts.tlsInsecure !== undefined ? { insecure: opts.tlsInsecure } : {}),
        });
        socket = tls.connect(tlsOpts);
      } else {
        socket = net.connect({ host: opts.serverHost, port: opts.serverPort });
      }
    } catch (err) {
      finish(err);
      return;
    }

    socket.setNoDelay(true);
    socket.setKeepAlive(true, 30_000);

    const timer = setTimeout(() => {
      finish(new NeatFrpError('E_TIMEOUT', `Timed out connecting to ${opts.serverHost}:${opts.serverPort}`), socket);
    }, opts.connectTimeoutMs);

    const connectEvent = opts.tls ? 'secureConnect' : 'connect';
    socket.once(connectEvent, () => finish(undefined, socket));
    socket.once('error', (err) => finish(err, socket));
  });
}

function connectLocal(host: string, port: number, timeoutMs: number): Promise<Socket> {
  return new Promise((resolve, reject) => {
    let settled = false;
    const socket = net.connect({ host, port });
    socket.setNoDelay(true);
    socket.setKeepAlive(true, 30_000);

    const timer = setTimeout(() => {
      if (settled) return;
      settled = true;
      socket.destroy();
      reject(new NeatFrpError('E_TIMEOUT', `Timed out connecting to local ${host}:${port}`));
    }, timeoutMs);

    socket.once('connect', () => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      resolve(socket);
    });
    socket.once('error', (err) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      socket.destroy();
      reject(err);
    });
  });
}

function normalizeDisplayHost(publicHost: string | undefined, serverHost: string): string {
  if (!publicHost || publicHost === '0.0.0.0' || publicHost === '::') {
    return serverHost;
  }
  return publicHost;
}

export function startTunnelClient(opts: ClientOptions): TunnelClientHandle {
  const stats = new StatsCounter();
  let stopped = false;
  let activeProxies: RegisteredProxy[] = [];
  let activeControl: Socket | undefined;
  let abortReconnectSleep: (() => void) | undefined;
  const openWorkSockets = new Set<Socket>();

  const stopAllSockets = (): void => {
    if (activeControl && !activeControl.destroyed) {
      activeControl.destroy();
    }
    for (const sock of openWorkSockets) {
      if (!sock.destroyed) sock.destroy();
    }
    openWorkSockets.clear();
  };

  const runSession = async (onReachReady: () => void): Promise<void> => {
    const control = await connectSocket(opts);
    if (stopped) {
      control.destroy();
      return;
    }
    activeControl = control;

    const proxyMap = new Map<string, ProxyRule>();
    for (const p of opts.proxies) proxyMap.set(p.name, p);

    let sessionId = '';
    let requiresAuth = false;
    let publicHost: string | undefined;
    let inFlightWork = 0;
    let sessionAlive = true;

    const spawnWorkConn = (): void => {
      if (!sessionAlive || stopped || !sessionId) return;
      const maxInFlight = Math.max(opts.poolSize * 2, 8);
      if (inFlightWork >= maxInFlight) return;
      inFlightWork += 1;

      void (async () => {
        let workSocket: Socket | undefined;
        let isIdle = false;
        let countedInFlight = true;
        const releaseInFlight = (): void => {
          if (countedInFlight) {
            countedInFlight = false;
            inFlightWork = Math.max(0, inFlightWork - 1);
          }
        };
        const releaseIdle = (): void => {
          if (isIdle) {
            isIdle = false;
            stats.idlePoolSize = Math.max(0, stats.idlePoolSize - 1);
          }
        };

        try {
          workSocket = await connectSocket(opts);
          if (!sessionAlive || stopped) {
            workSocket.destroy();
            return;
          }
          openWorkSockets.add(workSocket);

          const sock = workSocket;
          let workHandshakeTimer: NodeJS.Timeout | undefined = setTimeout(() => {
            sock.destroy();
          }, opts.connectTimeoutMs);
          workHandshakeTimer.unref?.();
          const clearWorkHandshakeTimer = (): void => {
            if (workHandshakeTimer) {
              clearTimeout(workHandshakeTimer);
              workHandshakeTimer = undefined;
            }
          };

          sock.once('close', () => {
            clearWorkHandshakeTimer();
            openWorkSockets.delete(sock);
            releaseIdle();
            releaseInFlight();
          });
          sock.once('error', () => {
            clearWorkHandshakeTimer();
            openWorkSockets.delete(sock);
            releaseIdle();
            releaseInFlight();
            sock.destroy();
          });

          const reader = new FrameReader<ServerMessage>(
            sock,
            (msg) => {
              if (msg.t === 'challenge') {
                if (msg.requiresAuth && !opts.token) {
                  sock.destroy();
                  return;
                }
                const authMsg = msg.requiresAuth
                  ? {
                      t: 'auth' as const,
                      role: 'work' as const,
                      v: PROTOCOL_VERSION as 1,
                      sessionId,
                      proof: computeWorkProof(opts.token ?? '', sessionId, msg.nonce),
                    }
                  : {
                      t: 'auth' as const,
                      role: 'work' as const,
                      v: PROTOCOL_VERSION as 1,
                      sessionId,
                    };
                sendFrame(sock, authMsg);
                return;
              }
              if (msg.t === 'work_idle') {
                clearWorkHandshakeTimer();
                releaseInFlight();
                if (!isIdle) {
                  isIdle = true;
                  stats.idlePoolSize += 1;
                }
                return;
              }
              if (msg.t === 'start_work') {
                clearWorkHandshakeTimer();
                releaseInFlight();
                releaseIdle();
                const remainder = reader.detach();
                sock.pause();
                const rule = proxyMap.get(msg.proxyName);
                if (!rule) {
                  opts.logger.warn(`Unknown proxy name "${msg.proxyName}" in start_work`);
                  sock.destroy();
                  return;
                }
                void connectLocal(rule.localHost, rule.localPort, opts.connectTimeoutMs).then(
                  (localSock) => {
                    if (sock.destroyed || stopped) {
                      localSock.destroy();
                      return;
                    }
                    if (remainder.length > 0) {
                      localSock.write(remainder);
                    }
                    bridgeSockets(sock, localSock, stats);
                    sock.resume();
                  },
                  (err: unknown) => {
                    const detail = err instanceof Error ? err.message : String(err);
                    opts.logger.warn(
                      `Failed to connect local target ${rule.localHost}:${rule.localPort}: ${detail}`,
                    );
                    sock.destroy();
                  },
                );
                return;
              }
              if (msg.t === 'auth_err' || msg.t === 'bye') {
                sock.destroy();
              }
            },
            () => {
              sock.destroy();
            },
          );
        } catch {
          releaseInFlight();
          workSocket?.destroy();
        }
      })();
    };

    return new Promise<void>((resolve, reject) => {
      let settled = false;
      let handshakeTimer: NodeJS.Timeout | undefined;
      let watchdogTimer: NodeJS.Timeout | undefined;
      let heartbeatTimeoutMs = 0;

      const clearTimers = (): void => {
        if (handshakeTimer) {
          clearTimeout(handshakeTimer);
          handshakeTimer = undefined;
        }
        if (watchdogTimer) {
          clearTimeout(watchdogTimer);
          watchdogTimer = undefined;
        }
      };

      const doneSession = (err?: NeatFrpError): void => {
        if (settled) return;
        settled = true;
        sessionAlive = false;
        clearTimers();
        if (activeControl === control) activeControl = undefined;
        reader.detach();
        for (const sock of openWorkSockets) {
          if (!sock.destroyed) sock.destroy();
        }
        openWorkSockets.clear();
        stats.idlePoolSize = 0;
        if (!control.destroyed) control.destroy();
        if (err) reject(err);
        else resolve();
      };

      const resetWatchdog = (): void => {
        if (heartbeatTimeoutMs <= 0 || settled) return;
        if (watchdogTimer) clearTimeout(watchdogTimer);
        watchdogTimer = setTimeout(() => {
          doneSession(
            new NeatFrpError('E_TIMEOUT', `Control channel heartbeat timed out after ${heartbeatTimeoutMs}ms`),
          );
        }, heartbeatTimeoutMs);
        watchdogTimer.unref?.();
      };

      handshakeTimer = setTimeout(() => {
        doneSession(new NeatFrpError('E_TIMEOUT', 'Control handshake timed out'));
      }, opts.connectTimeoutMs);
      handshakeTimer.unref?.();

      const reader = new FrameReader<ServerMessage>(
        control,
        (msg) => {
          resetWatchdog();
          if (msg.t === 'challenge') {
            requiresAuth = msg.requiresAuth;
            if (requiresAuth && !opts.token) {
              doneSession(
                new NeatFrpError(
                  'E_MISSING_TOKEN',
                  'Server requires authentication, but client has no token configured.',
                ),
              );
              return;
            }
            const authMsg = requiresAuth
              ? {
                  t: 'auth' as const,
                  role: 'control' as const,
                  v: PROTOCOL_VERSION as 1,
                  proof: computeControlProof(opts.token ?? '', msg.nonce),
                }
              : {
                  t: 'auth' as const,
                  role: 'control' as const,
                  v: PROTOCOL_VERSION as 1,
                };
            sendFrame(control, authMsg);
            return;
          }

          if (msg.t === 'auth_err') {
            doneSession(new NeatFrpError(msg.code, msg.message, { hint: msg.hint }));
            return;
          }

          if (msg.t === 'auth_ok') {
            sessionId = msg.sessionId;
            publicHost = msg.publicHost;
            heartbeatTimeoutMs = Math.max(msg.heartbeatIntervalMs * 3, 5_000);
            resetWatchdog();
            sendFrame(control, { t: 'register', proxies: opts.proxies });
            return;
          }

          if (msg.t === 'register_err') {
            doneSession(new NeatFrpError(msg.code, msg.message, { hint: msg.hint }));
            return;
          }

          if (msg.t === 'register_ok') {
            if (handshakeTimer) {
              clearTimeout(handshakeTimer);
              handshakeTimer = undefined;
            }
            onReachReady();
            const hostForUrl = normalizeDisplayHost(publicHost, opts.serverHost);
            activeProxies = msg.proxies.map((p) =>
              p.type === 'http' ? { ...p, url: p.url ?? formatHttpUrl(hostForUrl, p.remotePort) } : p,
            );
            opts.onStateChange?.('ready');
            opts.onReady?.(activeProxies);
            for (let i = 0; i < opts.poolSize; i += 1) {
              spawnWorkConn();
            }
            return;
          }

          if (msg.t === 'req_work') {
            const count = Math.min(Math.max(msg.count, 1), 16);
            for (let i = 0; i < count; i += 1) {
              spawnWorkConn();
            }
            return;
          }

          if (msg.t === 'ping') {
            sendFrame(control, { t: 'pong', ts: msg.ts });
            return;
          }

          if (msg.t === 'bye') {
            doneSession(
              stopped ? undefined : new NeatFrpError('E_SESSION_CLOSED', `Server closed session: ${msg.reason}`),
            );
          }
        },
        (err) => doneSession(err),
      );

      control.once('error', (err) => {
        doneSession(stopped ? undefined : toNeatFrpError(err));
      });
      control.once('close', () => {
        doneSession(
          stopped ? undefined : new NeatFrpError('E_SESSION_CLOSED', 'Control connection closed by server'),
        );
      });
    });
  };

  const done = (async (): Promise<void> => {
    let backoffMs = INITIAL_BACKOFF_MS;
    while (!stopped) {
      try {
        await runSession(() => {
          backoffMs = INITIAL_BACKOFF_MS;
        });
        if (stopped || !opts.reconnect) return;
      } catch (err) {
        if (stopped) return;
        const neatFrpErr = toNeatFrpError(err);
        if (isNonRetryableCode(neatFrpErr.code) || !opts.reconnect) {
          throw neatFrpErr;
        }
        stats.reconnects += 1;
        opts.onStateChange?.('reconnecting', neatFrpErr);
        opts.logger.warn(`Disconnected (${neatFrpErr.code}: ${neatFrpErr.message}); retrying in ${backoffMs}ms`);
        await new Promise<void>((resolve) => {
          const timer = setTimeout(() => {
            abortReconnectSleep = undefined;
            resolve();
          }, backoffMs);
          abortReconnectSleep = () => {
            clearTimeout(timer);
            abortReconnectSleep = undefined;
            resolve();
          };
        });
        backoffMs = Math.min(Math.floor(backoffMs * 1.8), MAX_BACKOFF_MS);
      }
    }
  })();

  return {
    stats,
    getProxies() {
      return activeProxies;
    },
    async stop() {
      if (stopped) return;
      stopped = true;
      opts.onStateChange?.('stopping');
      abortReconnectSleep?.();
      stopAllSockets();
      try {
        await done;
      } catch {
        // Expected on shutdown.
      }
    },
    done,
  };
}
