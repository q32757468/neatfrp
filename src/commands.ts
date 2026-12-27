import { existsSync, readFileSync } from 'node:fs';
import { ERROR_CATALOG, EXIT_CODES } from './errors.js';

function loadPackageVersion(): string {
  for (const rel of ['../package.json', '../../package.json']) {
    const url = new URL(rel, import.meta.url);
    if (existsSync(url)) {
      const pkg = JSON.parse(readFileSync(url, 'utf8')) as { name?: unknown; version?: unknown };
      if (pkg.name === 'neatfrp' && typeof pkg.version === 'string') {
        return pkg.version;
      }
    }
  }
  throw new Error('Unable to locate neatfrp package.json to read version');
}

export const VERSION: string = loadPackageVersion();

export const CAPABILITIES = {
  name: 'neatfrp',
  version: VERSION,
  description: 'Lightweight, zero-dependency TCP and HTTP port forwarding CLI',
  protocolVersion: 1,
  transports: ['tcp', 'http'],
  notes: {
    tcpCloseModel: 'full-duplex close (TCP half-close / allowHalfOpen is not enabled in v0.1)',
    httpConnectionModel: 'one workConn per HTTP request with Connection: close upstream',
  },
  authModes: ['hmac-sha256-challenge-response', 'insecure-no-auth'],
  envVars: {
    NEATFRP_TOKEN: 'Default shared secret for HMAC-SHA256 authentication',
  },
  proxySpecSyntax: {
    format: '[localHost:]localPort[:remotePort]',
    examples: [
      '3000 -> 127.0.0.1:3000 mapped to auto-assigned remote port (0)',
      '3000:18080 -> 127.0.0.1:3000 mapped to remote port 18080',
      '127.0.0.1:8080:18080 -> explicit local host and ports',
      '[::1]:3000:18080 -> IPv6 local host',
    ],
  },
  commands: {
    server: {
      summary: 'Start the tunnel server listening for control/work connections',
      options: {
        '--bind <host>': 'Control socket bind address (default: 0.0.0.0)',
        '--port <port>': 'Control/work shared listen port (default: 7000)',
        '--proxy-bind <host>': 'Exposed proxy bind address (default: 0.0.0.0)',
        '--public-host <host>': 'Public hostname/IP advertised in HTTP URLs',
        '--allow-ports <ranges>': 'Allowed remote port ranges, e.g. 10000-20000,8080',
        '--max-sessions <n>': 'Max concurrent client sessions (default: 64)',
        '--max-proxies <n>': 'Max active proxies across all sessions (default: 32)',
        '--max-conns <n>': 'Max concurrent proxied connections (default: 1024)',
        '--pool-target <n>': 'Target idle work connections per client (default: 4)',
        '--heartbeat-interval <ms>': 'Server heartbeat interval in ms (default: 10000)',
        '--heartbeat-timeout <ms>': 'Idle control session timeout in ms (default: 30000)',
        '--token <secret>': 'Shared authentication secret (prefer --token-env)',
        '--token-env <name>': 'Environment variable holding token (default: NEATFRP_TOKEN)',
        '--insecure-no-auth': 'Disable authentication (explicit opt-in only)',
        '--tls-cert <path>': 'TLS certificate PEM file (enables TLS with --tls-key)',
        '--tls-key <path>': 'TLS private key PEM file',
        '--tls-ca <path>': 'Optional CA PEM file to require client certs (mTLS)',
        '--config <path>': 'JSON config file (CLI flags override file values)',
        '--name <id>': 'Logical instance name for default state file (default: default)',
        '--state-file <path>': 'Path to write runtime state JSON',
        '--ttl <seconds>': 'Automatically stop server after N seconds',
        '--detach': 'Spawn in background and exit once ready',
        '--wait-ready-ms <ms>': 'Max time for --detach parent to wait for ready (default: 10000)',
        '--dry-run': 'Validate and print redacted config without binding ports',
        '--json': 'Emit machine-readable JSON/JSONL to stdout (logs to stderr)',
        '--quiet': 'Suppress non-error human output',
      },
    },
    client: {
      summary: 'Connect to server and expose local TCP/HTTP ports',
      options: {
        '-s, --server <host:port>': 'Server control address (default: 127.0.0.1:7000)',
        '-p, --tcp <spec>': 'Repeatable TCP proxy rule: [localHost:]localPort[:remotePort]',
        '--http <spec>': 'Repeatable HTTP proxy rule (X-Forwarded-*, WebSocket upgrade)',
        '--rewrite-host': 'Rewrite HTTP Host header to localHost:localPort for --http rules',
        '--pool-size <n>': 'Idle work connection pool target (default: 4)',
        '--connect-timeout <ms>': 'TCP/TLS handshake timeout in ms (default: 10000)',
        '--no-reconnect': 'Exit immediately on disconnect instead of reconnecting',
        '--token <secret>': 'Shared authentication secret (prefer --token-env)',
        '--token-env <name>': 'Environment variable holding token (default: NEATFRP_TOKEN)',
        '--insecure-no-auth': 'Disable authentication (explicit opt-in only)',
        '--tls': 'Enable TLS for control and work connections',
        '--tls-ca <path>': 'CA PEM file for verifying server cert',
        '--tls-cert <path>': 'Optional client TLS certificate PEM file (mTLS)',
        '--tls-key <path>': 'Optional client TLS private key PEM file (mTLS)',
        '--tls-insecure': 'Skip TLS certificate verification (explicit opt-in only)',
        '--config <path>': 'JSON config file (CLI flags override file values)',
        '--name <id>': 'Logical instance name for default state file (default: default)',
        '--state-file <path>': 'Path to write runtime state JSON',
        '--ttl <seconds>': 'Automatically stop client after N seconds',
        '--detach': 'Spawn in background and exit once ready',
        '--wait-ready-ms <ms>': 'Max time for --detach parent to wait for ready (default: 10000)',
        '--dry-run': 'Validate and print redacted config without connecting',
        '--json': 'Emit machine-readable JSON/JSONL to stdout (logs to stderr)',
        '--quiet': 'Suppress non-error human output',
      },
    },
    status: {
      summary: 'Inspect runtime status, mapped ports, URLs, and traffic counters',
      options: {
        '--role <server|client>': 'Instance role for default state file (default: client)',
        '--name <id>': 'Instance name for default state file (default: default)',
        '--state-file <path>': 'Explicit state file path',
        '--json': 'Emit machine-readable JSON output',
        '--quiet': 'Suppress non-error human output',
      },
    },
    stop: {
      summary: 'Gracefully stop a running server or client instance',
      options: {
        '--role <server|client>': 'Instance role for default state file (default: client)',
        '--name <id>': 'Instance name for default state file (default: default)',
        '--state-file <path>': 'Explicit state file path',
        '--timeout-ms <ms>': 'Wait time before SIGKILL (default: 5000)',
        '--json': 'Emit machine-readable JSON output',
        '--quiet': 'Suppress non-error human output',
      },
    },
    capabilities: {
      summary: 'Output CLI schema, proxy syntax, exit codes, and error catalog',
      options: {
        '--json': 'Emit JSON output (always structured)',
      },
    },
  },
  exitCodes: EXIT_CODES,
  errors: ERROR_CATALOG,
} as const;

export function renderHelp(): string {
  return [
    `neatfrp v${VERSION} - Lightweight TCP & HTTP port forwarding CLI`,
    '',
    'Usage:',
    '  neatfrp server [options]',
    '  neatfrp client [options]',
    '  neatfrp status [--role server|client] [--name id] [--state-file path] [--json]',
    '  neatfrp stop   [--role server|client] [--name id] [--state-file path] [--json]',
    '  neatfrp capabilities [--json]',
    '',
    'Quick start:',
    '  NEATFRP_TOKEN=secret neatfrp server --port 7000 --allow-ports 10000-20000',
    '  NEATFRP_TOKEN=secret neatfrp client -s 1.2.3.4:7000 --http 3000:18080 --detach --json',
    '  NEATFRP_TOKEN=secret neatfrp client -s 1.2.3.4:7000 -p 5432:15432',
    '',
    'For machine-readable options, error codes, and exit codes run:',
    '  neatfrp capabilities --json',
  ].join('\n');
}
