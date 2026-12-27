import { readFileSync } from 'node:fs';
import { NeatFrpError } from './errors.js';
import type { ProxyRule, ProxyType } from './protocol.js';

export interface PortRange {
  min: number;
  max: number;
}

export function parsePort(raw: string, label: string, allowZero = false): number {
  if (!/^\d+$/.test(raw)) {
    throw new NeatFrpError('E_INVALID_ARGS', `Invalid ${label}: "${raw}" (expected an integer port)`);
  }
  const value = Number(raw);
  const min = allowZero ? 0 : 1;
  if (!Number.isInteger(value) || value < min || value > 65535) {
    throw new NeatFrpError(
      'E_INVALID_ARGS',
      `Invalid ${label}: ${raw} (must be between ${min} and 65535)`,
    );
  }
  return value;
}

export function parsePositiveInt(raw: string, label: string, allowZero = false): number {
  if (!/^\d+$/.test(raw)) {
    throw new NeatFrpError('E_INVALID_ARGS', `Invalid ${label}: "${raw}" (expected an integer)`);
  }
  const value = Number(raw);
  const min = allowZero ? 0 : 1;
  if (!Number.isSafeInteger(value) || value < min) {
    throw new NeatFrpError('E_INVALID_ARGS', `Invalid ${label}: ${raw} (must be >= ${min})`);
  }
  return value;
}

export function parsePortRanges(spec: string | undefined): PortRange[] {
  if (!spec || spec.trim() === '') return [];
  const ranges: PortRange[] = [];
  for (const part of spec.split(',')) {
    const trimmed = part.trim();
    if (!trimmed) continue;
    const match = /^(\d+)(?:-(\d+))?$/.exec(trimmed);
    if (!match) {
      throw new NeatFrpError(
        'E_INVALID_ARGS',
        `Invalid --allow-ports entry: "${trimmed}" (expected "port" or "min-max")`,
      );
    }
    const min = parsePort(match[1] ?? '', '--allow-ports');
    const max = match[2] !== undefined ? parsePort(match[2], '--allow-ports') : min;
    if (min > max) {
      throw new NeatFrpError('E_INVALID_ARGS', `Invalid port range "${trimmed}": start exceeds end`);
    }
    ranges.push({ min, max });
  }
  return ranges;
}

export function isPortAllowed(port: number, ranges: PortRange[]): boolean {
  if (ranges.length === 0) return true;
  return ranges.some((r) => port >= r.min && port <= r.max);
}

export function parseHostPort(raw: string, defaultHost: string, label = 'server'): { host: string; port: number } {
  const value = raw.trim();
  if (!value) {
    throw new NeatFrpError('E_INVALID_ARGS', `Missing ${label} address`);
  }
  if (/^\d+$/.test(value)) {
    return { host: defaultHost, port: parsePort(value, `${label} port`) };
  }
  if (value.startsWith('[')) {
    const closeIdx = value.indexOf(']');
    if (closeIdx === -1) {
      throw new NeatFrpError('E_INVALID_ARGS', `Invalid IPv6 ${label} address: "${value}"`);
    }
    const host = value.slice(1, closeIdx);
    const rest = value.slice(closeIdx + 1);
    if (!rest.startsWith(':')) {
      throw new NeatFrpError('E_INVALID_ARGS', `Missing port in ${label} address: "${value}"`);
    }
    const port = parsePort(rest.slice(1), `${label} port`);
    return { host, port };
  }
  const lastColon = value.lastIndexOf(':');
  if (lastColon === -1) {
    throw new NeatFrpError(
      'E_INVALID_ARGS',
      `Invalid ${label} address: "${value}" (expected host:port)`,
    );
  }
  const host = value.slice(0, lastColon);
  const portRaw = value.slice(lastColon + 1);
  if (!host) {
    return { host: defaultHost, port: parsePort(portRaw, `${label} port`) };
  }
  return { host, port: parsePort(portRaw, `${label} port`) };
}

export function parseProxySpec(
  spec: string,
  type: ProxyType,
  rewriteHost: boolean,
  existingNames: Set<string>,
): ProxyRule {
  const trimmed = spec.trim();
  if (!trimmed) {
    throw new NeatFrpError('E_INVALID_ARGS', `Empty ${type} proxy spec`);
  }

  let localHost = '127.0.0.1';
  let localPort: number;
  let remotePort = 0;

  // Support bracketed IPv6 local host: [::1]:3000 or [::1]:3000:18080
  if (trimmed.startsWith('[')) {
    const closeIdx = trimmed.indexOf(']');
    if (closeIdx === -1) {
      throw new NeatFrpError('E_INVALID_ARGS', `Invalid IPv6 proxy spec: "${trimmed}"`);
    }
    localHost = trimmed.slice(1, closeIdx);
    const rest = trimmed.slice(closeIdx + 1);
    if (!rest.startsWith(':')) {
      throw new NeatFrpError('E_INVALID_ARGS', `Invalid proxy spec: "${trimmed}"`);
    }
    const parts = rest.slice(1).split(':');
    if (parts.length === 1) {
      localPort = parsePort(parts[0] ?? '', 'local port');
      remotePort = 0;
    } else if (parts.length === 2) {
      localPort = parsePort(parts[0] ?? '', 'local port');
      remotePort = parsePort(parts[1] ?? '', 'remote port', true);
    } else {
      throw new NeatFrpError('E_INVALID_ARGS', `Invalid proxy spec: "${trimmed}"`);
    }
  } else {
    const parts = trimmed.split(':');
    if (parts.length === 1) {
      localPort = parsePort(parts[0] ?? '', 'local port');
      remotePort = 0;
    } else if (parts.length === 2) {
      const first = parts[0] ?? '';
      const second = parts[1] ?? '';
      if (/^\d+$/.test(first)) {
        localPort = parsePort(first, 'local port');
        remotePort = parsePort(second, 'remote port', true);
      } else {
        localHost = first;
        localPort = parsePort(second, 'local port');
        remotePort = 0;
      }
    } else if (parts.length === 3) {
      localHost = parts[0] ?? '127.0.0.1';
      if (!localHost) {
        throw new NeatFrpError('E_INVALID_ARGS', `Empty localHost in proxy spec: "${trimmed}"`);
      }
      localPort = parsePort(parts[1] ?? '', 'local port');
      remotePort = parsePort(parts[2] ?? '', 'remote port', true);
    } else {
      throw new NeatFrpError(
        'E_INVALID_ARGS',
        `Invalid ${type} proxy spec: "${trimmed}" (expected [localHost:]localPort[:remotePort])`,
      );
    }
  }

  const baseName = `${type}-${localPort}-${remotePort}`;
  let name = baseName;
  let seq = 2;
  while (existingNames.has(name)) {
    name = `${baseName}-${seq}`;
    seq += 1;
  }
  existingNames.add(name);

  return {
    name,
    type,
    localHost,
    localPort,
    remotePort,
    rewriteHost: type === 'http' ? rewriteHost : false,
  };
}

export function normalizeProxyRule(raw: unknown, index: number, existingNames: Set<string>, defaultRewriteHost: boolean): ProxyRule {
  if (typeof raw !== 'object' || raw === null) {
    throw new NeatFrpError('E_CONFIG', `proxies[${index}] must be an object`);
  }
  const item = raw as Record<string, unknown>;
  const type = item['type'] === undefined ? 'tcp' : item['type'];
  if (type !== 'tcp' && type !== 'http') {
    throw new NeatFrpError('E_CONFIG', `proxies[${index}].type must be "tcp" or "http"`);
  }
  const localHost = typeof item['localHost'] === 'string' && item['localHost'] ? item['localHost'] : '127.0.0.1';
  const localPort =
    typeof item['localPort'] === 'number'
      ? parsePort(String(item['localPort']), `proxies[${index}].localPort`)
      : typeof item['localPort'] === 'string'
        ? parsePort(item['localPort'], `proxies[${index}].localPort`)
        : (() => {
            throw new NeatFrpError('E_CONFIG', `proxies[${index}].localPort is required`);
          })();
  const remotePort =
    item['remotePort'] === undefined
      ? 0
      : typeof item['remotePort'] === 'number'
        ? parsePort(String(item['remotePort']), `proxies[${index}].remotePort`, true)
        : typeof item['remotePort'] === 'string'
          ? parsePort(item['remotePort'], `proxies[${index}].remotePort`, true)
          : (() => {
              throw new NeatFrpError('E_CONFIG', `proxies[${index}].remotePort must be a port integer`);
            })();
  const rewriteHost =
    type === 'http'
      ? typeof item['rewriteHost'] === 'boolean'
        ? item['rewriteHost']
        : defaultRewriteHost
      : false;

  const requestedName = typeof item['name'] === 'string' && item['name'].trim() ? item['name'].trim() : `${type}-${localPort}-${remotePort}`;
  let name = requestedName;
  let seq = 2;
  while (existingNames.has(name)) {
    name = `${requestedName}-${seq}`;
    seq += 1;
  }
  existingNames.add(name);

  return { name, type, localHost, localPort, remotePort, rewriteHost };
}

export function readConfigFile(filePath: string): Record<string, unknown> {
  let content: string;
  try {
    content = readFileSync(filePath, 'utf8');
  } catch (err) {
    throw new NeatFrpError('E_CONFIG', `Failed to read config file: ${filePath}`, { cause: err });
  }
  let parsed: unknown;
  try {
    parsed = JSON.parse(content);
  } catch (err) {
    throw new NeatFrpError('E_CONFIG', `Invalid JSON in config file: ${filePath}`, { cause: err });
  }
  if (typeof parsed !== 'object' || parsed === null || Array.isArray(parsed)) {
    throw new NeatFrpError('E_CONFIG', `Config file must contain a JSON object: ${filePath}`);
  }
  return parsed as Record<string, unknown>;
}

export function formatHttpUrl(host: string, port: number): string {
  const needsBrackets = host.includes(':') && !host.startsWith('[');
  const formattedHost = needsBrackets ? `[${host}]` : host;
  return `http://${formattedHost}:${port}`;
}

export function redactSecrets<T>(value: T): T {
  if (Array.isArray(value)) {
    return value.map((item) => redactSecrets(item)) as unknown as T;
  }
  if (typeof value === 'object' && value !== null) {
    const out: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(value)) {
      if (k === 'token' && typeof v === 'string' && v.length > 0) {
        out[k] = '[REDACTED]';
      } else {
        out[k] = redactSecrets(v);
      }
    }
    return out as T;
  }
  return value;
}

export function resolveToken(options: {
  tokenFlag: string | undefined;
  tokenEnvName: string | undefined;
  configToken: unknown;
  insecureNoAuth: boolean;
}): { token: string | undefined; requiresAuth: boolean } {
  if (options.tokenFlag !== undefined && options.tokenFlag.length > 0) {
    return { token: options.tokenFlag, requiresAuth: true };
  }
  const envName = options.tokenEnvName ?? 'NEATFRP_TOKEN';
  const envValue = process.env[envName];
  if (typeof envValue === 'string' && envValue.length > 0) {
    return { token: envValue, requiresAuth: true };
  }
  if (typeof options.configToken === 'string' && options.configToken.length > 0) {
    return { token: options.configToken, requiresAuth: true };
  }
  if (options.insecureNoAuth) {
    return { token: undefined, requiresAuth: false };
  }
  throw new NeatFrpError(
    'E_MISSING_TOKEN',
    `No auth token provided (checked --token, env ${envName}, and config file).`,
  );
}
