import { createHmac, randomBytes, timingSafeEqual } from 'node:crypto';
import { readFileSync } from 'node:fs';
import type { ConnectionOptions as TlsClientOptions, TlsOptions as TlsServerOptions } from 'node:tls';
import { NeatFrpError } from './errors.js';

export function generateNonce(): string {
  return randomBytes(32).toString('hex');
}

export function generateSessionId(): string {
  return randomBytes(16).toString('hex');
}

export function computeControlProof(token: string, nonce: string): string {
  return createHmac('sha256', token).update(`neatfrp:v1:control:${nonce}`).digest('hex');
}

export function computeWorkProof(token: string, sessionId: string, nonce: string): string {
  return createHmac('sha256', token).update(`neatfrp:v1:work:${sessionId}:${nonce}`).digest('hex');
}

export function verifyProof(expectedHex: string, providedHex: unknown): boolean {
  if (typeof providedHex !== 'string') return false;
  if (providedHex.length !== expectedHex.length) return false;
  if (!/^[0-9a-f]+$/i.test(providedHex)) return false;
  const expected = Buffer.from(expectedHex, 'hex');
  const provided = Buffer.from(providedHex, 'hex');
  if (expected.length !== provided.length) return false;
  return timingSafeEqual(expected, provided);
}

function readRequiredFile(filePath: string, label: string): Buffer {
  try {
    return readFileSync(filePath);
  } catch (err) {
    throw new NeatFrpError('E_CONFIG', `Failed to read ${label} file: ${filePath}`, { cause: err });
  }
}

export function loadServerTlsOptions(certPath: string, keyPath: string, caPath?: string): TlsServerOptions {
  const options: TlsServerOptions = {
    cert: readRequiredFile(certPath, 'TLS cert'),
    key: readRequiredFile(keyPath, 'TLS key'),
    minVersion: 'TLSv1.2',
  };
  if (caPath !== undefined) {
    options.ca = readRequiredFile(caPath, 'TLS CA');
    options.requestCert = true;
    options.rejectUnauthorized = true;
  }
  return options;
}

export function buildClientTlsOptions(
  host: string,
  port: number,
  options: { caPath?: string; certPath?: string; keyPath?: string; insecure?: boolean },
): TlsClientOptions {
  const tlsOpts: TlsClientOptions = {
    host,
    port,
    minVersion: 'TLSv1.2',
    rejectUnauthorized: !options.insecure,
  };
  if (options.caPath !== undefined) {
    tlsOpts.ca = readRequiredFile(options.caPath, 'TLS CA');
  }
  if (options.certPath !== undefined) {
    tlsOpts.cert = readRequiredFile(options.certPath, 'TLS client cert');
  }
  if (options.keyPath !== undefined) {
    tlsOpts.key = readRequiredFile(options.keyPath, 'TLS client key');
  }
  // Skip SNI when connecting to an IP literal to stay RFC-compliant.
  if (!/^[\d.]+$/.test(host) && !host.includes(':')) {
    tlsOpts.servername = host;
  }
  return tlsOpts;
}
