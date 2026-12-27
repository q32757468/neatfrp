import type { Socket } from 'node:net';
import { NeatFrpError, type ErrorCode } from './errors.js';

export const PROTOCOL_VERSION = 1;
export const MAX_FRAME_BYTES = 64 * 1024;
const MAX_BUFFER_BYTES = (MAX_FRAME_BYTES + 4) * 2;

export type ProxyType = 'tcp' | 'http';

export interface ProxyRule {
  name: string;
  type: ProxyType;
  localHost: string;
  localPort: number;
  remotePort: number;
  rewriteHost: boolean;
}

export interface RegisteredProxy extends ProxyRule {
  url?: string;
}

export type ServerMessage =
  | { t: 'challenge'; v: 1; nonce: string; requiresAuth: boolean }
  | { t: 'auth_ok'; sessionId: string; poolTarget: number; heartbeatIntervalMs: number; publicHost?: string }
  | { t: 'auth_err'; code: ErrorCode; message: string; hint: string }
  | { t: 'register_ok'; proxies: RegisteredProxy[] }
  | { t: 'register_err'; code: ErrorCode; message: string; hint: string; failedProxy?: string }
  | { t: 'req_work'; count: number }
  | { t: 'work_idle' }
  | { t: 'start_work'; proxyName: string; connId: string; remoteAddr: string }
  | { t: 'ping'; ts: number }
  | { t: 'pong'; ts: number }
  | { t: 'bye'; reason: string };

export type ClientMessage =
  | { t: 'auth'; role: 'control'; v: 1; proof?: string }
  | { t: 'auth'; role: 'work'; v: 1; sessionId: string; proof?: string }
  | { t: 'register'; proxies: ProxyRule[] }
  | { t: 'ping'; ts: number }
  | { t: 'pong'; ts: number };

export type ProtocolMessage = ServerMessage | ClientMessage;

export function encodeFrame(msg: ProtocolMessage): Buffer {
  const json = JSON.stringify(msg);
  const payloadLen = Buffer.byteLength(json, 'utf8');
  if (payloadLen === 0 || payloadLen > MAX_FRAME_BYTES) {
    throw new NeatFrpError('E_PROTOCOL', `Frame payload size ${payloadLen} exceeds allowed bounds`);
  }
  const frame = Buffer.allocUnsafe(4 + payloadLen);
  frame.writeUInt32BE(payloadLen, 0);
  frame.write(json, 4, payloadLen, 'utf8');
  return frame;
}

export function sendFrame(socket: Socket, msg: ProtocolMessage): boolean {
  if (socket.destroyed || !socket.writable) return false;
  socket.write(encodeFrame(msg));
  return true;
}

export class FrameReader<T extends ProtocolMessage = ProtocolMessage> {
  private buffer: Buffer = Buffer.alloc(0);
  private detached = false;
  private readonly socket: Socket;
  private readonly onMessage: (msg: T) => void;
  private readonly onError: (err: NeatFrpError) => void;
  private readonly dataHandler: (chunk: Buffer) => void;

  constructor(
    socket: Socket,
    onMessage: (msg: T) => void,
    onError: (err: NeatFrpError) => void,
  ) {
    this.socket = socket;
    this.onMessage = onMessage;
    this.onError = onError;
    this.dataHandler = (chunk: Buffer) => this.handleData(chunk);
    this.socket.on('data', this.dataHandler);
  }

  private fail(err: NeatFrpError): void {
    this.detached = true;
    this.buffer = Buffer.alloc(0);
    this.socket.off('data', this.dataHandler);
    this.onError(err);
  }

  private handleData(chunk: Buffer): void {
    if (this.detached) return;
    if (this.buffer.length + chunk.length > MAX_BUFFER_BYTES) {
      this.fail(new NeatFrpError('E_PROTOCOL', `Frame buffer exceeded limit (${MAX_BUFFER_BYTES} bytes)`));
      return;
    }
    this.buffer = this.buffer.length === 0 ? chunk : Buffer.concat([this.buffer, chunk]);

    while (!this.detached && this.buffer.length >= 4) {
      const payloadLen = this.buffer.readUInt32BE(0);
      if (payloadLen === 0 || payloadLen > MAX_FRAME_BYTES) {
        this.fail(new NeatFrpError('E_PROTOCOL', `Invalid frame length: ${payloadLen}`));
        return;
      }
      const totalLen = 4 + payloadLen;
      if (this.buffer.length < totalLen) {
        return;
      }
      const rawJson = this.buffer.subarray(4, totalLen).toString('utf8');
      this.buffer = this.buffer.length === totalLen ? Buffer.alloc(0) : this.buffer.subarray(totalLen);

      let parsed: unknown;
      try {
        parsed = JSON.parse(rawJson);
      } catch (err) {
        this.fail(new NeatFrpError('E_PROTOCOL', 'Malformed JSON frame', { cause: err }));
        return;
      }
      if (typeof parsed !== 'object' || parsed === null || typeof (parsed as { t?: unknown }).t !== 'string') {
        this.fail(new NeatFrpError('E_PROTOCOL', 'Protocol frame missing string field `t`'));
        return;
      }
      this.onMessage(parsed as T);
    }
  }

  /**
   * Stops frame parsing and returns any unread raw bytes already received after the last frame.
   */
  detach(): Buffer {
    if (!this.detached) {
      this.detached = true;
      this.socket.off('data', this.dataHandler);
    }
    const remainder = this.buffer;
    this.buffer = Buffer.alloc(0);
    return remainder;
  }

  isDetached(): boolean {
    return this.detached;
  }
}
