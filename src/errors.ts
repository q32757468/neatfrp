export const EXIT_CODES = {
  OK: 0,
  INTERNAL: 1,
  USAGE: 2,
  AUTH: 3,
  PORT_OR_LIMIT: 4,
  NETWORK: 5,
  STATE: 6,
} as const;

export type ExitCode = (typeof EXIT_CODES)[keyof typeof EXIT_CODES];

export interface ErrorMeta {
  exitCode: ExitCode;
  retryable: boolean;
  defaultHint: string;
}

export const ERROR_CATALOG = {
  E_INTERNAL: {
    exitCode: EXIT_CODES.INTERNAL,
    retryable: false,
    defaultHint: 'Inspect stderr details and report this unexpected failure.',
  },
  E_INVALID_ARGS: {
    exitCode: EXIT_CODES.USAGE,
    retryable: false,
    defaultHint: 'Run `neatfrp capabilities --json` to inspect valid flags and syntax.',
  },
  E_CONFIG: {
    exitCode: EXIT_CODES.USAGE,
    retryable: false,
    defaultHint: 'Verify the config file path, JSON syntax, and field values.',
  },
  E_MISSING_TOKEN: {
    exitCode: EXIT_CODES.USAGE,
    retryable: false,
    defaultHint: 'The server requires authentication; set NEATFRP_TOKEN or pass --token/--token-env.',
  },
  E_AUTH_FAILED: {
    exitCode: EXIT_CODES.AUTH,
    retryable: false,
    defaultHint: 'Ensure server and client use the exact same token.',
  },
  E_PORT_IN_USE: {
    exitCode: EXIT_CODES.PORT_OR_LIMIT,
    retryable: false,
    defaultHint: 'Choose another port or pass remotePort 0 to auto-assign a free port.',
  },
  E_PORT_FORBIDDEN: {
    exitCode: EXIT_CODES.PORT_OR_LIMIT,
    retryable: false,
    defaultHint: 'Pick a remote port inside the server --allow-ports range or update server policy.',
  },
  E_LIMIT_EXCEEDED: {
    exitCode: EXIT_CODES.PORT_OR_LIMIT,
    retryable: false,
    defaultHint: 'Reduce active proxies/connections or raise the server limit flags.',
  },
  E_CONNECT_FAILED: {
    exitCode: EXIT_CODES.NETWORK,
    retryable: true,
    defaultHint: 'Confirm the server is reachable at the given host/port and TLS flags match.',
  },
  E_TIMEOUT: {
    exitCode: EXIT_CODES.NETWORK,
    retryable: true,
    defaultHint: 'Increase timeout or check network latency and firewall rules.',
  },
  E_SESSION_CLOSED: {
    exitCode: EXIT_CODES.NETWORK,
    retryable: true,
    defaultHint: 'The control connection closed; client reconnect will recover automatically.',
  },
  E_PROTOCOL: {
    exitCode: EXIT_CODES.NETWORK,
    retryable: false,
    defaultHint: 'Ensure client and server run compatible versions of neatfrp.',
  },
  E_NOT_RUNNING: {
    exitCode: EXIT_CODES.STATE,
    retryable: false,
    defaultHint: 'Check --role/--name/--state-dir (or NEATFRP_STATE_DIR), or start the daemon first with --detach.',
  },
  E_STATE_FILE: {
    exitCode: EXIT_CODES.STATE,
    retryable: false,
    defaultHint: 'Verify permissions and JSON integrity of the state file.',
  },
} as const satisfies Record<string, ErrorMeta>;

export type ErrorCode = keyof typeof ERROR_CATALOG;

export interface ErrorPayload {
  ok: false;
  event: 'error';
  code: ErrorCode;
  message: string;
  hint: string;
  retryable: boolean;
  details?: Record<string, unknown>;
}

export class NeatFrpError extends Error {
  readonly code: ErrorCode;
  readonly exitCode: ExitCode;
  readonly hint: string;
  readonly retryable: boolean;
  readonly details: Record<string, unknown> | undefined;

  constructor(
    code: ErrorCode,
    message: string,
    options?: {
      hint?: string;
      retryable?: boolean;
      details?: Record<string, unknown>;
      cause?: unknown;
    },
  ) {
    super(message, options?.cause !== undefined ? { cause: options.cause } : undefined);
    this.name = 'NeatFrpError';
    const meta = ERROR_CATALOG[code];
    this.code = code;
    this.exitCode = meta.exitCode;
    this.hint = options?.hint ?? meta.defaultHint;
    this.retryable = options?.retryable ?? meta.retryable;
    this.details = options?.details;
  }

  toJSON(): ErrorPayload {
    const payload: ErrorPayload = {
      ok: false,
      event: 'error',
      code: this.code,
      message: this.message,
      hint: this.hint,
      retryable: this.retryable,
    };
    if (this.details !== undefined) {
      payload.details = this.details;
    }
    return payload;
  }
}

export function toNeatFrpError(err: unknown): NeatFrpError {
  if (err instanceof NeatFrpError) return err;
  if (err instanceof Error) {
    const nodeCode = getErrnoCode(err);
    if (nodeCode === 'EADDRINUSE') {
      return new NeatFrpError('E_PORT_IN_USE', err.message, { cause: err });
    }
    if (nodeCode === 'EACCES') {
      return new NeatFrpError('E_PORT_FORBIDDEN', err.message, {
        hint: 'Use a non-privileged port (>=1024) or grant bind permission.',
        cause: err,
      });
    }
    if (nodeCode === 'ECONNREFUSED' || nodeCode === 'ENOTFOUND' || nodeCode === 'EHOSTUNREACH') {
      return new NeatFrpError('E_CONNECT_FAILED', err.message, { cause: err });
    }
    if (nodeCode === 'ETIMEDOUT') {
      return new NeatFrpError('E_TIMEOUT', err.message, { cause: err });
    }
    return new NeatFrpError('E_INTERNAL', err.message, { cause: err });
  }
  return new NeatFrpError('E_INTERNAL', String(err));
}

export function getErrnoCode(err: unknown): string | undefined {
  if (typeof err === 'object' && err !== null && 'code' in err) {
    const code = (err as { code?: unknown }).code;
    return typeof code === 'string' ? code : undefined;
  }
  return undefined;
}
