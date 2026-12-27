export interface OutputOptions {
  json: boolean;
  quiet: boolean;
}

export interface Logger {
  readonly json: boolean;
  readonly quiet: boolean;
  event(name: string, payload?: Record<string, unknown>, humanLine?: string): void;
  data(value: unknown, humanText?: string): void;
  info(msg: string, extra?: Record<string, unknown>): void;
  warn(msg: string, extra?: Record<string, unknown>): void;
  error(msg: string, extra?: Record<string, unknown>): void;
}

export function createLogger(opts: OutputOptions): Logger {
  const safeWrite = (stream: NodeJS.WriteStream, line: string): void => {
    if (stream.destroyed || !stream.writable) return;
    stream.write(line.endsWith('\n') ? line : `${line}\n`);
  };
  const writeStdout = (line: string): void => safeWrite(process.stdout, line);
  const writeStderr = (line: string): void => safeWrite(process.stderr, line);

  const logStructured = (level: 'info' | 'warn' | 'error', msg: string, extra?: Record<string, unknown>): void => {
    if (opts.quiet && level !== 'error') return;
    if (opts.json) {
      writeStderr(JSON.stringify({ level, ts: new Date().toISOString(), msg, ...(extra ?? {}) }));
    } else {
      const prefix = level === 'info' ? '[neatfrp]' : `[neatfrp:${level}]`;
      writeStderr(`${prefix} ${msg}`);
    }
  };

  return {
    json: opts.json,
    quiet: opts.quiet,
    event(name, payload, humanLine) {
      if (opts.json) {
        writeStdout(JSON.stringify({ event: name, ts: new Date().toISOString(), ...(payload ?? {}) }));
      } else if (!opts.quiet) {
        writeStdout(humanLine ?? `${name} ${payload ? JSON.stringify(payload) : ''}`.trim());
      }
    },
    data(value, humanText) {
      if (opts.json) {
        writeStdout(JSON.stringify(value));
      } else {
        writeStdout(humanText ?? JSON.stringify(value, null, 2));
      }
    },
    info(msg, extra) {
      logStructured('info', msg, extra);
    },
    warn(msg, extra) {
      logStructured('warn', msg, extra);
    },
    error(msg, extra) {
      logStructured('error', msg, extra);
    },
  };
}
