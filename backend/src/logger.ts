import { Writable } from 'node:stream';

const isJson = process.env.SHIPCHECK_LOG_JSON === 'true';

function format(level: string, message: string, meta?: Record<string, unknown>): string {
  const ts = new Date().toISOString();
  if (isJson) {
    return JSON.stringify({ level, ts, message, ...(meta ?? {}) });
  }
  const metaStr = meta && Object.keys(meta).length ? ` ${JSON.stringify(meta)}` : '';
  return `[${ts}] ${level.toUpperCase()}: ${message}${metaStr}`;
}

export const logger = {
  info: (message: string, meta?: Record<string, unknown>) => {
    process.stdout.write(format('info', message, meta) + '\n');
  },
  warn: (message: string, meta?: Record<string, unknown>) => {
    process.stderr.write(format('warn', message, meta) + '\n');
  },
  error: (message: string, meta?: Record<string, unknown>) => {
    process.stderr.write(format('error', message, meta) + '\n');
  },
};

export class StreamLogger extends Writable {
  private _level: 'info' | 'warn' | 'error' = 'info';
  constructor(level?: 'info' | 'warn' | 'error') {
    super();
    if (level) this._level = level;
  }
  _write(chunk: Buffer, _enc: string, cb: (err?: Error | null) => void): void {
    const text = chunk.toString('utf8').trimEnd();
    if (!text) { cb(); return; }
    if (this._level === 'error') {
      logger.error(text);
    } else if (this._level === 'warn') {
      logger.warn(text);
    } else {
      logger.info(text);
    }
    cb();
  }
}
