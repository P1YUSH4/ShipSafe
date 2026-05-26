type Level = 'debug' | 'info' | 'warn' | 'error';

const LEVEL_ORDER: Record<Level, number> = { debug: 10, info: 20, warn: 30, error: 40 };

const envLevel = (process.env.LOG_LEVEL ?? 'info') as Level;
const minLevel = LEVEL_ORDER[envLevel] ?? LEVEL_ORDER.info;

export interface Logger {
  debug(event: string, data?: Record<string, unknown>): void;
  info(event: string, data?: Record<string, unknown>): void;
  warn(event: string, data?: Record<string, unknown>): void;
  error(event: string, data?: Record<string, unknown>): void;
  child(bindings: Record<string, unknown>): Logger;
}

function emit(level: Level, event: string, bindings: Record<string, unknown>, data?: Record<string, unknown>): void {
  if (LEVEL_ORDER[level] < minLevel) return;
  const payload = { ts: new Date().toISOString(), level, event, ...bindings, ...(data ?? {}) };
  const line = JSON.stringify(payload);
  if (level === 'error' || level === 'warn') console.error(line);
  else console.log(line);
}

export function createLogger(bindings: Record<string, unknown> = {}): Logger {
  return {
    debug: (event, data) => emit('debug', event, bindings, data),
    info: (event, data) => emit('info', event, bindings, data),
    warn: (event, data) => emit('warn', event, bindings, data),
    error: (event, data) => emit('error', event, bindings, data),
    child: (extra) => createLogger({ ...bindings, ...extra }),
  };
}

export const logger = createLogger();
