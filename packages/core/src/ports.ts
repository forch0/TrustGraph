/**
 * Injectable ports for side effects (spec §10). Keeping these behind
 * interfaces makes tests deterministic and integrations explicit:
 * no hidden filesystem scanning or network calls.
 */
export interface FileReader {
  /** Read a file under the project root; implementations enforce size
   * limits, symlink policy, and path confinement. */
  readFile(path: string): Promise<string>;
  exists(path: string): Promise<boolean>;
}

export interface Clock {
  now(): Date;
}

export interface Logger {
  debug(message: string, meta?: Record<string, unknown>): void;
  info(message: string, meta?: Record<string, unknown>): void;
  warn(message: string, meta?: Record<string, unknown>): void;
  error(message: string, meta?: Record<string, unknown>): void;
}

export interface Cache {
  get(key: string): Promise<string | undefined>;
  set(key: string, value: string, ttlSeconds?: number): Promise<void>;
}
