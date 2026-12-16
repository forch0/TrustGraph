export class HttpError extends Error {
  constructor(
    readonly code: string,
    message: string,
    readonly status?: number,
    readonly retryAfterMs?: number,
  ) {
    super(message);
    this.name = "HttpError";
  }
}

export interface BoundedHttpClientOptions {
  /** Only these hostnames may be contacted. */
  allowedHosts: ReadonlySet<string>;
  timeoutMs?: number;
  maxResponseBytes?: number;
  /** Injectable for tests; defaults to globalThis.fetch. */
  fetchFn?: typeof fetch;
}

const DEFAULT_TIMEOUT_MS = 10_000;
const DEFAULT_MAX_RESPONSE_BYTES = 5 * 1024 * 1024;

/**
 * Minimal POST/JSON client enforcing the threat-model invariants:
 * allowlisted hosts only, bounded timeout, bounded response size.
 */
export class BoundedHttpClient {
  private readonly allowedHosts: ReadonlySet<string>;
  private readonly timeoutMs: number;
  private readonly maxResponseBytes: number;
  private readonly fetchFn: typeof fetch;

  constructor(options: BoundedHttpClientOptions) {
    this.allowedHosts = options.allowedHosts;
    this.timeoutMs = options.timeoutMs ?? DEFAULT_TIMEOUT_MS;
    this.maxResponseBytes = options.maxResponseBytes ?? DEFAULT_MAX_RESPONSE_BYTES;
    this.fetchFn = options.fetchFn ?? globalThis.fetch;
  }

  async postJson(url: string, body: unknown): Promise<unknown> {
    const parsed = new URL(url); // throws TypeError on bad URL
    if (parsed.protocol !== "https:") {
      throw new HttpError("TG-NET-001", `Refusing non-HTTPS URL: ${url}`);
    }
    if (!this.allowedHosts.has(parsed.hostname)) {
      throw new HttpError("TG-NET-002", `Host not allowlisted: ${parsed.hostname}`);
    }

    let response: Response;
    try {
      response = await this.fetchFn(url, {
        method: "POST",
        headers: { "content-type": "application/json", accept: "application/json" },
        body: JSON.stringify(body),
        signal: AbortSignal.timeout(this.timeoutMs),
      });
    } catch (err) {
      const e = err as Error;
      if (e.name === "TimeoutError" || e.name === "AbortError") {
        throw new HttpError("TG-NET-003", `Request timed out after ${this.timeoutMs}ms: ${url}`);
      }
      throw new HttpError("TG-NET-004", `Request failed: ${e.message}`);
    }

    const retryAfterMs = retryAfterToMs(response.headers.get("retry-after"));
    if (response.status === 429 || response.status >= 500) {
      throw new HttpError(
        "TG-NET-005",
        `HTTP ${response.status} from ${parsed.hostname}`,
        response.status,
        retryAfterMs,
      );
    }
    if (!response.ok) {
      throw new HttpError(
        "TG-NET-006",
        `HTTP ${response.status} from ${parsed.hostname}`,
        response.status,
      );
    }

    const text = await response.text();
    if (text.length > this.maxResponseBytes) {
      throw new HttpError(
        "TG-NET-007",
        `Response exceeds size limit (${text.length} > ${this.maxResponseBytes} bytes)`,
      );
    }
    try {
      return JSON.parse(text) as unknown;
    } catch {
      throw new HttpError("TG-NET-008", `Response is not valid JSON from ${parsed.hostname}`);
    }
  }
}

function retryAfterToMs(header: string | null): number | undefined {
  if (!header) return undefined;
  const seconds = Number(header);
  return Number.isFinite(seconds) ? Math.min(seconds * 1000, 30_000) : undefined;
}
