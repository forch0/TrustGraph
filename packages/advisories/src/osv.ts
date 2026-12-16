import {
  type Cache,
  type Clock,
  type Component,
  type Diagnostic,
  type SourceCoverage,
  parsePurl,
} from "@trustgraph/core";
import { BoundedHttpClient, HttpError } from "./http.js";
import { evaluateAffected } from "./semver-match.js";
import type {
  Advisory,
  AdvisoryProvider,
  AdvisoryQueryResult,
  AffectedPackage,
  MatchState,
} from "./types.js";

const OSV_HOST = "api.osv.dev";
const DEFAULT_BASE_URL = `https://${OSV_HOST}`;
const DEFAULT_TTL_SECONDS = 3600;
const MAX_RETRIES = 2;

export interface OsvProviderOptions {
  baseUrl?: string;
  http?: BoundedHttpClient;
  fetchFn?: typeof fetch;
  cache?: Cache;
  cacheTtlSeconds?: number;
  clock?: Clock;
  /** Injectable for tests (retry backoff). */
  sleep?: (ms: number) => Promise<void>;
}

interface CacheEnvelope {
  fetchedAt: string;
  body: unknown;
}

interface OsvVuln {
  id?: string;
  aliases?: string[];
  summary?: string;
  details?: string;
  published?: string;
  modified?: string;
  database_specific?: { severity?: string };
  affected?: Array<{
    package?: { name?: string; ecosystem?: string };
    ranges?: Array<{ type?: string; events?: Array<Record<string, string>> }>;
    versions?: string[];
  }>;
}

/**
 * OSV.dev adapter. Queries /v1/query per eligible component (purl +
 * version required — matching is ecosystem-aware, never name-only).
 * Responses are untrusted input: shape-checked field by field.
 */
export class OsvProvider implements AdvisoryProvider {
  readonly id = "osv";
  private readonly baseUrl: string;
  private readonly http: BoundedHttpClient;
  private readonly cache: Cache | undefined;
  private readonly ttl: number;
  private readonly clock: Clock | undefined;
  private readonly sleep: (ms: number) => Promise<void>;

  constructor(options: OsvProviderOptions = {}) {
    this.baseUrl = options.baseUrl ?? DEFAULT_BASE_URL;
    this.http =
      options.http ??
      new BoundedHttpClient({
        allowedHosts: new Set([new URL(this.baseUrl).hostname, OSV_HOST]),
        ...(options.fetchFn !== undefined ? { fetchFn: options.fetchFn } : {}),
      });
    this.cache = options.cache;
    this.ttl = options.cacheTtlSeconds ?? DEFAULT_TTL_SECONDS;
    this.clock = options.clock;
    this.sleep = options.sleep ?? ((ms) => new Promise((r) => setTimeout(r, ms)));
  }

  async query(components: Component[]): Promise<AdvisoryQueryResult> {
    const diagnostics: Diagnostic[] = [];
    const matches: AdvisoryQueryResult["matches"] = [];

    const eligible = components.filter((c) => c.purl !== undefined && c.version !== undefined);
    const skipped = components.length - eligible.length;
    if (skipped > 0) {
      diagnostics.push({
        code: "TG-ADV-001",
        severity: "info",
        message: `${skipped} component(s) skipped: purl + version required for advisory matching`,
        details: { skipped },
      });
    }

    let checked = 0;
    let failed = 0;
    let lastError: string | undefined;

    for (const component of eligible) {
      try {
        const { advisories, stale } = await this.advisoriesFor(component);
        checked++;
        for (const advisory of advisories) {
          const state = this.match(component, advisory);
          if (state !== null) matches.push({ componentId: component.id, advisory, state });
        }
        if (stale) {
          diagnostics.push({
            code: "TG-ADV-004",
            severity: "info",
            message: `Serving stale cached OSV data for ${component.purl}@${component.version}`,
          });
        }
      } catch (err) {
        failed++;
        lastError = (err as Error).message;
      }
    }

    const coverage: SourceCoverage = {
      source: this.id,
      status: failed === 0 ? "ok" : checked === 0 ? "failed" : "partial",
      attempted: eligible.length,
      checked,
      checkedAt: this.now(),
      ...(lastError !== undefined ? { error: lastError } : {}),
    };

    return { matches, coverage, diagnostics };
  }

  private match(component: Component, advisory: Advisory): MatchState | null {
    const parsed = component.purl !== undefined ? parsePurl(component.purl) : undefined;
    let unknown = false;
    for (const aff of advisory.affected) {
      if (parsed !== undefined && aff.packageName !== parsed.name) continue;
      const state = evaluateAffected(component.version ?? "", aff);
      if (state === "affected") return "affected";
      if (state === "unknown") unknown = true;
    }
    return unknown ? "unknown" : null;
  }

  private async advisoriesFor(
    component: Component,
  ): Promise<{ advisories: Advisory[]; stale: boolean }> {
    const key = `osv:${component.purl}@${component.version}`;
    const cached = await this.readCache(key);
    if (cached) return cached;

    const parsed = parsePurl(component.purl ?? "");
    const packageName =
      parsed !== undefined
        ? parsed.namespace !== undefined
          ? `${parsed.namespace}/${parsed.name}`
          : parsed.name
        : component.name;
    const body = await this.postWithRetry(`${this.baseUrl}/v1/query`, {
      version: component.version,
      package: { name: packageName, ecosystem: parsed?.type ?? "npm" },
    });

    const advisories = this.normalise(body);
    await this.writeCache(key, body);
    return { advisories, stale: false };
  }

  private async postWithRetry(url: string, body: unknown): Promise<unknown> {
    let attempt = 0;
    for (;;) {
      try {
        return await this.http.postJson(url, body);
      } catch (err) {
        attempt++;
        const retriable =
          err instanceof HttpError && (err.status === 429 || (err.status ?? 0) >= 500);
        if (!retriable || attempt > MAX_RETRIES) throw err;
        await this.sleep(err.retryAfterMs ?? 250 * 2 ** attempt);
      }
    }
  }

  private normalise(body: unknown): Advisory[] {
    const doc = body as { vulns?: OsvVuln[] };
    const vulns = Array.isArray(doc?.vulns) ? doc.vulns : [];
    const retrievedAt = this.now();
    return vulns
      .filter((v): v is OsvVuln & { id: string } => typeof v?.id === "string")
      .map((v) => {
        const advisory: Advisory = {
          sourceId: v.id,
          aliases: Array.isArray(v.aliases) ? v.aliases.filter((a) => typeof a === "string") : [],
          summary: typeof v.summary === "string" ? v.summary : v.id,
          ...(typeof v.details === "string" ? { details: v.details } : {}),
          ...(typeof v.published === "string" ? { published: v.published } : {}),
          ...(typeof v.modified === "string" ? { modified: v.modified } : {}),
          ...(typeof v.database_specific?.severity === "string"
            ? { severityLabel: v.database_specific.severity }
            : {}),
          source: this.id,
          retrievedAt,
          affected: (v.affected ?? [])
            .map((a): AffectedPackage | undefined => {
              const name = a.package?.name;
              if (typeof name !== "string") return undefined;
              return {
                packageName: name,
                ...(typeof a.package?.ecosystem === "string"
                  ? { ecosystem: a.package.ecosystem }
                  : {}),
                ranges: (a.ranges ?? [])
                  .map((r) =>
                    typeof r.type === "string" && Array.isArray(r.events)
                      ? { type: r.type, events: r.events as AffectedPackage["ranges"][0]["events"] }
                      : undefined,
                  )
                  .filter((r): r is NonNullable<typeof r> => r !== undefined),
                versions: Array.isArray(a.versions)
                  ? a.versions.filter((x): x is string => typeof x === "string")
                  : [],
              };
            })
            .filter((a): a is AffectedPackage => a !== undefined),
        };
        return advisory;
      });
  }

  private now(): string {
    return (this.clock?.now() ?? new Date()).toISOString();
  }

  private async readCache(
    key: string,
  ): Promise<{ advisories: Advisory[]; stale: boolean } | undefined> {
    if (!this.cache) return undefined;
    const raw = await this.cache.get(key).catch(() => undefined);
    if (raw === undefined) return undefined;
    try {
      const env = JSON.parse(raw) as CacheEnvelope;
      const advisories = this.normalise(env.body);
      for (const a of advisories) {
        a.retrievedAt = env.fetchedAt;
        a.stale = true;
      }
      return { advisories, stale: true };
    } catch {
      return undefined; // corrupt cache entry treated as absent
    }
  }

  private async writeCache(key: string, body: unknown): Promise<void> {
    if (!this.cache) return;
    const envelope: CacheEnvelope = { fetchedAt: this.now(), body };
    await this.cache.set(key, JSON.stringify(envelope), this.ttl).catch(() => {});
  }
}
