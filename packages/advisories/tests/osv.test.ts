import type { Cache, Component } from "@trustgraph/core";
import { describe, expect, it } from "vitest";
import { OsvProvider } from "../src/osv.js";

const CLOCK = { now: () => new Date("2026-12-16T12:00:00Z") };
const NO_SLEEP = () => Promise.resolve();

function comp(id: string, purl?: string, version?: string): Component {
  return {
    id,
    name: id,
    ...(purl !== undefined ? { purl } : {}),
    ...(version !== undefined ? { version } : {}),
    direct: false,
    sourceFiles: [],
    evidence: [],
  };
}

const VULN_RESPONSE = JSON.stringify({
  vulns: [
    {
      id: "GHSA-test-1",
      aliases: ["CVE-2021-23337"],
      summary: "Command Injection in lodash",
      published: "2021-02-15T00:00:00Z",
      database_specific: { severity: "HIGH" },
      affected: [
        {
          package: { name: "lodash", ecosystem: "npm" },
          ranges: [{ type: "SEMVER", events: [{ introduced: "0" }, { fixed: "4.17.21" }] }],
        },
      ],
    },
  ],
});

function fetchReturning(body: string, status = 200): typeof fetch {
  return async () => new Response(body, { status });
}

function provider(fetchFn: typeof fetch, extra: { cache?: Cache } = {}) {
  return new OsvProvider({ fetchFn, clock: CLOCK, sleep: NO_SLEEP, ...extra });
}

const lodash = comp("pkg:npm/lodash@4.17.20", "pkg:npm/lodash@4.17.20", "4.17.20");
const lodashFixed = comp("pkg:npm/lodash@4.17.21", "pkg:npm/lodash@4.17.21", "4.17.21");
const express = comp("pkg:npm/express@4.18.2", "pkg:npm/express@4.18.2", "4.18.2");

describe("OsvProvider", () => {
  it("matches an affected component with ecosystem-aware identity", async () => {
    const p = provider(fetchReturning(VULN_RESPONSE));
    const { matches, coverage } = await p.query([lodash]);
    expect(matches).toHaveLength(1);
    expect(matches[0]?.state).toBe("affected");
    expect(matches[0]?.advisory.sourceId).toBe("GHSA-test-1");
    expect(matches[0]?.advisory.aliases).toEqual(["CVE-2021-23337"]);
    expect(coverage).toMatchObject({ source: "osv", status: "ok", attempted: 1, checked: 1 });
  });

  it("reports a fixed version as clean-but-checked", async () => {
    const p = provider(fetchReturning(VULN_RESPONSE));
    const { matches, coverage } = await p.query([lodashFixed]);
    expect(matches).toEqual([]);
    // Key honesty property: an empty result still counts as checked.
    expect(coverage).toMatchObject({ status: "ok", attempted: 1, checked: 1 });
  });

  it("marks failed sources explicitly — never silent green", async () => {
    const p = provider(async () => Promise.reject(new TypeError("network down")));
    const { matches, coverage } = await p.query([lodash, express]);
    expect(matches).toEqual([]);
    expect(coverage.status).toBe("failed");
    expect(coverage.checked).toBe(0);
    expect(coverage.error).toBeDefined();
  });

  it("retries 429s then succeeds", async () => {
    let calls = 0;
    const fetchFn: typeof fetch = async () => {
      calls++;
      if (calls === 1) return new Response("rate limited", { status: 429 });
      return new Response(VULN_RESPONSE, { status: 200 });
    };
    const { coverage } = await provider(fetchFn).query([lodash]);
    expect(calls).toBe(2);
    expect(coverage.status).toBe("ok");
  });

  it("marks partially-failed batches as partial coverage", async () => {
    let calls = 0;
    const fetchFn: typeof fetch = async () => {
      calls++;
      return calls === 1
        ? new Response(VULN_RESPONSE, { status: 200 })
        : Promise.reject(new TypeError("boom"));
    };
    const { coverage } = await provider(fetchFn).query([lodash, express]);
    expect(coverage.status).toBe("partial");
    expect(coverage).toMatchObject({ attempted: 2, checked: 1 });
  });

  it("rejects non-JSON responses as failures", async () => {
    const p = provider(fetchReturning("<html>not json</html>"));
    const { coverage } = await p.query([lodash]);
    expect(coverage.status).toBe("failed");
  });

  it("skips components without purl+version and reports the gap", async () => {
    const noVersion = comp("pkg:npm/mystery", "pkg:npm/mystery");
    const { matches, coverage, diagnostics } = await provider(fetchReturning(VULN_RESPONSE)).query([
      lodash,
      noVersion,
    ]);
    expect(matches).toHaveLength(1);
    expect(coverage.attempted).toBe(1);
    expect(diagnostics.some((d) => d.code === "TG-ADV-001")).toBe(true);
  });

  it("serves stale cache entries flagged, with advisory-level staleness", async () => {
    const cache = new Map<string, string>();
    const c: Cache = {
      get: async (k) => cache.get(k),
      set: async (k, v) => void cache.set(k, v),
    };
    const p = provider(fetchReturning(VULN_RESPONSE), { cache: c });
    await p.query([lodash]);
    const second = await p.query([lodash]);
    expect(second.matches[0]?.advisory.stale).toBe(true);
    expect(second.diagnostics.some((d) => d.code === "TG-ADV-004")).toBe(true);
  });

  it("never matches by name alone — purl identity required", async () => {
    const nameOnly = comp("pkg:npm/lodash@4.17.20", undefined, "4.17.20");
    const { coverage, diagnostics } = await provider(fetchReturning(VULN_RESPONSE)).query([
      nameOnly,
    ]);
    expect(coverage.attempted).toBe(0);
    expect(diagnostics.some((d) => d.code === "TG-ADV-001")).toBe(true);
  });
});
