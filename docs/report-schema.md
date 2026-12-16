# Report schema (version 1)

`trustgraph analyze --format json` emits a canonical `AnalysisReport`.
Canonical means: keys in a defined order, collections sorted by stable
ids — identical inputs produce byte-identical output (modulo
timestamps), which is enforced in CI.

## Top level

| Field | Type | Notes |
| --- | --- | --- |
| `schemaVersion` | `1` | Bumps on breaking changes only. |
| `meta` | object | Tool/ruleset versions, timestamps, input digests. |
| `components` | `Component[]` | Sorted by `id`. Includes the root project and workspace importers. |
| `edges` | `DependencyEdge[]` | Sorted by `(from, to, relationship)`. |
| `findings` | `Finding[]` | Sorted by `id`. |
| `coverage` | `SourceCoverage[]` | Per intelligence source. A failed source appears here — it never vanishes. |
| `policyResults` | `PolicyResult[]` | Sorted by `policyId`. |
| `evidence` | `EvidenceReference[]` | All evidence referenced by findings and components, sorted by `id`. |
| `diagnostics` | `Diagnostic[]` | Sorted by `(code, message)`. |

## `meta`

| Field | Type | Notes |
| --- | --- | --- |
| `toolVersion` | string | CLI/SDK version. |
| `rulesetVersion` | string | Policy ruleset id (e.g. `2026-12`). |
| `analyzedAt` | ISO-8601 | Injection-friendly — use `Clock` in SDK. |
| `inputDigests` | `Record<path, sha256>` | Only for files actually consumed. |
| `configDigest` | string? | Digest of resolved config, when present. |
| `sourceRetrievedAt` | `Record<source, ISO-8601>`? | When external data was fetched. |

## `Component`

| Field | Type | Notes |
| --- | --- | --- |
| `id` | string | purl when known (`pkg:npm/scope/name@ver`); `trustgraph:root` / `trustgraph:workspace:<path>` for projects. |
| `purl` | string? | Package URL per purl-spec. |
| `name` / `version` | string | Version may be absent (declared but unresolved). |
| `ecosystem` | string? | e.g. `npm`. |
| `packageType` | string? | `library` or `project`. |
| `direct` | boolean | Declared by the root project (workspace importer deps are not direct). |
| `sourceFiles` | string[] | Which inputs contributed this component. |
| `evidence` | `EvidenceReference[]` | Inline evidence for the component itself. |

## `DependencyEdge`

`{ from, to, relationship, scope?, sourceFile }`

- `relationship`: `depends-on` | `provides` | `contains`
- `scope`: `runtime` | `development` | `optional` | `unknown`

## `Finding`

| Field | Type | Notes |
| --- | --- | --- |
| `id` | string | `finding-<source>-<advisoryId>-<componentId>` or `policy-<id>-…` |
| `severity` | enum | `critical` `high` `medium` `low` `info` |
| `status` | enum | `confirmed` `potential` `unknown` `suppressed` — severity and status are independent. |
| `componentIds` | string[] | Affected components. |
| `evidenceIds` | string[] | Into the top-level `evidence` list. |
| `actions` | `RemediationAction[]`? | The fix lever — see below. |

## `RemediationAction`

| Field | Type | Notes |
| --- | --- | --- |
| `kind` | enum | `upgrade-direct-dependency` `remove-dependency` `accept-risk` |
| `componentId` | string | **The direct dependency to change** — never the vulnerable transitive itself. |
| `targetVersion` | string? | Minimal fixed version known from the advisory. |
| `rationale` | string | Human-readable why. |

## `SourceCoverage`

| Field | Type | Notes |
| --- | --- | --- |
| `source` | string | e.g. `osv`. |
| `status` | enum | `ok` `partial` `failed` `stale` `disabled` |
| `attempted` / `checked` | number | `checked < attempted` ⇒ partial. |
| `checkedAt` | ISO-8601? | |
| `error` | string? | Bounded error message on failure. |

## `PolicyResult`

`{ policyId, status: "pass"|"fail"|"indeterminate", message, findingIds }`

`indeterminate` is a first-class outcome — missing or degraded evidence
produces it, and it never reads as a pass.

## `EvidenceReference`

`{ id, kind, source, observedAt, digest?, confidence, details? }`

- `kind`: `manifest` `lockfile` `sbom` `advisory` `provenance`
  `registry-metadata` `policy`
- `confidence`: `verified` `reported` `derived` `unknown`

## `Diagnostic`

`{ code, severity: "error"|"warning"|"info", message, sourceFile?, details? }`

Diagnostic codes are namespaced: `TG-PARSE-*`, `TG-SBOM-*`,
`TG-PNPM-*`, `TG-GRAPH-*`, `TG-ADV-*`, `TG-INVENTORY-*`, `TG-READ-*`.
