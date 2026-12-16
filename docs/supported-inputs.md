# Supported input formats

Last updated: Phase 1. Support claims here are backed by fixtures in
`packages/parsers/tests/fixtures/` — nothing is listed until it is
implemented and tested.

## Package ecosystems: npm

| File | Status | Notes |
| ---- | ------ | ----- |
| `package.json` | Supported | `dependencies`, `devDependencies`, `optionalDependencies` → direct components + scoped edges. Declared ranges recorded as evidence, never treated as versions. `peerDependencies` parsed in manifest only (not yet modelled on edges). |
| `package-lock.json` v3 | Supported | Flat `packages` map; npm node_modules lookup order (nested → ancestors → hoisted); `dev`/`optional` → edge scope; unresolved refs → `TG-PARSE-004`. |
| `package-lock.json` v2 | Supported | Same `packages` map shape as v3. |
| `package-lock.json` v1 | Unsupported | Nested `dependencies` tree; produces `TG-PARSE-002` diagnostic — never misparsed. |
| `pnpm-lock.yaml` | Deferred | Detected, reported as `TG-INVENTORY-001`; adapter planned. |
| `yarn.lock` | Deferred | Spec allows deferral until parser behaviour is reliably testable. |

## Limits and guarantees

- File-size limit: 10 MiB per input (configurable via `NodeFileReader`).
- Reads confined to the project root; symlinks escaping it rejected.
- No package scripts are executed; `node_modules` is never read.
- Input digests: SHA-256 recorded per parsed file
  (`Inventory.inputDigests`).
- Declared-but-unresolved packages stay versionless and produce
  `TG-INVENTORY-002`.

## SBOM formats

| Format | Status |
| ------ | ------ |
| CycloneDX JSON 1.5/1.6 | Planned (phase 3) |
| SPDX JSON 2.3 | Planned (phase 3) |

## Provenance formats

| Format | Status |
| ------ | ------ |
| in-toto Statement / SLSA Provenance v1 (DSSE) | Planned (phase 5) |
