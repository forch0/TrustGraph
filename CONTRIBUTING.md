# Contributing

Thanks for your interest. This project values correctness and honesty
over feature count — please read [`AGENTS.md`](AGENTS.md) first; it
documents the invariants contributors (human and AI) must hold:

- **Unknown stays unknown.** Missing/failed/stale evidence is explicit,
  never coerced to "safe".
- **Determinism.** Same inputs → byte-identical reports.
- **Bounded input.** Size/depth/count limits everywhere.
- **Evidence discipline.** Every claim carries source + timestamp +
  confidence.
- **Local-first.** No network unless a source is explicitly configured.

## Setup

```bash
pnpm install     # Node >= 20, pnpm 9
pnpm run check   # lint + typecheck + tests — must pass before commit
pnpm run build
```

## Conventions

- Strict TypeScript (`exactOptionalPropertyTypes`, NodeNext `.js`
  import specifiers).
- Commits: concise, focused on the why; no tool attribution trailers.
- New capabilities need tests *and* a documentation update where they
  change documented behaviour.
- Public API changes bump the report `schemaVersion` or a major
  version; record the reasoning in `docs/decisions/` as an ADR.
