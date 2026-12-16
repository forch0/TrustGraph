# Demo: TrustGraph on a tiny app

`demo-shop` depends on `web-framework`, which pulls in
`template-engine`, which pulls in `deep-util` — a classic transitive
dependency problem.

## Try it

From the repository root (after `pnpm install && pnpm run build`):

```bash
cd examples/demo-app
node ../../packages/cli/dist/cli.js analyze
node ../../packages/cli/dist/cli.js explain deep-util
node ../../packages/cli/dist/cli.js graph paths deep-util
node ../../packages/cli/dist/cli.js analyze --format json > report.json
node ../../packages/cli/dist/cli.js diff --baseline trustgraph-baseline.json
```

## What to look for

- `explain deep-util` shows the evidence (lockfile, `reported`
  confidence) and which direct dependency is responsible —
  `web-framework`, not `deep-util` itself. Transitive packages can't
  be bumped directly; the remediation action names the direct lever.
- `diff --baseline trustgraph-baseline.json` compares against the
  committed baseline — the CI story in miniature.
- Add `--source osv` to enrich with real OSV.dev advisories (requires
  network). Without it, coverage is reported honestly as `disabled`.

## Regenerating the baseline

```bash
node ../../packages/cli/dist/cli.js analyze --offline --format json \
  > trustgraph-baseline.json
```
