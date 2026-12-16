# Parser test fixtures

| Fixture | Purpose |
| ------- | ------- |
| `npm-basic/` | Manifest + lockfile v3 covering runtime/dev/optional scopes and a transitive dep. |
| `npm-nested/` | Version conflict: `b` needs `c@2` nested under `node_modules/b` while `a` uses hoisted `c@1.5` — exercises npm lookup order. |
| `npm-with-pnpm/` | `pnpm-lock.yaml` with no adapter yet → `TG-INVENTORY-001` diagnostic. |
| `npm-malformed/` | **Intentionally truncated JSON** → `TG-PARSE-001`. Editors will flag this file as invalid; that is the point — do not "fix" it. |
