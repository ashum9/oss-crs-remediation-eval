# Live Audit of `ossf/oss-crs/registry/` & MIT LL `#648` Coordinator Readiness

**Audited against:** `ossf/oss-crs` `registry/*.yaml` at HEAD `39592dc` *(note: `main` baseline `39592dc`; open PRs `#626`, `#696`, `#698` address selected registry issues separately).* 

| Metric | Exact Count | Implication for OSS-CRS & `#648` |
| :--- | :---: | :--- |
| Total `registry/*.yaml` files | **`46`** | `44` remote modules across `36` unique repos + `2` local test fixtures (`builder-sidecar-full`/`lite`, also flagged in PR `#626`). |
| Duplicate module `name` values | **`1`** | `crs-libfuzzer` in ['crs-libfuzzer.yaml', 'test-local.yaml'] |
| Commit-SHA pinned remote refs (`40`-hex) | **`0 / 44` (`0.0%`)** | **`30`** track mutable `main`; remaining `14` track mutable feature branches -> benchmark drift across reruns. |
| `#648` new coordinator module types | **`0 / 46`** | Zero `patch-validation`, `patch-selection`, `finding-validation`, or `auditing-triage` modules exist on `main` yet. |
| `#648` typed record contract (`submits`/`records`) | **`0 / 46`** | Confirms `@vjercolani`'s `#648` observation: zero registry modules declare typed record contracts on `main`. |
| Built-in MCP servers (`registry/mcp/`) | **`0`** (`dir exists=False`) | Full `MCPRegistry` exists in `oss_crs/src/config/mcp.py`, yet zero built-in verification MCP servers ship on `main`. |

## Breakdown by Upstream CRS Type

| Upstream `type` | Registry YAML Count |
| :--- | :---: |
| `bug-finding` | `27` |
| `bug-fixing` | `10` |
| `bug-finding-triage` | `3` |
| `harness-gen` | `3` |
| `auditing` | `1` |
| `bug-fixing-ensemble` | `1` |
| `seed-filter` | `1` |
