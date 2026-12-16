# Scorecard vs inherited dependency risk (npm)

**Question:** Do open-source projects with good OpenSSF Scorecard scores still
inherit risk from weak or vulnerable dependencies?

**Run date:** 2026-12-16

## Method

1. **Candidate projects.** 2983 GitHub repos were collected from the npm
   registry search API (`stars:>1000`, top ~4000 packages by popularity) and
   mapped to their source repositories. For each we fetched the published
   OpenSSF Scorecard result from `api.scorecard.dev`
   (`GET /projects/github.com/{org}/{repo}`), which returns the aggregate
   score and all per-check scores. 1080 repos had a published result.
2. **Selection.** Repos were stratified by aggregate score: 10 with score
   >= 8, 10 with 5–8, 10 with < 5, restricted to repos whose *latest release
   tag* contains a `package-lock.json`, `yarn.lock`, or `pnpm-lock.yaml`.
   Each repo was pinned to `releases/latest` (tag + commit SHA recorded).
3. **Dependency extraction.** Each repo was shallow-cloned at its tag and its
   lockfile parsed into an exact dependency list (name, version, purl,
   direct/transitive vs `package.json` deps, dev vs runtime). Results are
   also emitted as CycloneDX 1.5 SBOMs in `sboms/`.
4. **Vulnerabilities.** Every unique `name@version` was queried against the
   OSV.dev batch API (`POST /v1/querybatch`, ecosystem `npm`); full advisory
   records were then fetched (`GET /v1/vulns/{id}`) for severity. Severity
   prefers GitHub's `database_specific.severity`, falling back to a computed
   CVSS v3 base score.
5. **Dependency Scorecards.** Each unique npm package name was mapped to a
   GitHub repo via the registry `repository` field (`/{name}/latest`
   manifest), then its Scorecard result was fetched from `api.scorecard.dev`.
   A dep "counts" for coverage only if it mapped to a repo *and* that repo has
   a published Scorecard result.
6. **Runtime vs dev.** `package-lock.json` carries an authoritative `dev`
   flag. For `yarn.lock`/`pnpm-lock.yaml` (which lack it), a dep is classified
   dev if its name appears in `devDependencies` (root `package.json`, plus all
   pnpm workspace `importers`) and not in prod deps. For `package-lock.json`
   the lockfile flag is used. Caveat: transitive deps of dev-only packages are
   not always identifiable, and library repos whose published runtime deps
   live outside the repo lockfile (e.g. ffetch, html5-boilerplate — 0 runtime
   deps detected) skew the runtime split.
7. **Metrics per project** (computed twice: all deps, and runtime-only):
   vulnerable deps (HIGH/CRITICAL, direct and transitive separately),
   min/median dep Scorecard, % of scored deps below 4 and below 5, coverage.
   Spearman correlations vs project score; OLS
   `vuln_deps ~ project_score + log(total_deps)`.

## Deviations from original design

- **Syft and GUAC were not used.** This Windows host's Application Control
  (WDAC) policy blocks unsigned third-party binaries — including the Syft
  release binary and locally compiled Go binaries — and Docker/WSL are not
  installed, so neither tool could run. They were replaced by **direct
  lockfile parsing** (exact pinned versions; CycloneDX SBOMs are still
  emitted) and **direct calls to the same upstream data sources** GUAC's
  certifiers use: `osv.dev` for vulnerabilities and `api.scorecard.dev` for
  Scorecard scores. The purl→source-repo mapping step that GUAC would have
  attempted was done via the npm registry `repository` field instead of
  deps.dev (deps.dev's package endpoint does not expose repo links without
  one call per version).
- **Sample limits:** 30 repos total, 10 per score band, npm ecosystem only,
  all pinned to the latest release tag as of a single snapshot date
  (2026-12-16). Candidate pool = GitHub repos behind npm packages with
  >1000 stars — popular projects, not a random sample.
- Scorecard results come from the public API, which only covers repos that
  opted in via `publish_results: true`; ~40% of candidates had results.

## Headline result

**High Scorecard scores are associated with a meaningfully smaller *share* of
weak dependencies — but absolute inherited risk remains large.**

- Share of scored deps with Scorecard < 4, by band (medians): **>=8: 40.9%**,
  5–8: 43.9%, <5: 46.8%. Kruskal-Wallis across the three bands:
  p = 0.067 (all deps), **p = 0.0024 (runtime deps only)** for below-4;
  p = 0.054 / **p = 0.012** for below-5. Spearman on runtime deps:
  ρ = -0.68 (below-4 share), +0.71 (median dep score), both p < 0.001.
- **But** "any weak dep" is trivially true at these tree sizes: 100% of
  >=8 projects have >= 1 dep scoring < 4 — do not read that as a finding.
- **40% (4/10)** of high-score projects ship >= 1 dependency with a HIGH or
  CRITICAL OSV advisory at the pinned version (same for runtime-only).
  However the OLS below shows raw vuln-dep *counts* are driven by tree size,
  not project score.
- Self/same-monorepo packages were excluded from all metrics (only ~28 dep
  rows across 30 projects were affected — e.g. ag-grid's own workspace
  packages; results are unchanged to 3 significant figures).

### Vuln-count sanity check (item 3)

The per-project "vulnerable dep" counts count **dep@version rows with >= 1
HIGH/CRITICAL advisory** — they are *not* unique packages or advisories:

| project | dep rows | unique pkg names | unique HC advisory IDs | of which dev |
|---|---|---|---|---|
| ag-grid/ag-charts | 84 | 48 | 125 | 8 |
| ag-grid/ag-grid | 62 | 41 | 105 | 2 |
| facebook/docusaurus | 62 | 50 | 139 | 2 |

(Full table: `results/vuln_sanity.csv`. Advisory IDs exceed dep rows because
one dep version can carry several HIGH/CRITICAL advisories.)

**Top vulnerable packages across all 30 projects** (by #projects affected;
`results/top_vulnerable_packages.csv`): cross-spawn (17), source-map-js (16),
brace-expansion (14), tar (14), minimatch (13), picomatch (13), zod (13) —
all common transitive build/tooling deps.

## Correlation table

Spearman rho between project Scorecard score and inherited-risk metrics
(n = 30; `rt_` = runtime deps only; partial = rank-residualized on
log dependency count; n = 27 for rt_ metrics — 3 projects have no runtime
deps detected):

| metric | rho | p | partial rho (\| log n_deps) | p |
|---|---|---|---|---|
| n vuln deps HIGH/CRIT (all) | -0.541 | 0.002 | -0.596 | 0.0005 |
| n vuln deps HIGH/CRIT (runtime) | -0.415 | 0.028 | -0.449 | 0.016 |
| % deps Scorecard < 4 (all) | -0.418 | 0.022 | -0.404 | 0.027 |
| % deps Scorecard < 4 (runtime) | **-0.685** | <0.001 | **-0.630** | 0.0004 |
| % deps Scorecard < 5 (all) | -0.420 | 0.021 | -0.387 | 0.035 |
| % deps Scorecard < 5 (runtime) | -0.578 | 0.002 | — | — |
| median dep Scorecard (all) | +0.437 | 0.016 | — | — |
| median dep Scorecard (runtime) | **+0.715** | <0.001 | — | — |
| n deps (control) | -0.233 | 0.216 | — | — |

Kruskal-Wallis across score bands (`results/kruskal.csv`):
% deps <4 — all deps H = 5.42, **p = 0.067**; runtime deps H = 12.07,
**p = 0.0024**. % deps <5 — all deps p = 0.054; runtime deps p = 0.012.
Runtime-only stats exclude the 2 projects with 0 detected runtime deps
(ffetch, html5-boilerplate) plus 1 with no scored runtime deps
(react-email-editor), n = 27–28.

### OLS regression

`vuln_deps_high_crit ~ project_score + log(total_deps)` (`results/ols_regression.csv`):

| model | term | coef | 95% CI |
|---|---|---|---|
| runtime vuln deps | project_score | -2.35 | [-6.25, 1.56] |
| runtime vuln deps | log_n_deps | +14.78 | [7.07, 22.49] |
| all vuln deps | project_score | -3.07 | [-6.93, 0.79] |
| all vuln deps | log_n_deps | +15.34 | [7.70, 22.98] |

R² ≈ 0.41–0.43. **The project_score coefficient is not significant once
dependency count is controlled** (runtime model: -2.35, 95% CI
[-6.25, 1.56]) — dep tree size, not project hygiene, drives raw vuln-dep
counts. Claims that "better projects have fewer vulnerable deps" are NOT
supported at the count level; what survives the control is the *share* of
weak deps (pct_deps_below_4/5 correlations remain significant after
residualizing on log n_deps).

### Band comparison (medians)

| band | n | median % deps <4 | median % deps <5 | median HC vuln deps | mean coverage |
|---|---|---|---|---|---|
| >=8 | 10 | 40.9% | 53.1% | 0 | 73.8% |
| 5–8 | 10 | 43.9% | 56.9% | 21.5 | 75.4% |
| <5 | 10 | 46.8% | 59.0% | 32.0 | 84.4% |

High-score projects have a **meaningfully but modestly** lower share of weak
deps (~6–7pp), and far fewer vulnerable deps at the median — but the floor is
still ~40% of deps scoring < 4.

## Coverage sensitivity (item 4)

Mean dep-level Scorecard coverage is 77.9% (min 59.9%); **8/30 projects are
below 70%**: yeojz/otplib (60%), texaryn/ajsf (65%),
fetch-kit/ffetch (68%), identity-common-ts (67%), expo/expo (70%),
slidevjs/slidev (64%), vueuse/vueuse (66%), unlayer/react-email-editor (69%).

Unscored deps split: 552 had no GitHub repo in the npm `repository` field,
8251 mapped to a repo without a published Scorecard result; **46.7% of
unscored deps are scoped (`@org/...`) names** — scoped packages skew toward
unscored (monorepo sub-packages whose repo field points nowhere useful or
whose repo isn't scored).

Excluding the 8 low-coverage projects (n = 22): the headline is unchanged —
100% of remaining >=8 projects (6/6) still have a dep < 4 and 33% (2/6) a
HIGH/CRITICAL vuln dep; the score↔weak-dep-share correlations keep their sign
(pct_below_5 ρ = -0.43, p = 0.046 on the subset vs -0.43, p = 0.018 on all).
Vuln-count correlations weaken (ρ = -0.36, p = 0.10) partly because the two
largest dep trees (ag-grid ×2) remain but mid-band coverage improves.

## Conclusion

Project Scorecard scores carry *some* signal about dependency quality — the
share of weakly-maintained deps is ~6–8pp lower in >=8 projects and the
difference is statistically significant on runtime deps (Kruskal-Wallis
p = 0.002) — but the absolute level of inherited risk stays high: roughly
2 in 5 well-scored projects still ship HIGH/CRITICAL-vulnerable deps, and
even the best projects have ~40% of their scored deps below Scorecard 4.
Raw vulnerable-dep counts are explained by tree size, not hygiene (OLS:
score n.s., log n_deps dominant). Repo-level scorecards alone are therefore
insufficient; dependency-level signals (OSV + dep Scorecard) add real
information.

## Limitations

- Scorecard is repo-level and **current** (latest published run); vulnerabilities
  are **version-level** at the pinned release tag. A dep's Scorecard score is
  also current, not as-of the project's release date.
- OSV matches mean **exposure, not exploitability** — no reachability analysis.
- **Coverage** averaged 77.9% of deps scored per project (min 59.9%); 8 of 30
  projects fell below 70% (listed above). Those projects' dep-score metrics
  are computed on a smaller scored subset — the with/without comparison above
  shows conclusions are stable, but per-project values are noisier.
- Runtime/dev split: `package-lock.json` dev flags are authoritative;
  yarn/pnpm classification is name-based and misses transitive dev deps.
  Library repos whose published runtime deps aren't in the repo lockfile
  (ffetch, html5-boilerplate — 0 runtime deps detected) are **excluded from
  all runtime-only statistics** (n = 28 for rt_ metrics). More generally, a
  **repo lockfile reflects what the repo builds/tests with, not necessarily
  what the published package depends on** — for libraries, prod deps may be
  declared only in publish-time manifests or bundled, so "runtime" here means
  "non-devDependencies in the repo", an approximation.
- Lockfile parsing covers `package-lock.json` (v1/v2/v3), `yarn.lock`
  (classic + Berry; workspace/`link:`/`patch:` entries skipped), and
  `pnpm-lock.yaml` (v5/v6+). Monorepos contribute all workspace deps.
  Dev dependencies are included in "all deps" metrics.
- "Direct" = package name appears in the repo's `package.json` dep fields;
  approximation for complex workspace layouts.
- npm `repository`-field mapping covers ~97% of dep names but dep→repo is
  per-package-name (latest manifest), not per-version; monorepo sub-packages
  inherit the parent repo's Scorecard.
- One repo (ag-grid/ag-charts) could not be checked out on Windows (a filename
  containing `:` is illegal); its lockfile and package.json were fetched via
  the GitHub raw API at the pinned tag instead.
