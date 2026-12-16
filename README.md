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

**Yes — high Scorecard scores do not eliminate inherited dependency risk.**

- Among the 10 projects with Scorecard >= 8: **100%** have at least one
  dependency scoring < 4 on Scorecard, and the *share* of weak deps is
  meaningfully lower than in weak projects (median 40.9% of scored deps < 4
  vs 46.8% in the <5 band; 53.1% vs 59.0% below 5) — but far from zero.
- **40% (4/10)** of high-score projects ship at least one dependency with a
  HIGH or CRITICAL OSV advisory at the pinned version — same 40% when
  restricted to runtime deps only. Standouts: ag-grid/ag-charts (84
  vulnerable dep rows), ag-grid/ag-grid (62), facebook/docusaurus (62).
- Across all 30 projects, 80% have >= 1 HIGH/CRITICAL vulnerable dep,
  almost all transitive.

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
| n vuln deps HIGH/CRIT (all) | -0.541 | 0.002 | -0.594 | 0.0005 |
| n vuln deps HIGH/CRIT (runtime) | -0.445 | 0.014 | -0.410 | 0.024 |
| % deps Scorecard < 4 (all) | -0.424 | 0.019 | -0.412 | 0.024 |
| % deps Scorecard < 4 (runtime) | **-0.685** | <0.001 | **-0.630** | 0.0004 |
| % deps Scorecard < 5 (all) | -0.428 | 0.018 | -0.395 | 0.031 |
| % deps Scorecard < 5 (runtime) | -0.578 | 0.002 | — | — |
| median dep Scorecard (all) | +0.438 | 0.016 | — | — |
| median dep Scorecard (runtime) | **+0.717** | <0.001 | — | — |
| n deps (control) | -0.233 | 0.216 | — | — |

### OLS regression

`vuln_deps_high_crit ~ project_score + log(total_deps)` (`results/ols_regression.csv`):

| model | term | coef | 95% CI |
|---|---|---|---|
| runtime vuln deps | project_score | -2.37 | [-6.06, 1.33] |
| runtime vuln deps | log_n_deps | +15.07 | [7.76, 22.38] |
| all vuln deps | project_score | -3.10 | [-6.97, 0.78] |
| all vuln deps | log_n_deps | +15.42 | [7.76, 23.07] |

R² ≈ 0.43. **The project_score coefficient is not significant once dependency
count is controlled** — dep tree size, not project hygiene, drives the raw
vuln-dep counts. The *share* of weak deps (pct_below_4/5), however, does
correlate with score even after this control.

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

Good project hygiene does not insulate a repo from its dependency tree.
Scorecard scores correlate *negatively* with inherited risk — strongly for
the *share* of weak/vulnerable deps (runtime ρ up to -0.68), weakly-to-
insignificantly for raw counts once tree size is controlled. Yet **every**
project scoring >= 8 still depends on packages scoring < 4, and 40% ship
HIGH/CRITICAL advisories, almost entirely via transitive deps invisible to
repo-level checks. The risk is real and common; it argues for
dependency-level scoring (OSV + per-repo Scorecard, as done here) as a
complement to project scorecards.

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
  (ffetch, html5-boilerplate) report ~0 runtime deps.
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
