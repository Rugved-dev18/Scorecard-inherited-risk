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
   direct/transitive vs `package.json` deps). Results are also emitted as
   CycloneDX 1.5 SBOMs in `sboms/`.
4. **Vulnerabilities.** Every unique `name@version` was queried against the
   OSV.dev batch API (`POST /v1/querybatch`, ecosystem `npm`). Severity is
   derived from the CVSS v3 base score (CRITICAL >= 9.0, HIGH >= 7.0).
5. **Dependency Scorecards.** Each unique npm package name was mapped to a
   GitHub repo via the registry `repository` field (`/{name}/latest`
   manifest), then its Scorecard result was fetched from `api.scorecard.dev`.
   A dep "counts" for coverage only if it mapped to a repo *and* that repo has
   a published Scorecard result.
6. **Metrics per project:** vulnerable deps (HIGH/CRITICAL, direct and
   transitive separately), min/median dep Scorecard, % of scored deps below 5,
   coverage. Spearman correlations vs project score; headline = share of
   score >= 8 projects with >= 1 HIGH/CRITICAL vulnerable dep or a dep scoring
   < 4.

## Method substitutions (important)

- **Syft was not used.** This Windows host's Application Control (WDAC)
  policy blocks unsigned third-party binaries (Syft, Go toolchain output),
  and Docker/WSL are unavailable, so Syft and GUAC could not run. Instead,
  lockfiles were parsed directly — for npm this is *more* precise than a
  source scan (exact pinned versions). CycloneDX SBOMs are still produced.
- **GUAC was not used.** GUAC's OSV and Scorecard certifiers query the same
  upstream data sources used here directly (osv.dev, api.scorecard.dev), so
  the vuln/score data are equivalent; only the graph-traversal layer was
  skipped.

## Headline result

**100% of high-Scorecard projects (10/10 with aggregate >= 8) inherit
dependency risk**: every one has at least one dependency with a Scorecard
score < 4. On the vulnerability axis specifically, **40% (4/10)** have at
least one dependency with a HIGH or CRITICAL OSV advisory at the pinned
version — e.g. ag-grid/ag-grid (62 such deps), ag-grid/ag-charts (84),
facebook/docusaurus (62, score 7.5), yeojz/otplib (4). Across all 30 projects,
24/30 (80%) have >= 1 HIGH/CRITICAL vulnerable dependency, almost all of them
transitive.

## Correlation table

Spearman rho between project Scorecard score and inherited-risk metrics
(n = 30; partial = rank-residualized on log dependency count):

| metric | rho | p | partial rho (\| log n_deps) | p |
|---|---|---|---|---|
| n vuln deps HIGH/CRIT | -0.541 | 0.002 | -0.594 | 0.0005 |
| n vuln deps HIGH/CRIT (direct) | -0.308 | 0.098 | — | — |
| n vuln deps HIGH/CRIT (transitive) | -0.545 | 0.002 | — | — |
| min dep Scorecard | +0.321 | 0.084 | — | — |
| median dep Scorecard | +0.438 | 0.016 | +0.394 | 0.031 |
| % deps with Scorecard < 5 | -0.428 | 0.018 | -0.395 | 0.031 |
| n deps (control) | -0.233 | 0.216 | — | — |

## Conclusion

Good project hygiene does not insulate a repo from its dependency tree.
Scorecard scores correlate *negatively* with the number of HIGH/CRITICAL
vulnerable dependencies (rho = -0.54, strengthening to -0.59 after
controlling for dependency count) — better-scored projects do carry somewhat
fewer vulnerable deps — yet **every** project scoring >= 8 still depends on
at least one very weakly-maintained package (Scorecard < 4), and 40% ship at
least one HIGH/CRITICAL advisory, overwhelmingly via transitive deps that
project-level checks cannot see. Inherited risk is real, common, and mostly
invisible to repo-level scorecards; it argues for dependency-level scoring
(SCORECARD-for-deps / deps.dev / OSV) as a complement, not a substitute.

## Limitations

- Scorecard is repo-level and **current** (latest published run); vulnerabilities
  are **version-level** at the pinned release tag. A dep's Scorecard score is
  also current, not as-of the project's release date.
- OSV matches mean **exposure, not exploitability** — no reachability analysis.
- **Coverage** averaged 77.9% of deps scored per project (min 59.9%); 8 of 30
  projects fell below 70% coverage (yeojz/otplib 60%, texaryn/ajsf 65%,
  ffetch 68%, identity-common-ts 67%, slidev 64%, react-email-editor 69%,
  expo 70%, vueuse 66% — see `results/projects.csv`). Results for those
  projects are based on a smaller scored subset and should be read with that
  in mind. Deps whose npm `repository` field is missing/non-GitHub, or whose
  repo has no published Scorecard result, are unscored.
- Lockfile parsing gives exact pins for `package-lock.json` (v2/v3/v1),
  `yarn.lock` (classic and Berry — Berry workspace/`link:`/`patch:` entries are
  skipped), and `pnpm-lock.yaml` (v5/v6+). Monorepos contribute all workspace
  deps. Dev dependencies are included (they still ship to CI/dev machines).
- "Direct" = package name appears in the repo's `package.json`
  dependencies/dev/peer/optional fields; transitive = everything else. This is
  an approximation for complex workspace layouts.
- npm aliases (`foo@npm:bar`) are resolved to the real package where detectable;
  exotic alias forms may be mislabeled.
- The candidate pool is npm packages with >1000 GitHub stars — popular, but not
  a random sample of all npm projects.
- One repo (ag-grid/ag-charts) could not be checked out on Windows (a filename
  containing `:` is illegal); its lockfile and package.json were fetched via
  the GitHub raw API at the pinned tag instead.
