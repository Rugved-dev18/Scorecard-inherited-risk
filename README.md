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

<!-- RESULTS -->

## Correlation table

<!-- RESULTS -->

## Conclusion

<!-- RESULTS -->

## Limitations

- Scorecard is repo-level and **current** (latest published run); vulnerabilities
  are **version-level** at the pinned release tag. A dep's Scorecard score is
  also current, not as-of the project's release date.
- OSV matches mean **exposure, not exploitability** — no reachability analysis.
- **Coverage** is reported per project; if mean coverage < 70% this is stated
  clearly. Deps whose npm `repository` field is missing/non-GitHub, or whose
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
