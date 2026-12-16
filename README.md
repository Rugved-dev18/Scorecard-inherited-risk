# Do Well-Scored Open-Source Projects Still Inherit Risk From Their Dependencies?

A small pilot study on 30 npm projects, using OpenSSF Scorecard and OSV data.

## The question

OpenSSF Scorecard gives an open-source project a security score from 0 to 10.
A high score means the project follows good practices: code review, pinned
dependencies, a security policy, and so on.

But a project is only as safe as the code it depends on. So I wanted to check:

**If a project has a good Scorecard score, are its dependencies also in good shape?**

## What I did

1. **Picked 30 projects.** I started from about 3,000 GitHub repos behind popular
   npm packages. About 1,000 of them had a published Scorecard result. From
   those I chose 10 with a score of 8 or higher, 10 with a score between 5 and 8,
   and 10 below 5. Each one was pinned to its latest release tag.
2. **Read their dependencies.** I parsed each project's lockfile
   (`package-lock.json`, `yarn.lock` or `pnpm-lock.yaml`) to get the exact
   versions in use. I also saved them as CycloneDX SBOMs in `sboms/`.
3. **Checked for known vulnerabilities.** Every `name@version` was looked up in
   OSV.dev. I counted only HIGH and CRITICAL advisories.
4. **Scored the dependencies.** Each dependency was mapped to its GitHub repo
   through the npm registry, and its Scorecard result was fetched from
   api.scorecard.dev.
5. **Compared the groups.** I looked at the share of dependencies with a low
   Scorecard score (below 4 or below 5), the number of vulnerable dependencies,
   and how both relate to the project's own score.

I also split the results into **all dependencies** and **runtime-only
dependencies**, because dev tools are lower risk than code that ships.

## What I found

**1. Higher-scored projects have a somewhat lower share of weak dependencies.**

| Project score band | Median % of deps with Scorecard below 4 | Median % below 5 |
|---|---|---|
| 8 or higher | 40.9% | 53.1% |
| 5 to 8 | 43.9% | 56.9% |
| below 5 | 46.8% | 59.0% |

The gap is about 6 percentage points. On runtime dependencies it is
statistically visible (Kruskal-Wallis p = 0.002 for below 4). On all
dependencies it is borderline (p = 0.067).

**2. Even the best projects still have plenty of weak dependencies.**
Roughly 4 in 10 scored dependencies of the top group had a Scorecard below 4.
Also, 4 of the 10 top-scored projects had at least one dependency with a HIGH or
CRITICAL advisory at the pinned version.

**3. The raw number of vulnerable dependencies mostly tracks tree size.**
When I controlled for how many dependencies a project has, the project's own
score was no longer a significant predictor of the vulnerable-dependency count
(OLS, 95% CI includes zero). Big dependency trees have more vulnerabilities,
whatever the project's hygiene looks like.

**A note on "100% of top projects have at least one weak dependency":** this is
true, but not interesting. With hundreds of dependencies, some will always score
low. I don't treat it as a finding.

## So what does it mean?

A good Scorecard score says something about a project's own practices, and it
has some link to the quality of its dependencies. It does **not** mean the
project is free of inherited risk. If you care about supply-chain security, look
at dependency-level signals too, such as OSV advisories and the Scorecard of the
packages you pull in.

## What I did differently from the original plan

The plan was to use **Syft** (SBOMs) and **GUAC** (graph + certifiers). On my
machine, Windows Application Control blocked unsigned binaries, and Docker/WSL
weren't available. So I:

- parsed the lockfiles directly instead of running Syft, and
- called OSV.dev and api.scorecard.dev directly instead of going through GUAC.

These are the same upstream data sources GUAC's certifiers use, but the pipeline
is not a Syft + GUAC run. Rerunning it with the real tools is a next step.

## Limitations (please read before quoting any number)

- **Small pilot.** 30 repos, 10 per band, npm only, one snapshot date
  (2026-12-16). These are popular projects, not a random sample. Treat the
  results as a trend, not a proven effect.
- **p-values are uncorrected.** I ran several tests, so this is exploratory.
- **Scorecard is repo-level and current**, while vulnerabilities are checked at
  the pinned version. A dependency's score today may not match what it was when
  that version was released.
- **Exposure is not exploitability.** An OSV match doesn't mean the vulnerable
  code is reachable.
- **Not every dependency could be scored.** On average about 78% of dependencies
  per project got a Scorecard result, and 8 projects were below 70%. Unscored
  dependencies are not random (many are scoped `@org/` packages), and the
  weak-dependency share is calculated only on the scored ones. Coverage also
  differed by band (about 74% for the top band vs 84% for the bottom), which
  could affect the comparison.
- **Lockfile is not the published package.** A repo's lockfile shows what the
  repo builds and tests with, not necessarily what users of the package inherit.
  Two library repos showed no runtime dependencies at all and, along with one
  more that had no scored runtime deps, were left out of the runtime-only
  statistics.
- **Runtime vs dev split is approximate for yarn and pnpm** projects, since
  those lockfiles don't carry a dev flag.
- **Direct vs transitive** is based on names in `package.json`, which is an
  approximation for monorepos.

## Repo contents

| Path | What's inside |
|---|---|
| `scripts/` | The pipeline scripts |
| `run_all.sh` | Runs everything end to end |
| `sboms/` | CycloneDX SBOMs and parsed dependency lists |
| `data/` | Cached API responses |
| `results/` | CSVs (projects, deps, vulnerabilities, Scorecards, correlations, Kruskal-Wallis, OLS) and plots |

## How to run it

```bash
pip install -r requirements.txt
export GITHUB_TOKEN=<your token>   # avoids rate limits
bash run_all.sh
```

## About how this was built

The pipeline was written with AI-assisted coding (Devin), and I reviewed and
checked the outputs. All numbers in this README come from the files in
`results/`.
