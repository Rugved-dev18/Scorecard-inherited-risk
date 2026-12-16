#!/usr/bin/env bash
# End-to-end pipeline: Scorecard -> lockfile dep extraction -> OSV -> dep Scorecard -> metrics.
# NOTE: Syft/GUAC could not run on this Windows host (WDAC application-control
# policy blocks unsigned binaries; no Docker/WSL). Lockfile parsing replaces
# Syft SBOMs (more precise for npm), and direct OSV/Scorecard APIs replace
# GUAC certifiers. See README "Method substitutions".
set -euo pipefail
cd "$(dirname "$0")"

echo "== 1/6 candidates =="
python scripts/fetch_candidates.py "${PAGES:-8}" ">1000" "${START_PAGE:-0}"

echo "== 2/6 project scorecards =="
python scripts/fetch_scorecards.py 0.05

echo "== 3/6 select repos =="
python scripts/select_repos.py "${LO_CAP:-250}"
# pick 10 per band (hi may be <10; selection script reports eligible counts)
python - <<'PY'
import json
out = json.load(open('data/repo_candidates.json'))
sel = []
for b in ('hi','mid','lo'):
    ok = [x for x in out if x['band']==b and x['tag'] and x['lockfile']]
    ok.sort(key=lambda x: -(x['stars'] or 0))
    sel += ok[:10]
json.dump(sel, open('data/selected_repos.json','w'), indent=1)
print('selected', len(sel))
PY

echo "== 4/6 clone + parse deps/SBOMs =="
python scripts/clone_and_parse.py "$(date -u +%F)"

echo "== 5a/6 OSV vulns =="
python scripts/fetch_osv.py

echo "== 5b/6 dep -> repo -> scorecard =="
python scripts/map_dep_repos.py

echo "== 6/6 analysis =="
python scripts/analyze.py

echo "Done. Results in results/"
