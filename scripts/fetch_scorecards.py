"""Fetch OpenSSF Scorecard results (aggregate + per-check) for candidate repos
from https://api.scorecard.dev. Caches each response to data/scorecard/."""
import json, os, sys, time, urllib.request, urllib.error

UA = {'User-Agent': 'scorecard-research/1.0'}

def get(url, retries=3):
    req = urllib.request.Request(url, headers=UA)
    for i in range(retries):
        try:
            with urllib.request.urlopen(req, timeout=30) as r:
                return r.status, json.load(r)
        except urllib.error.HTTPError as e:
            if e.code == 404:
                return 404, None
            if i == retries - 1:
                return e.code, None
            time.sleep(2 * (i + 1))
        except Exception:
            if i == retries - 1:
                return -1, None
            time.sleep(2 * (i + 1))

def main():
    cands = json.load(open('data/candidates_raw.json'))
    os.makedirs('data/scorecard', exist_ok=True)
    sleep = float(sys.argv[1]) if len(sys.argv) > 1 else 0.05
    results = []
    for i, c in enumerate(cands):
        repo = c['repo']
        cache = f'data/scorecard/{repo.replace("/", "__")}.json'
        if os.path.exists(cache):
            d = json.load(open(cache))
        else:
            code, d = get(f'https://api.scorecard.dev/projects/github.com/{repo}')
            if d:
                json.dump(d, open(cache, 'w'))
            time.sleep(sleep)
        results.append({'repo': repo, 'pkgs': c['pkgs'],
                        'scorecard': d, 'http': None if d else code})
        if (i + 1) % 100 == 0:
            n = sum(1 for r in results if r['scorecard'])
            print(f'{i+1}/{len(cands)} fetched, {n} scored', flush=True)
    json.dump(results, open('data/scorecard_results.json', 'w'))
    scored = [r for r in results if r['scorecard']]
    print('total', len(results), 'scored', len(scored))
    import collections
    b = collections.Counter()
    for r in scored:
        s = r['scorecard']['score']
        b['>=8' if s >= 8 else '5-8' if s >= 5 else '<5'] += 1
    print(dict(b))

if __name__ == '__main__':
    main()
