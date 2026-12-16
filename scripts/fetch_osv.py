"""Query OSV.dev batch API for all unique (name, version) npm deps.
Writes data/osv_vulns.json: {dep_key: [vuln,...]} and data/dep_vulns.csv."""
import json, os, sys, time, urllib.request

OSV = 'https://api.osv.dev/v1/querybatch'
CACHE = 'data/osv_cache'

def post(payload, retries=4):
    body = json.dumps(payload).encode()
    for i in range(retries):
        try:
            req = urllib.request.Request(OSV, data=body,
                headers={'Content-Type': 'application/json',
                         'User-Agent': 'scorecard-research/1.0'})
            with urllib.request.urlopen(req, timeout=120) as r:
                return json.load(r)
        except Exception as e:
            if i == retries - 1:
                print('osv fail', e)
                return None
            time.sleep(3 * (i + 1))

def cvss_severity(score_str):
    try:
        s = float(score_str)
    except Exception:
        return None
    if s >= 9.0: return 'CRITICAL'
    if s >= 7.0: return 'HIGH'
    if s >= 4.0: return 'MEDIUM'
    if s > 0: return 'LOW'
    return 'NONE'

def vuln_rows(v):
    """Extract (osv_id, severity, cvss) from an OSV vuln object."""
    vid = v.get('id')
    sev = None; cvss = None
    for s in v.get('severity') or []:
        if s.get('type') == 'CVSS_V3' and s.get('score'):
            cvss = s['score']
            sev = cvss_severity(cvss)
            break
    if sev is None:
        sev = (v.get('database_specific') or {}).get('severity')
        sev = sev.upper() if sev else 'UNKNOWN'
    aliases = v.get('aliases') or []
    return {'osv_id': vid, 'severity': sev, 'cvss': cvss,
            'aliases': ';'.join(aliases)}

def main():
    os.makedirs(CACHE, exist_ok=True)
    projects = json.load(open('data/project_deps.json'))
    # unique deps
    uniq = {}
    for p in projects:
        fn = f"sboms/{p['repo'].replace('/', '__')}.deps.json"
        if not os.path.exists(fn):
            continue
        for d in json.load(open(fn))['deps']:
            uniq[(d['name'], d['version'])] = d['purl']
    print('unique deps:', len(uniq))
    items = sorted(uniq.items())
    results = {}
    B = 400
    for i in range(0, len(items), B):
        chunk = items[i:i+B]
        queries = [{'package': {'name': n, 'ecosystem': 'npm'},
                    'version': v} for (n, v), _ in chunk]
        resp = post({'queries': queries})
        if resp is None:
            print('chunk', i, 'failed; skipping')
            continue
        for (n, v), purl, res in zip(chunk, [u for _, u in chunk], resp['results']):
            vulns = [vuln_rows(x) for x in (res.get('vulns') or [])]
            results[f'{n}@{v}'] = {'purl': purl, 'vulns': vulns}
        print(i + len(chunk), '/', len(items), flush=True)
        time.sleep(0.3)
    json.dump(results, open('data/osv_vulns.json', 'w'))
    # flat csv
    import csv
    with open('data/dep_vulns.csv', 'w', newline='') as f:
        w = csv.writer(f)
        w.writerow(['dep', 'purl', 'osv_id', 'severity', 'cvss', 'aliases'])
        for dep, r in results.items():
            for v in r['vulns']:
                w.writerow([dep, r['purl'], v['osv_id'], v['severity'],
                            v['cvss'], v['aliases']])
    print('deps with vulns:', sum(1 for r in results.values() if r['vulns']))

if __name__ == '__main__':
    main()
