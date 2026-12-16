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

GH_SEV = {'CRITICAL': 'CRITICAL', 'HIGH': 'HIGH',
          'MODERATE': 'MEDIUM', 'MEDIUM': 'MEDIUM',
          'LOW': 'LOW'}

def cvss3_base(vector):
    """Compute CVSS v3.x base score from a vector string."""
    if not vector or not vector.startswith('CVSS:3'):
        return None
    metrics = dict(kv.split(':') for kv in vector.split('/', 1)[1].split('/'))
    try:
        av = {'N': 0.85, 'A': 0.62, 'L': 0.55, 'P': 0.2}[metrics['AV']]
        ac = {'L': 0.77, 'H': 0.44}[metrics['AC']]
        ui = {'N': 0.85, 'R': 0.62}[metrics['UI']]
        pr = {'N': 0.85, 'L': 0.62, 'H': 0.27}[metrics['PR']]
        # scope changes PR weights
        if metrics.get('S') == 'C':
            pr = {'N': 0.85, 'L': 0.68, 'H': 0.5}[metrics['PR']]
        imp = {'H': 0.56, 'L': 0.22, 'N': 0.0}
        isc = 1 - (1 - imp[metrics['C']]) * (1 - imp[metrics['I']]) * (1 - imp[metrics['A']])
        if metrics.get('S') == 'U':
            impact = 6.42 * isc
        else:
            impact = 7.52 * (isc - 0.029) - 3.25 * (isc - 0.02) ** 15
        exploit = 8.22 * av * ac * pr * ui
        if impact <= 0:
            return 0.0
        if metrics.get('S') == 'U':
            return min(impact + exploit, 10)
        return min(1.08 * (impact + exploit), 10)
    except Exception:
        return None

def vuln_rows(v):
    """Extract (osv_id, severity, cvss) from an OSV vuln object."""
    vid = v.get('id')
    sev = (v.get('database_specific') or {}).get('severity')
    sev = GH_SEV.get(sev.upper()) if sev else None
    cvss = None
    for s in v.get('severity') or []:
        if s.get('type') == 'CVSS_V3' and s.get('score'):
            cvss = cvss3_base(s['score'])
            break
    if sev is None:
        if cvss is not None:
            sev = cvss_severity(cvss)
        else:
            sev = 'UNKNOWN'
    aliases = v.get('aliases') or []
    return {'osv_id': vid, 'severity': sev,
            'cvss': cvss if cvss is not None else '',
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
        for (nv, purl), res in zip(chunk, resp['results']):
            n, v = nv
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
