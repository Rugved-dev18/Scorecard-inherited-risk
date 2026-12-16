"""OSV /v1/querybatch returns only {id, modified} stubs. Fetch full vuln
documents via GET /v1/vulns/{id} and merge severity/aliases back into
data/osv_vulns.json."""
import json, os, time, urllib.request
from concurrent.futures import ThreadPoolExecutor
from fetch_osv import vuln_rows

CACHE = 'data/osv_vuln_docs'

def get_vuln(vid):
    os.makedirs(CACHE, exist_ok=True)
    p = os.path.join(CACHE, vid + '.json')
    if os.path.exists(p):
        return vid, json.load(open(p))
    for i in range(3):
        try:
            req = urllib.request.Request(f'https://api.osv.dev/v1/vulns/{vid}',
                                         headers={'User-Agent': 'sr/1.0'})
            with urllib.request.urlopen(req, timeout=30) as r:
                d = json.load(r)
            json.dump(d, open(p, 'w'))
            return vid, d
        except Exception:
            time.sleep(2 * (i + 1))
    return vid, None

def main():
    osv = json.load(open('data/osv_vulns.json'))
    ids = sorted({v['osv_id'] for r in osv.values() for v in r['vulns']})
    print('unique vuln ids:', len(ids), flush=True)
    docs = {}
    with ThreadPoolExecutor(max_workers=16) as ex:
        for i, (vid, d) in enumerate(ex.map(get_vuln, ids)):
            if d:
                docs[vid] = d
            if (i + 1) % 300 == 0:
                print(i + 1, '/', len(ids), flush=True)
    # rebuild vuln rows with full details
    for r in osv.values():
        for v in r['vulns']:
            d = docs.get(v['osv_id'])
            if d:
                row = vuln_rows(d)
                v.update(row)
    json.dump(osv, open('data/osv_vulns.json', 'w'))
    import collections
    c = collections.Counter()
    for r in osv.values():
        for v in r['vulns']:
            c[v['severity']] += 1
    print(dict(c))

if __name__ == '__main__':
    main()
