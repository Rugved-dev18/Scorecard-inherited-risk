"""Compute per-project inherited-risk metrics, run stats, emit CSVs + plots."""
import json, math, os
import numpy as np
import pandas as pd
import matplotlib
matplotlib.use('Agg')
import matplotlib.pyplot as plt
from scipy.stats import spearmanr

SEV_RANK = {'CRITICAL': 4, 'HIGH': 3, 'MEDIUM': 2, 'LOW': 1, 'NONE': 0, 'UNKNOWN': -1}

def load_all():
    projects = json.load(open('data/project_deps.json'))
    osv = json.load(open('data/osv_vulns.json')) if os.path.exists('data/osv_vulns.json') else {}
    mapping = json.load(open('data/dep_repo_map.json')) if os.path.exists('data/dep_repo_map.json') else {}
    rows = []
    dep_rows = []
    vuln_rows = []
    dep_sc_rows = []
    for p in projects:
        if not p.get('n_deps'):
            continue
        fn = f"sboms/{p['repo'].replace('/', '__')}.deps.json"
        deps = json.load(open(fn))['deps']
        sc = p['scorecard']
        checks = {c['name']: c.get('score') for c in sc.get('checks', [])}
        agg = sc.get('score')
        n_high_crit_dir = n_high_crit_trans = 0
        dep_scores = []
        n_mapped = n_scored = 0
        n_below5 = 0
        min_sc = None
        for d in deps:
            key = f"{d['name']}@{d['version']}"
            vulns = (osv.get(key) or {}).get('vulns', [])
            hc = any(v['severity'] in ('HIGH', 'CRITICAL') for v in vulns)
            if hc:
                if d.get('direct'):
                    n_high_crit_dir += 1
                else:
                    n_high_crit_trans += 1
            for v in vulns:
                vuln_rows.append({'project': p['repo'], 'dep': key,
                                  'direct': d.get('direct'), **v})
            dep_rows.append({'project': p['repo'], 'dep': key,
                             'name': d['name'], 'version': d['version'],
                             'purl': d['purl'], 'direct': d.get('direct'),
                             'dev': d.get('dev'), 'n_vulns': len(vulns),
                             'max_sev': max((SEV_RANK.get(v['severity'], -1)
                                             for v in vulns), default=-1)})
            m = mapping.get(d['name'])
            dep_sc = None; dep_repo = None
            if m and m.get('repo'):
                dep_repo = m['repo']
                n_mapped += 1
                scc = m.get('scorecard')
                if scc:
                    dep_sc = scc.get('score')
                    n_scored += 1
                    dep_scores.append(dep_sc)
                    if dep_sc is not None and dep_sc < 5:
                        n_below5 += 1
                    min_sc = dep_sc if min_sc is None else min(min_sc, dep_sc)
            dep_sc_rows.append({'project': p['repo'], 'dep': key,
                                'dep_repo': dep_repo, 'dep_scorecard': dep_sc})
        n = len(deps)
        coverage = n_scored / n if n else 0
        rows.append({
            'project': p['repo'], 'tag': p['tag'], 'sha': p['sha'],
            'run_date': p.get('run_date'), 'lockfile': p['lockfile'],
            'scorecard_agg': agg, 'scorecard_date': sc.get('date'),
            **{f'check_{k}': v for k, v in checks.items()},
            'n_deps': n,
            'n_deps_direct': sum(1 for d in deps if d.get('direct')),
            'n_vuln_deps_high_crit_direct': n_high_crit_dir,
            'n_vuln_deps_high_crit_transitive': n_high_crit_trans,
            'n_vuln_deps_high_crit': n_high_crit_dir + n_high_crit_trans,
            'min_dep_scorecard': min_sc,
            'median_dep_scorecard': float(np.median(dep_scores)) if dep_scores else np.nan,
            'mean_dep_scorecard': float(np.mean(dep_scores)) if dep_scores else np.nan,
            'pct_deps_below_5': (n_below5 / n_scored) if n_scored else np.nan,
            'coverage': coverage,
            'n_mapped': n_mapped, 'n_scored': n_scored,
        })
    proj = pd.DataFrame(rows)
    deps_df = pd.DataFrame(dep_rows)
    vulns_df = pd.DataFrame(vuln_rows)
    dep_sc_df = pd.DataFrame(dep_sc_rows)

    # stats: spearman project score vs metrics
    metrics = ['n_vuln_deps_high_crit', 'n_vuln_deps_high_crit_direct',
               'n_vuln_deps_high_crit_transitive', 'min_dep_scorecard',
               'median_dep_scorecard', 'pct_deps_below_5', 'n_deps']
    stat_rows = []
    sub = proj.dropna(subset=['scorecard_agg'])
    for m in metrics:
        x = sub['scorecard_agg']; y = sub[m]
        mask = y.notna()
        if mask.sum() >= 5 and y[mask].nunique() > 1:
            rho, pv = spearmanr(x[mask], y[mask])
        else:
            rho, pv = np.nan, np.nan
        stat_rows.append({'metric': m, 'spearman_rho': rho, 'p_value': pv,
                          'n': int(mask.sum())})
    # partial: correlate residuals after regressing on log n_deps (rank-based approx)
    stats = pd.DataFrame(stat_rows)

    # headline: among scorecard>=8, % with >=1 high/crit vuln dep OR dep scorecard<4
    hi = proj[proj['scorecard_agg'] >= 8]
    n_vuln = int((hi['n_vuln_deps_high_crit'] > 0).sum())
    n_weak = int((hi['min_dep_scorecard'].notna() & (hi['min_dep_scorecard'] < 4)).sum())
    risky = hi[(hi['n_vuln_deps_high_crit'] > 0) |
               ((hi['min_dep_scorecard'].notna()) & (hi['min_dep_scorecard'] < 4))]
    headline = {'n_high_projects': len(hi),
                'n_with_inherited_risk': len(risky),
                'pct': (len(risky)/len(hi)*100) if len(hi) else np.nan,
                'n_with_high_crit_vuln_dep': n_vuln,
                'pct_with_high_crit_vuln_dep': n_vuln/len(hi)*100 if len(hi) else np.nan,
                'n_with_dep_scorecard_below_4': n_weak,
                'pct_with_dep_scorecard_below_4': n_weak/len(hi)*100 if len(hi) else np.nan}

    # partial spearman: residualize ranks on log(n_deps)
    from scipy.stats import rankdata
    def _resid(a, b):
        A = np.vstack([np.ones(len(b)), b]).T
        return a - A @ np.linalg.lstsq(A, a, rcond=None)[0]
    for m in ['n_vuln_deps_high_crit', 'pct_deps_below_5', 'median_dep_scorecard']:
        mask = sub[m].notna()
        if mask.sum() >= 5:
            rx = _resid(rankdata(sub.loc[mask, 'scorecard_agg']),
                        rankdata(np.log(sub.loc[mask, 'n_deps'])))
            ry = _resid(rankdata(sub.loc[mask, m]),
                        rankdata(np.log(sub.loc[mask, 'n_deps'])))
            rho, pv = spearmanr(rx, ry)
            stat_rows.append({'metric': m + ' [partial|log n_deps]',
                              'spearman_rho': rho, 'p_value': pv,
                              'n': int(mask.sum())})
    stats = pd.DataFrame(stat_rows)

    os.makedirs('results', exist_ok=True)
    proj.to_csv('results/projects.csv', index=False)
    deps_df.to_csv('results/deps.csv', index=False)
    vulns_df.to_csv('results/dep_vulns.csv', index=False)
    dep_sc_df.to_csv('results/dep_scorecard.csv', index=False)
    stats.to_csv('results/correlations.csv', index=False)
    json.dump(headline, open('results/headline.json', 'w'), indent=1)

    # plots
    fig, ax = plt.subplots(1, 3, figsize=(15, 4.5))
    ax[0].scatter(proj['scorecard_agg'], proj['n_vuln_deps_high_crit'],
                  c=proj['n_deps'], cmap='viridis', s=40)
    ax[0].set_xlabel('Project Scorecard score'); ax[0].set_ylabel('# deps w/ HIGH/CRIT OSV')
    ax[0].set_title('Vulnerable deps vs project score')
    bins = pd.cut(proj['scorecard_agg'], [0, 5, 8, 10],
                  labels=['<5', '5-8', '>=8'], include_lowest=True)
    proj.groupby(bins, observed=True)['n_vuln_deps_high_crit'].plot(
        kind='box', ax=ax[1])
    ax[1].set_xlabel('Scorecard bin'); ax[1].set_ylabel('# HIGH/CRIT vuln deps')
    ax[1].set_title('Vulnerable deps by score bin')
    ax[2].scatter(proj['scorecard_agg'], proj['coverage']*100, s=40)
    ax[2].axhline(70, color='r', ls='--', lw=1)
    ax[2].set_xlabel('Project Scorecard score'); ax[2].set_ylabel('dep coverage %')
    ax[2].set_title('Scorecard coverage of deps')
    plt.tight_layout(); plt.savefig('results/plots.png', dpi=120)

    print(stats.to_string(index=False))
    print('headline:', headline)
    print('coverage: mean %.1f%%, min %.1f%%, projects<70%%: %d/%d' % (
        proj['coverage'].mean()*100, proj['coverage'].min()*100,
        (proj['coverage'] < 0.7).sum(), len(proj)))
    print('exclusions:', sum(1 for p in projects if not p.get('n_deps')))

if __name__ == '__main__':
    load_all()
