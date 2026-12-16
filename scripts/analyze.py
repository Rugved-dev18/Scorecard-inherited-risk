"""Compute per-project inherited-risk metrics (all deps + runtime-only),
band comparisons, vuln sanity stats, coverage sensitivity, OLS regression,
Spearman correlations; emit CSVs + plots."""
import json, os
import numpy as np
import pandas as pd
import matplotlib
matplotlib.use('Agg')
import matplotlib.pyplot as plt
from scipy.stats import spearmanr, rankdata, t as tdist

SEV_RANK = {'CRITICAL': 4, 'HIGH': 3, 'MEDIUM': 2, 'LOW': 1, 'NONE': 0, 'UNKNOWN': -1}
HC = ('HIGH', 'CRITICAL')

def band(s):
    return 'hi' if s >= 8 else 'mid' if s >= 5 else 'lo'

def ols(y, X):
    """OLS with intercept already in X. Returns coef, se, ci95, r2."""
    beta, res, *_ = np.linalg.lstsq(X, y, rcond=None)
    yhat = X @ beta
    resid = y - yhat
    n, k = X.shape
    sigma2 = resid @ resid / (n - k)
    cov = sigma2 * np.linalg.inv(X.T @ X)
    se = np.sqrt(np.diag(cov))
    tcrit = tdist.ppf(0.975, n - k)
    r2 = 1 - (resid @ resid) / ((y - y.mean()) @ (y - y.mean()))
    return beta, se, tcrit, r2

def load_all():
    projects = json.load(open('data/project_deps.json'))
    osv = json.load(open('data/osv_vulns.json')) if os.path.exists('data/osv_vulns.json') else {}
    mapping = json.load(open('data/dep_repo_map.json')) if os.path.exists('data/dep_repo_map.json') else {}

    proj_rows, dep_rows, vuln_rows, dep_sc_rows = [], [], [], []
    # sanity aggregates
    sanity = {}   # project -> dict
    pkg_vuln_projects = {}  # dep name -> set(projects) with HC vuln
    unscored_reasons = {'no_repo': 0, 'repo_no_scorecard': 0}
    unscored_scoped = unscored_total = 0

    for p in projects:
        if not p.get('n_deps'):
            continue
        fn = f"sboms/{p['repo'].replace('/', '__')}.deps.json"
        deps_all = json.load(open(fn))['deps']
        sc = p['scorecard']
        checks = {c['name']: c.get('score') for c in sc.get('checks', [])}
        agg = sc.get('score')

        # exclude self / same-monorepo packages: dep name is one of the npm
        # package names that pointed at this repo, or dep's mapped repo IS
        # this repo (workspace siblings)
        own_pkgs = set(p.get('pkgs') or [])
        def _internal(d):
            if d['name'] in own_pkgs:
                return True
            m = mapping.get(d['name'])
            return bool(m and m.get('repo') and
                        m['repo'].lower() == p['repo'].lower())
        deps = [d for d in deps_all if not _internal(d)]
        n_internal = len(deps_all) - len(deps)

        def metrics_for(subset):
            hc_dir = hc_trans = 0
            scores = []
            n_below4 = n_below5 = 0
            for d in subset:
                key = f"{d['name']}@{d['version']}"
                vulns = (osv.get(key) or {}).get('vulns', [])
                if any(v['severity'] in HC for v in vulns):
                    if d.get('direct'):
                        hc_dir += 1
                    else:
                        hc_trans += 1
                m = mapping.get(d['name'])
                if m and m.get('repo') and m.get('scorecard'):
                    s = m['scorecard'].get('score')
                    if s is not None:
                        scores.append(s)
                        n_below4 += s < 4
                        n_below5 += s < 5
            ns = len(scores)
            return {
                'n_hc': hc_dir + hc_trans, 'n_hc_dir': hc_dir,
                'n_hc_trans': hc_trans,
                'n_scored': ns,
                'min_sc': min(scores) if scores else np.nan,
                'median_sc': float(np.median(scores)) if scores else np.nan,
                'pct_below4': (n_below4 / ns) if ns else np.nan,
                'pct_below5': (n_below5 / ns) if ns else np.nan,
            }

        runtime = [d for d in deps if not d.get('dev')]
        dev = [d for d in deps if d.get('dev')]
        allm = metrics_for(deps) if deps else {
            'n_hc': 0, 'n_hc_dir': 0, 'n_hc_trans': 0, 'n_scored': 0,
            'min_sc': np.nan, 'median_sc': np.nan,
            'pct_below4': np.nan, 'pct_below5': np.nan}
        rtm = metrics_for(runtime) if runtime else {
            'n_hc': np.nan, 'n_hc_dir': np.nan, 'n_hc_trans': np.nan,
            'n_scored': 0, 'min_sc': np.nan, 'median_sc': np.nan,
            'pct_below4': np.nan, 'pct_below5': np.nan}
        # dev-only vuln count (for sanity)
        dev_hc = sum(1 for d in dev
                     if any(v['severity'] in HC for v in
                            (osv.get(f"{d['name']}@{d['version']}") or {}).get('vulns', [])))

        # per-dep rows (all deps)
        proj_hc_names, proj_hc_ids = set(), set()
        for d in deps:
            key = f"{d['name']}@{d['version']}"
            vulns = (osv.get(key) or {}).get('vulns', [])
            hc = [v for v in vulns if v['severity'] in HC]
            if hc:
                proj_hc_names.add(d['name'])
                for v in hc:
                    proj_hc_ids.add(v['osv_id'])
                    pkg_vuln_projects.setdefault(d['name'], set()).add(p['repo'])
                if not d.get('dev'):
                    pass
            for v in vulns:
                vuln_rows.append({'project': p['repo'], 'dep': key,
                                  'name': d['name'], 'dev': d.get('dev'),
                                  'direct': d.get('direct'), **v})
            dep_rows.append({'project': p['repo'], 'dep': key,
                             'name': d['name'], 'version': d['version'],
                             'purl': d['purl'], 'direct': d.get('direct'),
                             'dev': d.get('dev'), 'n_vulns': len(vulns),
                             'max_sev': max((SEV_RANK.get(v['severity'], -1)
                                             for v in vulns), default=-1)})
            m = mapping.get(d['name'])
            dep_repo = m.get('repo') if m else None
            dep_sc = m['scorecard'].get('score') if m and m.get('scorecard') else None
            if dep_sc is not None:
                dep_sc_rows.append({'project': p['repo'], 'dep': key,
                                    'dep_repo': dep_repo, 'dep_scorecard': dep_sc})
            # coverage diagnostics
            if dep_sc is None:
                if not dep_repo:
                    unscored_reasons['no_repo'] += 1
                else:
                    unscored_reasons['repo_no_scorecard'] += 1
                unscored_total += 1
                if d['name'].startswith('@'):
                    unscored_scoped += 1

        n_all = len(deps); n_rt = len(runtime)
        sanity[p['repo']] = {
            'n_hc_dep_names': len(proj_hc_names),
            'n_hc_osv_ids': len(proj_hc_ids),
            'n_hc_dev': dev_hc,
        }
        row = {
            'project': p['repo'], 'tag': p['tag'], 'sha': p['sha'],
            'run_date': p.get('run_date'), 'lockfile': p['lockfile'],
            'band': band(agg),
            'scorecard_agg': agg, 'scorecard_date': sc.get('date'),
            **{f'check_{k}': v for k, v in checks.items()},
            'n_deps': n_all, 'n_deps_total_lockfile': len(deps_all),
            'n_internal_deps': n_internal,
            'n_deps_runtime': n_rt, 'n_deps_dev': len(dev),
            # all deps
            'n_vuln_deps_high_crit': allm['n_hc'],
            'n_vuln_deps_high_crit_direct': allm['n_hc_dir'],
            'n_vuln_deps_high_crit_transitive': allm['n_hc_trans'],
            'n_scored_deps': allm['n_scored'],
            'coverage': allm['n_scored'] / n_all if n_all else 0,
            'min_dep_scorecard': allm['min_sc'],
            'median_dep_scorecard': allm['median_sc'],
            'pct_deps_below_4': allm['pct_below4'],
            'pct_deps_below_5': allm['pct_below5'],
            # runtime only
            'rt_n_vuln_deps_high_crit': rtm['n_hc'],
            'rt_n_vuln_deps_high_crit_direct': rtm['n_hc_dir'],
            'rt_n_vuln_deps_high_crit_transitive': rtm['n_hc_trans'],
            'rt_n_scored_deps': rtm['n_scored'],
            'rt_coverage': rtm['n_scored'] / n_rt if n_rt else 0,
            'rt_min_dep_scorecard': rtm['min_sc'],
            'rt_median_dep_scorecard': rtm['median_sc'],
            'rt_pct_deps_below_4': rtm['pct_below4'],
            'rt_pct_deps_below_5': rtm['pct_below5'],
            **{f'sanity_{k}': v for k, v in sanity[p['repo']].items()},
        }
        proj_rows.append(row)

    proj = pd.DataFrame(proj_rows)
    deps_df = pd.DataFrame(dep_rows)
    vulns_df = pd.DataFrame(vuln_rows)
    dep_sc_df = pd.DataFrame(dep_sc_rows)

    # ---------- stats ----------
    metrics = ['n_vuln_deps_high_crit', 'rt_n_vuln_deps_high_crit',
               'pct_deps_below_4', 'rt_pct_deps_below_4',
               'pct_deps_below_5', 'rt_pct_deps_below_5',
               'median_dep_scorecard', 'rt_median_dep_scorecard',
               'min_dep_scorecard', 'rt_min_dep_scorecard', 'n_deps']
    stat_rows = []
    sub = proj.dropna(subset=['scorecard_agg'])
    for m in metrics:
        mask = sub[m].notna()
        if mask.sum() >= 5 and sub.loc[mask, m].nunique() > 1:
            rho, pv = spearmanr(sub.loc[mask, 'scorecard_agg'], sub.loc[mask, m])
        else:
            rho, pv = np.nan, np.nan
        stat_rows.append({'metric': m, 'spearman_rho': rho, 'p_value': pv,
                          'n': int(mask.sum())})
    # partial on log n_deps for key metrics
    def _resid(a, b):
        A = np.vstack([np.ones(len(b)), b]).T
        return a - A @ np.linalg.lstsq(A, a, rcond=None)[0]
    for m in ['n_vuln_deps_high_crit', 'rt_n_vuln_deps_high_crit',
              'pct_deps_below_4', 'rt_pct_deps_below_4', 'pct_deps_below_5']:
        mask = sub[m].notna()
        if mask.sum() >= 5:
            lnd = np.log(sub.loc[mask, 'n_deps'])
            rx = _resid(rankdata(sub.loc[mask, 'scorecard_agg']), rankdata(lnd))
            ry = _resid(rankdata(sub.loc[mask, m]), rankdata(lnd))
            rho, pv = spearmanr(rx, ry)
            stat_rows.append({'metric': m + ' [partial|log n_deps]',
                              'spearman_rho': rho, 'p_value': pv,
                              'n': int(mask.sum())})
    stats = pd.DataFrame(stat_rows)

    # ---------- OLS: vuln_deps_runtime ~ score + log(total_deps) ----------
    ols_rows = []
    for ycol, xdeps in [('rt_n_vuln_deps_high_crit', 'n_deps'),
                        ('n_vuln_deps_high_crit', 'n_deps')]:
        d = sub[[ycol, 'scorecard_agg', xdeps]].dropna()
        y = d[ycol].values.astype(float)
        X = np.column_stack([np.ones(len(d)), d['scorecard_agg'].values,
                             np.log(d[xdeps].values)])
        beta, se, tcrit, r2 = ols(y, X)
        for name, b, s in zip(['intercept', 'project_score', 'log_n_deps'],
                              beta, se):
            ols_rows.append({'model': ycol, 'term': name, 'coef': b,
                             'se': s, 'ci_lo': b - tcrit * s,
                             'ci_hi': b + tcrit * s})
        ols_rows.append({'model': ycol, 'term': 'R2', 'coef': r2,
                         'se': np.nan, 'ci_lo': np.nan, 'ci_hi': np.nan})
    ols_df = pd.DataFrame(ols_rows)

    # ---------- band comparison ----------
    band_rows = []
    for b, g in proj.groupby('band'):
        band_rows.append({
            'band': b, 'n': len(g),
            'median_pct_below_4': g['pct_deps_below_4'].median(),
            'median_pct_below_5': g['pct_deps_below_5'].median(),
            'median_rt_pct_below_4': g['rt_pct_deps_below_4'].median(),
            'median_rt_pct_below_5': g['rt_pct_deps_below_5'].median(),
            'median_n_hc': g['n_vuln_deps_high_crit'].median(),
            'median_rt_n_hc': g['rt_n_vuln_deps_high_crit'].median(),
            'mean_coverage': g['coverage'].mean(),
        })
    band_df = pd.DataFrame(band_rows)

    # ---------- Kruskal-Wallis across bands ----------
    from scipy.stats import kruskal
    kw_rows = []
    for m in ['pct_deps_below_4', 'pct_deps_below_5',
              'rt_pct_deps_below_4', 'rt_pct_deps_below_5']:
        groups = [g[m].dropna().values for _, g in proj.groupby('band')]
        groups = [g for g in groups if len(g) >= 3]
        if len(groups) == 3:
            H, p = kruskal(*groups)
        else:
            H, p = np.nan, np.nan
        kw_rows.append({'metric': m, 'kruskal_H': H, 'p_value': p})
    kw_df = pd.DataFrame(kw_rows)

    # ---------- headline ----------
    def headline_for(df):
        hi = df[df['scorecard_agg'] >= 8]
        n_vuln = int((hi['n_vuln_deps_high_crit'] > 0).sum())
        n_vuln_rt = int((hi['rt_n_vuln_deps_high_crit'] > 0).sum())
        n_weak4 = int((hi['pct_deps_below_4'].notna() & (hi['pct_deps_below_4'] > 0)).sum())
        n_weak5 = int((hi['pct_deps_below_5'].notna() & (hi['pct_deps_below_5'] > 0)).sum())
        risky = hi[(hi['n_vuln_deps_high_crit'] > 0) |
                   (hi['pct_deps_below_4'].fillna(0) > 0)]
        risky_rt = hi[(hi['rt_n_vuln_deps_high_crit'] > 0) |
                      (hi['rt_pct_deps_below_4'].fillna(0) > 0)]
        return {'n_high_projects': len(hi),
                'pct_with_high_crit_vuln_dep': n_vuln / len(hi) * 100 if len(hi) else np.nan,
                'pct_with_high_crit_vuln_dep_runtime': n_vuln_rt / len(hi) * 100 if len(hi) else np.nan,
                'pct_with_any_dep_below_4': n_weak4 / len(hi) * 100 if len(hi) else np.nan,
                'pct_with_any_dep_below_5': n_weak5 / len(hi) * 100 if len(hi) else np.nan,
                'pct_inherited_risk': len(risky) / len(hi) * 100 if len(hi) else np.nan,
                'pct_inherited_risk_runtime': len(risky_rt) / len(hi) * 100 if len(hi) else np.nan,
                'median_pct_below_4_hi': float(hi['pct_deps_below_4'].median()),
                'median_pct_below_5_hi': float(hi['pct_deps_below_5'].median())}
    headline = headline_for(proj)

    # coverage sensitivity: exclude projects with coverage < 0.7
    lowcov = proj[proj['coverage'] < 0.7]['project'].tolist()
    proj_hi_cov = proj[~proj['project'].isin(lowcov)]
    headline_hicov = headline_for(proj_hi_cov)
    # recompute key spearman on high-coverage subset
    stats_hicov = []
    subh = proj_hi_cov.dropna(subset=['scorecard_agg'])
    for m in ['n_vuln_deps_high_crit', 'rt_n_vuln_deps_high_crit',
              'pct_deps_below_4', 'pct_deps_below_5']:
        mask = subh[m].notna()
        if mask.sum() >= 5 and subh.loc[mask, m].nunique() > 1:
            rho, pv = spearmanr(subh.loc[mask, 'scorecard_agg'], subh.loc[mask, m])
        else:
            rho, pv = np.nan, np.nan
        stats_hicov.append({'metric': m, 'spearman_rho': rho,
                            'p_value': pv, 'n': int(mask.sum())})

    # ---------- write ----------
    os.makedirs('results', exist_ok=True)
    proj.to_csv('results/projects.csv', index=False)
    deps_df.to_csv('results/deps.csv', index=False)
    vulns_df.to_csv('results/dep_vulns.csv', index=False)
    dep_sc_df.to_csv('results/dep_scorecard.csv', index=False)
    stats.to_csv('results/correlations.csv', index=False)
    ols_df.to_csv('results/ols_regression.csv', index=False)
    band_df.to_csv('results/band_comparison.csv', index=False)
    kw_df.to_csv('results/kruskal.csv', index=False)
    pd.DataFrame(stats_hicov).to_csv('results/correlations_highcov.csv', index=False)
    json.dump({'headline': headline, 'headline_excl_lowcov': headline_hicov,
               'low_coverage_projects': lowcov,
               'unscored_dep_reasons': unscored_reasons,
               'unscored_scoped_share': unscored_scoped / unscored_total if unscored_total else np.nan,
               'unscored_total': unscored_total},
              open('results/headline.json', 'w'), indent=1)
    # sanity csv
    san = pd.DataFrame([{'project': k, **v} for k, v in sanity.items()])
    san.to_csv('results/vuln_sanity.csv', index=False)
    # top vulnerable packages by #projects
    top = sorted(pkg_vuln_projects.items(), key=lambda kv: -len(kv[1]))[:10]
    pd.DataFrame([{'dep_name': k, 'n_projects': len(v),
                   'projects': ';'.join(sorted(v)[:8])}
                  for k, v in top]).to_csv('results/top_vulnerable_packages.csv', index=False)

    # ---------- plots ----------
    fig, axes = plt.subplots(2, 2, figsize=(13, 9))
    ax = axes[0, 0]
    for b, g in proj.groupby('band'):
        ax.scatter(g['scorecard_agg'] + np.random.uniform(-0.15, 0.15, len(g)),
                   g['pct_deps_below_4'] * 100, label=b, alpha=0.7, s=40)
    ax.set_xlabel('Project Scorecard score'); ax.set_ylabel('% scored deps with Scorecard < 4')
    ax.set_title('Weak deps (<4) vs project score'); ax.legend()
    ax = axes[0, 1]
    data = [proj.loc[proj['band'] == b, 'pct_deps_below_4'].dropna() * 100
            for b in ('lo', 'mid', 'hi')]
    ax.boxplot(data, tick_labels=['<5', '5-8', '>=8'])
    ax.set_ylabel('% scored deps with Scorecard < 4'); ax.set_title('By score band')
    ax = axes[1, 0]
    ax.scatter(proj['scorecard_agg'], proj['rt_n_vuln_deps_high_crit'],
               c=proj['n_deps_runtime'], cmap='viridis', s=40)
    ax.set_xlabel('Project Scorecard score')
    ax.set_ylabel('# runtime deps w/ HIGH/CRIT OSV')
    ax.set_title('Runtime vulnerable deps vs project score (color = n runtime deps)')
    ax = axes[1, 1]
    ax.scatter(proj['scorecard_agg'], proj['coverage'] * 100, s=40)
    ax.axhline(70, color='r', ls='--', lw=1)
    ax.set_xlabel('Project Scorecard score'); ax.set_ylabel('dep coverage %')
    ax.set_title('Scorecard coverage of deps')
    plt.tight_layout(); plt.savefig('results/plots.png', dpi=120)

    # ---------- print summary ----------
    print(band_df.to_string(index=False))
    print('\nheadline:', json.dumps(headline, indent=1))
    print('headline excl <70% coverage:', json.dumps(headline_hicov, indent=1))
    print('lowcov projects:', lowcov)
    print('\nOLS:'); print(ols_df.to_string(index=False))
    print('\ncorrelations (highcov subset):'); print(pd.DataFrame(stats_hicov).to_string(index=False))
    print('\nkruskal:'); print(kw_df.to_string(index=False))
    print('\ninternal deps excluded per project:')
    print(proj[['project', 'n_deps_total_lockfile', 'n_internal_deps', 'n_deps']].to_string(index=False))
    print('\ncoverage: mean %.1f%%, projects<70%%: %d/%d' % (
        proj['coverage'].mean() * 100, (proj['coverage'] < 0.7).sum(), len(proj)))
    print('unscored reasons:', unscored_reasons,
          'scoped share of unscored: %.1f%%' % (unscored_scoped / unscored_total * 100))

if __name__ == '__main__':
    load_all()
