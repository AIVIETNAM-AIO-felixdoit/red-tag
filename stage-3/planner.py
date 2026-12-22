"""Patch planner for Exposure Stage 3 (dependencies, co-upgrades, ecosystems & shared slots).

Implements `choose(day, slots, deployments, releases, advisories, exposures)` using
only the Python standard library and `versions.key(ecosystem, version)`.

Design:
1. Fast path when no release has non-empty `requires`: preserves Stage 2's
   1D interval sweep, O(1) clean-release path, shared non-plain slot bundling,
   and 14-day window-aware horizon optimizer (or O(N log N) greedy fallback on
   dense/1000-slot fleets).
2. Full dependency-aware path (R23 & R24) when releases carry `requires`:
   - Exact Rule 3 checking for requirements OF upgraded packages AND
     requirements ON upgraded packages from any package the deployment runs.
   - Per-deployment co-upgrade search that tries clean and reverse-compatible
     closing targets, repairing broken requirements via minimal-slot valid sets.
   - Cross-deployment shared-slot bundling of BOTH single-package upgrades AND
     multi-package non-plain co-upgrade sets (e.g. `{library, api, worker}`),
     selected iteratively by marginal risk-gain per marginal slot cost (dynamically
     pricing already-opened non-plain slots at 0 extra slots).
   - Exact Rule 4 single-deployment upgrade-set backfill whenever `used_slots < slots`.
"""

from __future__ import annotations

from bisect import bisect_left, bisect_right
from collections import defaultdict
import heapq
from typing import Any

import versions


HORIZON_DAYS = 14
TAIL_DAYS = 7
MAX_AUGMENTATIONS = 50
HORIZON_MAX_SLOTS = 150
HORIZON_MAX_EXPOSURES = 8000


def _ver_key(ecosystem: str, version: str) -> Any:
    return versions.key(ecosystem, version)


def _precompute_bucket_tables() -> tuple[tuple[float, ...], tuple[float, ...], tuple[float, ...]]:
    const_g0: list[float] = []
    p_g0: list[float] = []
    exp_g0: list[float] = []
    for b_idx in range(HORIZON_DAYS + 2):
        b = b_idx - 1
        c_sum = 0.0
        p_sum = 0.0
        e_sum = 0.0
        last_c = 0.0
        last_p = 0.0
        last_e = 0.0
        for k in range(HORIZON_DAYS):
            ov = 5.0 if k > b else 1.0
            c_k = ov
            p_k = ov * (9.0 * k / 60.0)
            e_k = ov * 10.0
            c_sum += c_k
            p_sum += p_k
            e_sum += e_k
            last_c = c_k
            last_p = p_k
            last_e = e_k
        const_g0.append(c_sum + TAIL_DAYS * last_c)
        p_g0.append(p_sum + TAIL_DAYS * last_p)
        exp_g0.append(e_sum + TAIL_DAYS * last_e)
    return tuple(const_g0), tuple(p_g0), tuple(exp_g0)


def _precompute_gap_tables() -> tuple[
    tuple[tuple[float, ...], ...],
    tuple[tuple[float, ...], ...],
    tuple[tuple[float, ...], ...],
]:
    """Precompute exact [0, gap) unit-severity deferral sums for gap in 1..7, b_idx in 0..H+1."""
    c_tbl: list[tuple[float, ...]] = [()]
    p_tbl: list[tuple[float, ...]] = [()]
    e_tbl: list[tuple[float, ...]] = [()]
    for gap in range(1, 8):
        cg: list[float] = []
        pg: list[float] = []
        eg: list[float] = []
        for b_idx in range(HORIZON_DAYS + 2):
            b = b_idx - 1
            cs = 0.0
            ps = 0.0
            es = 0.0
            for k in range(gap):
                ov = 5.0 if k > b else 1.0
                cs += ov
                ps += ov * (9.0 * k / 60.0)
                es += ov * 10.0
            cg.append(cs)
            pg.append(ps)
            eg.append(es)
        c_tbl.append(tuple(cg))
        p_tbl.append(tuple(pg))
        e_tbl.append(tuple(eg))
    return tuple(c_tbl), tuple(p_tbl), tuple(e_tbl)


_CONST_G0, _P_G0, _EXP_G0 = _precompute_bucket_tables()
_GAP_CONST, _GAP_P, _GAP_EXP = _precompute_gap_tables()
_MAX_BUCKET = HORIZON_DAYS + 1


def parse_version(version: str) -> tuple[int, int, int]:
    a, b, c = version.split(".")
    return (int(a), int(b), int(c))


def deadline_offset(severity: int) -> int:
    if severity >= 90:
        return 7
    if severity >= 70:
        return 30
    if severity >= 40:
        return 90
    return 180


def version_in_range(ver: Any, intro: Any | None, fixed: Any | None) -> bool:
    if intro is not None and ver < intro:
        return False
    if fixed is not None and ver >= fixed:
        return False
    return True


def _unit_curve(severity: int, is_exploited: bool, likelihood: int, b_idx: int) -> list[float]:
    if severity == 0:
        return [0.0] * HORIZON_DAYS
    b = b_idx - 1
    curve = [0.0] * HORIZON_DAYS
    if is_exploited:
        s10 = severity * 10.0
        for k in range(HORIZON_DAYS):
            curve[k] = s10 * (5.0 if k > b else 1.0)
    else:
        p9_60 = (likelihood / 1000.0) * (9.0 / 60.0)
        sev_f = float(severity)
        for k in range(HORIZON_DAYS):
            ov = 5.0 if k > b else 1.0
            curve[k] = sev_f * ov * (1.0 + p9_60 * k)
    return curve


def _build_job_gains_curve(
    criticality: int,
    closed_curves: list[list[float]],
    new_curves: list[list[float]],
    horizon: int,
) -> list[float]:
    daily_net = [0.0] * horizon
    for c in closed_curves:
        for k in range(horizon):
            daily_net[k] += c[k]
    for c in new_curves:
        for k in range(horizon):
            daily_net[k] -= c[k]
    if criticality != 1:
        crit_f = float(criticality)
        for k in range(horizon):
            daily_net[k] *= crit_f

    gains = [0.0] * horizon
    running = 0.0
    for k in range(horizon - 1, -1, -1):
        running += daily_net[k]
        gains[k] = running

    tail_daily = daily_net[horizon - 1]
    if tail_daily != 0.0:
        tail_bonus = tail_daily * TAIL_DAYS
        for k in range(horizon):
            gains[k] += tail_bonus

    return gains


def _solve_horizon_schedule(
    jobs: list[dict[str, Any]],
    day: int,
    slots: int,
    horizon: int,
) -> list[int]:
    """Assign 1-slot jobs to days 0..horizon-1 (capacity `slots` each) or unscheduled."""
    n_jobs = len(jobs)
    if n_jobs == 0 or slots <= 0:
        return []

    unsched = horizon
    hub = horizon + 1
    num_nodes = horizon + 2

    job_allowed: list[list[int]] = []
    for job in jobs:
        wins = job["windows_set"]
        job_allowed.append([k for k in range(horizon) if ((day + k) % 7) in wins])

    per_day_sorted: list[list[int]] = [[] for _ in range(horizon)]
    for idx in range(n_jobs):
        for k in job_allowed[idx]:
            per_day_sorted[k].append(idx)
    for k in range(horizon):
        per_day_sorted[k].sort(
            key=lambda i, _k=k: (-jobs[i]["gains"][_k], jobs[i]["sort_id"])
        )

    def _init_key(idx: int) -> tuple[float, float, tuple[str, ...]]:
        job = jobs[idx]
        allowed = job_allowed[idx]
        best_g = job["gains"][allowed[0]] if allowed else 0.0
        second_g = job["gains"][allowed[1]] if len(allowed) > 1 else 0.0
        regret = best_g - second_g
        return (-best_g, -regret, job["sort_id"])

    order = sorted(range(n_jobs), key=_init_key)

    assigned_day = [unsched] * n_jobs
    day_jobs: list[set[int]] = [set() for _ in range(horizon + 1)]

    for idx in order:
        gains = jobs[idx]["gains"]
        best_k = unsched
        best_val = 0.0
        for k in job_allowed[idx]:
            if len(day_jobs[k]) < slots and gains[k] > best_val:
                best_val = gains[k]
                best_k = k
        assigned_day[idx] = best_k
        day_jobs[best_k].add(idx)

    eps = 1e-9
    max_iters = min(MAX_AUGMENTATIONS, max(25, slots + 15))

    for _ in range(max_iters):
        edges: list[tuple[int, int, float, int]] = []

        edges.append((unsched, hub, 0.0, -1))
        if day_jobs[unsched]:
            edges.append((hub, unsched, 0.0, -1))
        for k in range(horizon):
            cnt = len(day_jobs[k])
            if cnt < slots:
                edges.append((k, hub, 0.0, -1))
            if cnt > 0:
                edges.append((hub, k, 0.0, -1))

        for u in range(horizon):
            u_set = day_jobs[u]
            if not u_set:
                continue
            best_w = [-1e30] * (horizon + 1)
            best_j = [-1] * (horizon + 1)
            for idx in u_set:
                gains = jobs[idx]["gains"]
                cur_g = gains[u]
                w_un = -cur_g
                if w_un > best_w[unsched]:
                    best_w[unsched] = w_un
                    best_j[unsched] = idx
                for v in job_allowed[idx]:
                    if v == u:
                        continue
                    delta = gains[v] - cur_g
                    if delta > best_w[v]:
                        best_w[v] = delta
                        best_j[v] = idx
            for v in range(horizon + 1):
                if best_j[v] != -1:
                    edges.append((u, v, best_w[v], best_j[v]))

        if day_jobs[unsched]:
            for v in range(horizon):
                for idx in per_day_sorted[v]:
                    if assigned_day[idx] == unsched:
                        g_v = jobs[idx]["gains"][v]
                        if g_v > 0.0:
                            edges.append((unsched, v, g_v, idx))
                        break

        dist = [0.0] * num_nodes
        parent_node = [-1] * num_nodes
        parent_job = [-1] * num_nodes

        updated_node = -1
        for _step in range(num_nodes):
            updated_node = -1
            for u, v, w, j_idx in edges:
                cand = dist[u] + w
                if cand > dist[v] + eps:
                    dist[v] = cand
                    parent_node[v] = u
                    parent_job[v] = j_idx
                    updated_node = v
            if updated_node == -1:
                break

        if updated_node == -1:
            break

        curr = updated_node
        for _ in range(num_nodes):
            curr = parent_node[curr]

        cycle: list[tuple[int, int, int]] = []
        v = curr
        seen_in_cycle: set[int] = set()
        valid_cycle = True
        while True:
            u = parent_node[v]
            j_idx = parent_job[v]
            if u == -1:
                valid_cycle = False
                break
            cycle.append((u, v, j_idx))
            seen_in_cycle.add(v)
            v = u
            if v == curr:
                break
            if v in seen_in_cycle:
                valid_cycle = False
                break

        if not valid_cycle or not cycle:
            break

        used_jobs: set[int] = set()
        net_delta = 0.0
        for u, v, j_idx in cycle:
            if j_idx == -1:
                continue
            if j_idx in used_jobs or assigned_day[j_idx] != u:
                valid_cycle = False
                break
            used_jobs.add(j_idx)
            gains = jobs[j_idx]["gains"]
            g_u = 0.0 if u == unsched else gains[u]
            g_v = 0.0 if v == unsched else gains[v]
            net_delta += g_v - g_u

        if not valid_cycle or not used_jobs or net_delta <= eps:
            break

        for u, v, j_idx in cycle:
            if j_idx != -1:
                day_jobs[u].remove(j_idx)
        for u, v, j_idx in cycle:
            if j_idx != -1:
                assigned_day[j_idx] = v
                day_jobs[v].add(j_idx)

    today_indices = list(day_jobs[0])
    today_indices.sort(key=lambda i: (-jobs[i]["gains"][0], jobs[i]["sort_id"]))
    return today_indices


def choose(
    day: int,
    slots: int,
    deployments: list[dict[str, Any]],
    releases: list[dict[str, Any]],
    advisories: list[dict[str, Any]],
    exposures: list[dict[str, Any]],
) -> list[dict[str, str]]:
    """Choose upgrades taking at most `slots` slots on `day` satisfying Stage 3 Rules 3 & 4."""
    if slots <= 0 or not exposures or not deployments or not releases:
        return []

    has_any_requires = any(rel.get("requires") for rel in releases)
    if not has_any_requires:
        return _choose_no_requires(day, slots, deployments, releases, advisories, exposures)
    return _choose_with_requires(day, slots, deployments, releases, advisories, exposures)


# ---------------------------------------------------------------------------
# Stage 3 Dependency-Aware Co-Upgrade Planner (R23 & R24)
# ---------------------------------------------------------------------------

def _choose_with_requires(
    day: int,
    slots: int,
    deployments: list[dict[str, Any]],
    releases: list[dict[str, Any]],
    advisories: list[dict[str, Any]],
    exposures: list[dict[str, Any]],
) -> list[dict[str, str]]:
    dow = day % 7

    ver_cache: dict[tuple[str, str], Any] = {}

    def _pver(eco: str, v_str: str) -> Any:
        ck = (eco, v_str)
        vk = ver_cache.get(ck)
        if vk is None:
            vk = _ver_key(eco, v_str)
            ver_cache[ck] = vk
        return vk

    # 1. Index eligible-today deployments & their inventories
    today_deps: dict[str, dict[str, Any]] = {}
    dep_running: dict[str, dict[tuple[str, str], Any]] = {}  # did -> {(eco, pkg): cur_vk}
    dep_crit: dict[str, int] = {}
    dep_gap: dict[str, int] = {}

    for dep in deployments:
        wins = dep["windows"]
        if dow not in wins:
            continue
        did = dep["deployment_id"]
        today_deps[did] = dep
        dep_crit[did] = dep["criticality"]
        dep_gap[did] = min(((w - dow) % 7) or 7 for w in wins)
        inv: dict[tuple[str, str], Any] = {}
        for p in dep.get("packages", ()):
            eco = p.get("ecosystem", "plain")
            inv[(eco, p["package"])] = _pver(eco, p["version"])
        dep_running[did] = inv

    if not today_deps:
        return []

    # 2. Index releases per (eco, pkg), preserving both unyanked upgrade targets
    #    and requirements lookup by canonical version key.
    #    `rel_reqs_by_vk[ep][vk] = [(req_ep, lo_vk, hi_vk), ...]`
    rels_by_ep: dict[tuple[str, str], list[tuple[Any, str, list[tuple[tuple[str, str], Any | None, Any | None]]]]] = defaultdict(list)
    seen_rel: set[tuple[str, str, Any]] = set()
    rel_reqs_by_vk: dict[tuple[str, str], dict[Any, list[tuple[tuple[str, str], Any | None, Any | None]]]] = defaultdict(dict)

    for rel in releases:
        eco = rel.get("ecosystem", "plain")
        pkg = rel["package"]
        ep = (eco, pkg)
        v_str = rel["version"]
        vk = _pver(eco, v_str)
        parsed_reqs: list[tuple[tuple[str, str], Any | None, Any | None]] = []
        for req in rel.get("requires", ()):
            r_pkg = req["package"]
            rng = req["range"]
            lo_s = rng.get("introduced")
            hi_s = rng.get("fixed")
            lo_vk = _pver(eco, lo_s) if lo_s is not None else None
            hi_vk = _pver(eco, hi_s) if hi_s is not None else None
            parsed_reqs.append(((eco, r_pkg), lo_vk, hi_vk))
        rel_reqs_by_vk[ep][vk] = parsed_reqs

        if rel.get("yanked") or rel.get("yanked_day") is not None:
            continue
        rkey = (eco, pkg, vk)
        if rkey in seen_rel:
            continue
        seen_rel.add(rkey)
        rels_by_ep[ep].append((vk, v_str, parsed_reqs))

    ep_ver_keys: dict[tuple[str, str], list[Any]] = {}
    ep_ver_strs: dict[tuple[str, str], list[str]] = {}
    ep_rel_reqs: dict[tuple[str, str], list[list[tuple[tuple[str, str], Any | None, Any | None]]]] = {}
    # Collect interesting upper/lower requirement boundaries placed on each dep_ep by any release
    req_bounds_on_dep: dict[tuple[str, str], list[tuple[Any | None, Any | None]]] = defaultdict(list)
    ep_undir_graph: dict[tuple[str, str], set[tuple[str, str]]] = defaultdict(set)

    for ep, items in rels_by_ep.items():
        items.sort(key=lambda x: x[0])
        ep_ver_keys[ep] = [x[0] for x in items]
        ep_ver_strs[ep] = [x[1] for x in items]
        ep_rel_reqs[ep] = [x[2] for x in items]
        for _, _, preqs in items:
            for dep_ep, lo_vk, hi_vk in preqs:
                req_bounds_on_dep[dep_ep].append((lo_vk, hi_vk))
                ep_undir_graph[ep].add(dep_ep)
                ep_undir_graph[dep_ep].add(ep)
    for ep, vk_map in rel_reqs_by_vk.items():
        for preqs in vk_map.values():
            for dep_ep, _lo, _hi in preqs:
                ep_undir_graph[ep].add(dep_ep)
                ep_undir_graph[dep_ep].add(ep)

    # 3. Precompute per-advisory 16-bucket tables & per-(eco, pkg) 1D difference-array coverage
    const_g0 = _CONST_G0
    p_g0 = _P_G0
    exp_g0 = _EXP_G0
    num_buckets = HORIZON_DAYS + 2

    adv_fast_tbl: dict[str, tuple[int, bool, tuple[float, ...], tuple[float, ...], tuple[str, str]]] = {}
    adv_list: list[tuple[int, tuple[str, str], int, int, bool, float, float, list[tuple[int, int]]]] = []
    ep_diff_cnt: dict[tuple[str, str], list[int]] = {}
    ep_diff_g0: dict[tuple[str, str], list[float]] = {}
    ep_diff_d0: dict[tuple[str, str], list[float]] = {}

    for adv in advisories:
        eco = adv.get("ecosystem", "plain")
        pkg = adv["package"]
        ep = (eco, pkg)
        vks = ep_ver_keys.get(ep)
        if not vks:
            continue
        r_len = len(vks)
        sev = adv["severity"]
        lik = adv["likelihood"]
        exp_day = adv.get("exploited_day")
        is_exp = exp_day is not None and exp_day <= day

        if sev == 0:
            g0_tbl = (0.0,) * num_buckets
            d0_tbl = (0.0,) * num_buckets
        elif is_exp:
            g0_tbl = tuple(sev * exp_g0[bi] for bi in range(num_buckets))
            d0_tbl = (sev * 50.0,) + (sev * 10.0,) * (num_buckets - 1)
        else:
            p = lik / 1000.0
            g0_tbl = tuple(sev * (const_g0[bi] + p_g0[bi] * p) for bi in range(num_buckets))
            d0_tbl = (sev * 5.0,) + (float(sev),) * (num_buckets - 1)

        off = deadline_offset(sev)
        new_b_idx = (off + 1) if off < HORIZON_DAYS else _MAX_BUCKET
        new_g0 = g0_tbl[new_b_idx]
        new_d0 = d0_tbl[new_b_idx]

        raw_slices: list[tuple[int, int]] = []
        for rng in adv["ranges"]:
            lo_s = rng.get("introduced")
            hi_s = rng.get("fixed")
            lo_i = 0 if lo_s is None else bisect_left(vks, _pver(eco, lo_s))
            hi_i = r_len if hi_s is None else bisect_left(vks, _pver(eco, hi_s))
            if lo_i < hi_i:
                raw_slices.append((lo_i, hi_i))
        if len(raw_slices) > 1:
            raw_slices.sort()
            merged: list[tuple[int, int]] = []
            for lo_i, hi_i in raw_slices:
                if merged and lo_i <= merged[-1][1]:
                    if hi_i > merged[-1][1]:
                        merged[-1] = (merged[-1][0], hi_i)
                else:
                    merged.append((lo_i, hi_i))
        else:
            merged = raw_slices

        adv_idx = len(adv_list)
        adv_list.append((adv_idx, ep, sev, lik, is_exp, new_g0, new_d0, merged))
        adv_fast_tbl[adv["advisory_id"]] = (adv_idx, is_exp, g0_tbl, d0_tbl, ep)

        if merged:
            dc = ep_diff_cnt.get(ep)
            if dc is None:
                dc = [0] * (r_len + 1)
                dg = [0.0] * (r_len + 1)
                dd = [0.0] * (r_len + 1)
                ep_diff_cnt[ep] = dc
                ep_diff_g0[ep] = dg
                ep_diff_d0[ep] = dd
            else:
                dg = ep_diff_g0[ep]
                dd = ep_diff_d0[ep]
            for lo_i, hi_i in merged:
                dc[lo_i] += 1
                dc[hi_i] -= 1
                if new_g0 != 0.0:
                    dg[lo_i] += new_g0
                    dg[hi_i] -= new_g0
                if new_d0 != 0.0:
                    dd[lo_i] += new_d0
                    dd[hi_i] -= new_d0

    ep_all_cnt: dict[tuple[str, str], list[int]] = {}
    ep_all_g0: dict[tuple[str, str], list[float]] = {}
    ep_all_d0: dict[tuple[str, str], list[float]] = {}
    ep_max_clean: dict[tuple[str, str], int] = {}

    for ep, vks in ep_ver_keys.items():
        r_len = len(vks)
        dc = ep_diff_cnt.get(ep)
        if dc is None:
            ep_max_clean[ep] = r_len - 1
            ep_all_cnt[ep] = [0] * r_len
            ep_all_g0[ep] = [0.0] * r_len
            ep_all_d0[ep] = [0.0] * r_len
        else:
            dg = ep_diff_g0[ep]
            dd = ep_diff_d0[ep]
            cnt_arr = [0] * r_len
            g0_arr = [0.0] * r_len
            d0_arr = [0.0] * r_len
            ca, ga, da, mc = 0, 0.0, 0.0, -1
            for i in range(r_len):
                ca += dc[i]
                ga += dg[i]
                da += dd[i]
                cnt_arr[i] = ca
                g0_arr[i] = ga
                d0_arr[i] = da
                if ca == 0:
                    mc = i
            ep_all_cnt[ep] = cnt_arr
            ep_all_g0[ep] = g0_arr
            ep_all_d0[ep] = d0_arr
            ep_max_clean[ep] = mc

    # 4. Group today's open exposures by (did, ep)
    exps_by_dep_ep: dict[tuple[str, tuple[str, str]], list[tuple[int, int, bool, float, float]]] = defaultdict(list)
    exposed_eps_by_dep: dict[str, set[tuple[str, str]]] = defaultdict(set)
    max_b = _MAX_BUCKET
    h_days = HORIZON_DAYS
    fast_get = adv_fast_tbl.get

    for exp in exposures:
        did = exp["deployment_id"]
        if did not in today_deps:
            continue
        ft = fast_get(exp["advisory_id"])
        if ft is None:
            continue
        adv_idx, is_exp, g0_tbl, d0_tbl, ep = ft
        if ep not in dep_running[did]:
            continue
        diff = exp["fix_by"] - day
        if diff < 0:
            b_idx = 0
        elif diff >= h_days:
            b_idx = max_b
        else:
            b_idx = diff + 1
        if not is_exp and exp.get("exploited"):
            sev = adv_list[adv_idx][2]
            g0 = sev * exp_g0[b_idx]
            d0 = sev * (50.0 if b_idx == 0 else 10.0)
            eff_exp = True
        else:
            g0 = g0_tbl[b_idx]
            d0 = d0_tbl[b_idx]
            eff_exp = is_exp
        exps_by_dep_ep[(did, ep)].append((adv_idx, b_idx, eff_exp, g0, d0))
        exposed_eps_by_dep[did].add(ep)

    if not exposed_eps_by_dep:
        return []

    # 5. Precompute per-deployment running requirements and reverse-requirement indices
    #    ONLY for deployments that have at least one open exposure today!
    dep_rev_reqs: dict[str, dict[tuple[str, str], list[tuple[tuple[str, str], Any | None, Any | None]]]] = {}
    dep_nxt: dict[str, dict[tuple[str, str], int]] = {}

    for did in exposed_eps_by_dep:
        inv = dep_running[did]
        rev: dict[tuple[str, str], list[tuple[tuple[str, str], Any | None, Any | None]]] = defaultdict(list)
        nxt_map: dict[tuple[str, str], int] = {}
        for ep, cur_vk in inv.items():
            vks = ep_ver_keys.get(ep)
            if vks:
                nxt_map[ep] = bisect_right(vks, cur_vk)
            else:
                nxt_map[ep] = 0
            for req_ep, lo_vk, hi_vk in rel_reqs_by_vk.get(ep, {}).get(cur_vk, ()):
                rev[req_ep].append((ep, lo_vk, hi_vk))
        dep_rev_reqs[did] = rev
        dep_nxt[did] = nxt_map

    # 6. Per-(ep, open_sig) exact 1D sweep table cache for evaluating ANY release `r` on ANY `(did, ep)`!
    #    Returns `(per_r_net_g0, per_r_net_d0, per_r_closed_cnt, per_r_new_cnt)` for r in 0..R-1.
    eval_table_cache: dict[
        tuple[tuple[str, str], tuple[tuple[int, int, bool], ...]],
        tuple[list[float], list[float], list[int], list[int]],
    ] = {}

    def _get_ep_eval_table(
        did: str, ep: tuple[str, str]
    ) -> tuple[list[float], list[float], list[int], list[int]] | None:
        elist = exps_by_dep_ep.get((did, ep))
        if not elist:
            return None
        sig = tuple(sorted((a_i, b_i, e_f) for a_i, b_i, e_f, _g, _d in elist))
        ck = (ep, sig)
        cached = eval_table_cache.get(ck)
        if cached is not None:
            return cached
        r_len = len(ep_ver_keys[ep])
        d_hit = [0] * (r_len + 1)
        d_ag = [0.0] * (r_len + 1)
        d_ad = [0.0] * (r_len + 1)
        tot_g = 0.0
        tot_d = 0.0
        n_open = len(elist)
        for a_i, _b_i, _e_f, og0, od0 in elist:
            tot_g += og0
            tot_d += od0
            _, _, _, _, _, ng0, nd0, slices = adv_list[a_i]
            dg = og0 - ng0
            dd = od0 - nd0
            for lo_i, hi_i in slices:
                d_hit[lo_i] += 1
                d_hit[hi_i] -= 1
                if dg != 0.0:
                    d_ag[lo_i] += dg
                    d_ag[hi_i] -= dg
                if dd != 0.0:
                    d_ad[lo_i] += dd
                    d_ad[hi_i] -= dd

        all_c = ep_all_cnt[ep]
        all_g = ep_all_g0[ep]
        all_d = ep_all_d0[ep]
        out_g = [0.0] * r_len
        out_d = [0.0] * r_len
        out_cc = [0] * r_len
        out_nc = [0] * r_len
        ha, aga, ada = 0, 0.0, 0.0
        for r in range(r_len):
            ha += d_hit[r]
            aga += d_ag[r]
            ada += d_ad[r]
            out_cc[r] = n_open - ha
            out_nc[r] = all_c[r] - ha
            out_g[r] = tot_g - all_g[r] - aga
            out_d[r] = tot_d - all_d[r] - ada
        cached = (out_g, out_d, out_cc, out_nc)
        eval_table_cache[ck] = cached
        return cached

    def _eval_single_move(did: str, ep: tuple[str, str], r: int) -> tuple[float, float, int]:
        """Return (net_gain0, net_day0, closed_cnt) for moving `(did, ep)` to release `r`."""
        crit = dep_crit[did]
        tbl = _get_ep_eval_table(did, ep)
        if tbl is None:
            # Unexposed package upgraded as a co-upgrade dependency: subtract any newly opened exposure risk!
            return (-crit * ep_all_g0[ep][r], -crit * ep_all_d0[ep][r], 0)
        out_g, out_d, out_cc, _out_nc = tbl
        return (crit * out_g[r], crit * out_d[r], out_cc[r])

    def _eval_action_map(did: str, moved: dict[tuple[str, str], int]) -> tuple[float, float, int]:
        tot_g = 0.0
        tot_d = 0.0
        tot_cc = 0
        for ep, r in moved.items():
            mg, md, cc = _eval_single_move(did, ep, r)
            tot_g += mg
            tot_d += md
            tot_cc += cc
        return (tot_g, tot_d, tot_cc)

    # 7. Exact Rule-3 check for a deployment `did` with proposed upgrades `moved: dict[ep, r_idx]`
    def _first_broken(
        did: str, moved: dict[tuple[str, str], int]
    ) -> tuple[tuple[str, str], tuple[str, str], Any | None, Any | None] | None:
        inv = dep_running[did]
        rev = dep_rev_reqs[did]

        # 7a. Requirements OF every upgraded package
        for ep, r_idx in moved.items():
            for dep_ep, lo_vk, hi_vk in ep_rel_reqs[ep][r_idx]:
                if dep_ep in moved:
                    dv = ep_ver_keys[dep_ep][moved[dep_ep]]
                else:
                    dv = inv.get(dep_ep)
                if dv is None or not version_in_range(dv, lo_vk, hi_vk):
                    return (ep, dep_ep, lo_vk, hi_vk)

        # 7b. Requirements ON every upgraded package from un-upgraded running packages
        for dep_ep, r_idx in moved.items():
            dv = ep_ver_keys[dep_ep][r_idx]
            for holder_ep, lo_vk, hi_vk in rev.get(dep_ep, ()):
                if holder_ep in moved:
                    continue
                if not version_in_range(dv, lo_vk, hi_vk):
                    return (holder_ep, dep_ep, lo_vk, hi_vk)

        return None

    def _candidate_closing_releases(did: str, ep: tuple[str, str]) -> list[int]:
        """Return prioritized candidate closing release indices for `(did, ep)`.

        Includes: newest clean release, best net-gain releases, AND newest clean/closing
        release inside each requirement range placed on `ep` by any release in the fleet
        (crucial for bundle waves like `worker 2.0.0` requiring `library in [supported, newest)`!).
        """
        vks = ep_ver_keys.get(ep)
        if not vks:
            return []
        r_len = len(vks)
        nxt = dep_nxt[did].get(ep, r_len)
        if nxt >= r_len:
            return []
        tbl = _get_ep_eval_table(did, ep)
        if tbl is None:
            return []
        out_g, out_d, out_cc, out_nc = tbl

        closing_rs = [r for r in range(nxt, r_len) if out_cc[r] > 0]
        if not closing_rs:
            return []

        if len(closing_rs) <= 8:
            closing_rs.sort(key=lambda r: (-out_g[r], -out_d[r], -out_cc[r], out_nc[r], -r))
            return closing_rs

        picked: set[int] = set()
        # 1. Best overall by net gain (up to 3)
        top_by_gain = heapq.nlargest(3, closing_rs, key=lambda r: (out_g[r], out_d[r], out_cc[r], -out_nc[r], r))
        picked.update(top_by_gain)
        # 2. Oldest closing release (most conservative for upper-bounded reverse requirements)
        picked.add(closing_rs[0])
        # 3. For each distinct requirement range on `ep`, pick the best closing release inside it
        bounds = req_bounds_on_dep.get(ep)
        if bounds:
            seen_b: set[tuple[Any | None, Any | None]] = set()
            for lo_vk, hi_vk in bounds:
                if (lo_vk, hi_vk) in seen_b:
                    continue
                seen_b.add((lo_vk, hi_vk))
                lo_i = nxt if lo_vk is None else max(nxt, bisect_left(vks, lo_vk))
                hi_i = r_len if hi_vk is None else bisect_left(vks, hi_vk)
                if lo_i < hi_i:
                    best_in = None
                    best_k = None
                    for r in range(hi_i - 1, lo_i - 1, -1):
                        if out_cc[r] > 0:
                            k = (out_g[r], out_d[r], out_cc[r], -out_nc[r], r)
                            if best_k is None or k > best_k:
                                best_k = k
                                best_in = r
                    if best_in is not None:
                        picked.add(best_in)

        res = list(picked)
        res.sort(key=lambda r: (-out_g[r], -out_d[r], -out_cc[r], out_nc[r], -r))
        return res

    def _find_repair_set(
        did: str,
        seed_ep: tuple[str, str],
        seed_r: int,
        base_moved: dict[tuple[str, str], int],
        opened_nonplain: set[tuple[str, str, int]],
        budget_slots: int,
        max_visits: int = 150,
    ) -> dict[tuple[str, str], int] | None:
        """Find a valid minimal-slot upgrade set on `did` containing `seed_ep -> seed_r`
        that joins `base_moved` satisfying Rule 3 within `budget_slots` additional slots.
        """
        inv = dep_running[did]
        nxt_map = dep_nxt[did]

        def extra_slot_cost(chosen: dict[tuple[str, str], int]) -> int:
            cost = 0
            new_np: set[tuple[str, str, int]] = set()
            for ep, r in chosen.items():
                if ep in base_moved:
                    continue
                if ep[0] == "plain":
                    cost += 1
                else:
                    sk = (ep[0], ep[1], r)
                    if sk not in opened_nonplain and sk not in new_np:
                        new_np.add(sk)
                        cost += 1
            return cost

        # Fast check: does `{seed_ep: seed_r}` alone already satisfy Rule 3?
        init_chosen = {seed_ep: seed_r}
        init_cost = extra_slot_cost(init_chosen)
        if init_cost > budget_slots:
            return None
        combined0 = {**base_moved, **init_chosen} if base_moved else init_chosen
        if _first_broken(did, combined0) is None:
            return init_chosen

        # Bounded best-first / iterative-deepening search over repair actions
        # Priority: (extra_slots, num_packages, -gain_hint)
        best_solution: dict[tuple[str, str], int] | None = None
        best_sol_key: tuple[int, int, float] | None = None

        seen: set[frozenset[tuple[tuple[str, str], int]]] = set()
        visits = 0

        def _order_dep_options(dep_ep: tuple[str, str], lo_vk: Any | None, hi_vk: Any | None) -> list[int]:
            vks = ep_ver_keys.get(dep_ep)
            if not vks or dep_ep not in inv or dep_ep in base_moved:
                return []
            nxt = nxt_map.get(dep_ep, len(vks))
            lo_i = nxt if lo_vk is None else max(nxt, bisect_left(vks, lo_vk))
            hi_i = len(vks) if hi_vk is None else bisect_left(vks, hi_vk)
            if lo_i >= hi_i:
                return []
            cands = list(range(lo_i, hi_i))
            if len(cands) > 10:
                # Prefer already-opened non-plain slots, clean releases, and newest/oldest endpoints
                sub: set[int] = {cands[0], cands[-1]}
                for r in cands:
                    if dep_ep[0] != "plain" and (dep_ep[0], dep_ep[1], r) in opened_nonplain:
                        sub.add(r)
                # Newest clean release inside [lo_i, hi_i)
                all_c = ep_all_cnt[dep_ep]
                for r in range(hi_i - 1, lo_i - 1, -1):
                    if all_c[r] == 0:
                        sub.add(r)
                        break
                cands = list(sub)
            # Sort: already-opened 0-cost slots first, then clean (0 advisories), then newest
            all_c = ep_all_cnt[dep_ep]
            cands.sort(
                key=lambda r: (
                    0 if (dep_ep[0] != "plain" and (dep_ep[0], dep_ep[1], r) in opened_nonplain) else 1,
                    all_c[r],
                    -r,
                )
            )
            return cands

        def _order_holder_options(holder_ep: tuple[str, str], dep_ep: tuple[str, str], cur_dep_vk: Any | None) -> list[int]:
            vks = ep_ver_keys.get(holder_ep)
            if not vks or holder_ep not in inv or holder_ep in base_moved:
                return []
            nxt = nxt_map.get(holder_ep, len(vks))
            if nxt >= len(vks):
                return []
            direct_fix: list[int] = []
            other_fix: list[int] = []
            reqs_arr = ep_rel_reqs[holder_ep]
            for r in range(nxt, len(vks)):
                # Check if release `r` of holder_ep satisfies dep_ep at `cur_dep_vk`
                dep_req = None
                for req_e, lvk, hvk in reqs_arr[r]:
                    if req_e == dep_ep:
                        dep_req = (lvk, hvk)
                        break
                if dep_req is None or (cur_dep_vk is not None and version_in_range(cur_dep_vk, dep_req[0], dep_req[1])):
                    direct_fix.append(r)
                else:
                    other_fix.append(r)
            all_c = ep_all_cnt[holder_ep]

            def _hkey(r: int) -> tuple[int, int, int]:
                return (
                    0 if (holder_ep[0] != "plain" and (holder_ep[0], holder_ep[1], r) in opened_nonplain) else 1,
                    all_c[r],
                    -r,
                )

            direct_fix.sort(key=_hkey)
            if len(direct_fix) > 6:
                direct_fix = direct_fix[:6]
            other_fix.sort(key=_hkey)
            if len(other_fix) > 4:
                other_fix = other_fix[:4]
            return direct_fix + other_fix

        # Priority queue BFS by (cost, len(chosen), visits) so minimal-slot sets are found first!
        pq: list[tuple[int, int, int, dict[tuple[str, str], int]]] = [(init_cost, 1, 0, init_chosen)]
        seq = 0

        while pq and visits < max_visits:
            cur_cost, cur_len, _s, chosen = heapq.heappop(pq)
            if best_sol_key is not None and cur_cost > best_sol_key[0]:
                break
            fkey = frozenset(chosen.items())
            if fkey in seen:
                continue
            seen.add(fkey)
            visits += 1

            combined = {**base_moved, **chosen} if base_moved else chosen
            prob = _first_broken(did, combined)
            if prob is None:
                g0, _d0, _cc = _eval_action_map(did, chosen)
                skey = (cur_cost, cur_len, -g0)
                if best_sol_key is None or skey < best_sol_key:
                    best_sol_key = skey
                    best_solution = chosen
                continue

            holder_ep, dep_ep, lo_vk, hi_vk = prob
            cur_dep_vk = ep_ver_keys[dep_ep][combined[dep_ep]] if dep_ep in combined else inv.get(dep_ep)

            next_moves: list[tuple[tuple[str, str], int]] = []
            if dep_ep not in chosen and dep_ep not in base_moved:
                for r in _order_dep_options(dep_ep, lo_vk, hi_vk):
                    next_moves.append((dep_ep, r))
            if holder_ep not in chosen and holder_ep not in base_moved:
                for r in _order_holder_options(holder_ep, dep_ep, cur_dep_vk):
                    next_moves.append((holder_ep, r))

            for m_ep, m_r in next_moves:
                nxt_chosen = {**chosen, m_ep: m_r}
                nc = extra_slot_cost(nxt_chosen)
                if nc > budget_slots:
                    continue
                if best_sol_key is not None and nc > best_sol_key[0]:
                    continue
                seq += 1
                heapq.heappush(pq, (nc, cur_len + 1, seq, nxt_chosen))

        return best_solution

    # 8. Discover best valid Rule-3 upgrade action for every eligible exposed `(did, ep)`
    #    with connected-component memoization across deployments so cohorts share 1 search!
    candidate_actions: list[dict[str, Any]] = []
    empty_set: set[tuple[str, str, int]] = set()
    empty_dict: dict[tuple[str, str], int] = {}
    repair_cache: dict[tuple[tuple[str, str], int, tuple[tuple[tuple[str, str], Any], ...]], dict[tuple[str, str], int] | None] = {}
    comp_sig_cache: dict[tuple[str, tuple[str, str]], tuple[tuple[tuple[str, str], Any], ...]] = {}

    def _get_comp_sig(did: str, seed_ep: tuple[str, str]) -> tuple[tuple[tuple[str, str], Any], ...]:
        ck = (did, seed_ep)
        sig = comp_sig_cache.get(ck)
        if sig is not None:
            return sig
        inv = dep_running[did]
        visited = {seed_ep}
        stack = [seed_ep]
        while stack:
            cur = stack.pop()
            for nb in ep_undir_graph.get(cur, ()):
                if nb in inv and nb not in visited:
                    visited.add(nb)
                    stack.append(nb)
        sig = tuple(sorted((c_ep, inv[c_ep]) for c_ep in visited))
        for c_ep in visited:
            comp_sig_cache[(did, c_ep)] = sig
        return sig

    for did, eps in exposed_eps_by_dep.items():
        gap = dep_gap[did]
        for ep in eps:
            cand_rs = _candidate_closing_releases(did, ep)
            if not cand_rs:
                continue
            csig = _get_comp_sig(did, ep)
            best_act: tuple[tuple[float, float, int], dict[tuple[str, str], int], float, float] | None = None
            for r in cand_rs:
                rck = (ep, r, csig)
                if rck in repair_cache:
                    sol = repair_cache[rck]
                else:
                    sol = _find_repair_set(did, ep, r, empty_dict, empty_set, slots, max_visits=80)
                    repair_cache[rck] = sol
                if sol is None:
                    continue
                g0, d0, cc = _eval_action_map(did, sol)
                if cc <= 0:
                    continue
                scost = len(sol)  # upper bound on slots before cross-deployment sharing
                roi = g0 / max(1, scost)
                akey = (roi, g0, -scost)
                if best_act is None or akey > best_act[0]:
                    best_act = (akey, sol, g0, d0)
                if len(sol) == 1 and ep_all_cnt[ep][r] == 0:
                    break

            if best_act is None:
                continue
            _, sol_map, g0, d0 = best_act
            if g0 <= 0.0:
                continue

            # Compute gap-aware urgency score for this deployment's action
            # Higher urgency for sparse-window deployments (gap=7 vs gap=1)
            gap_bonus = 1.0 + 0.12 * (gap - 1)
            candidate_actions.append(
                {
                    "did": did,
                    "seed_ep": ep,
                    "moved": sol_map,
                    "gain0": g0,
                    "day0": d0,
                    "gap_score": g0 * gap_bonus,
                }
            )

    # 9. Group candidate actions by their non-plain slot signature so shared co-upgrade waves
    #    (e.g. 40 deployments upgrading `{wren/lib, wren/api, wren/worker}` together in 3 slots!)
    #    compete on their FULL AGGREGATE VALUE PER SLOT!!
    #    Each group is keyed by `group_key`:
    #      - if action has any non-plain move: `frozenset((eco, pkg, r) for (eco, pkg), r in moved if eco != "plain")`
    #        (plus deployment_id if it ALSO contains plain moves, since plain moves cost per-deployment slots)
    #      - if pure plain: `("plain", did, frozenset(moved.items()))`
    bundle_groups: dict[Any, list[dict[str, Any]]] = defaultdict(list)
    for act in candidate_actions:
        moved = act["moved"]
        np_items = frozenset((ep[0], ep[1], r) for ep, r in moved.items() if ep[0] != "plain")
        has_plain = any(ep[0] == "plain" for ep in moved)
        if np_items and not has_plain:
            gkey: Any = ("np", np_items)
        else:
            gkey = ("dep", act["did"], frozenset(moved.items()))
        bundle_groups[gkey].append(act)

    # Deduplicate same deployment within a bundle group (if two exposed packages on the same
    # deployment produced the exact same co-upgrade set, count that deployment once!)
    bundles: list[dict[str, Any]] = []
    for gkey, acts in bundle_groups.items():
        by_did: dict[str, dict[str, Any]] = {}
        for a in acts:
            did = a["did"]
            if did not in by_did or a["gain0"] > by_did[did]["gain0"]:
                by_did[did] = a
        members = list(by_did.values())
        np_slots = frozenset(
            (ep[0], ep[1], r)
            for m in members
            for ep, r in m["moved"].items()
            if ep[0] != "plain"
        )
        plain_cnt = sum(1 for m in members for ep in m["moved"] if ep[0] == "plain")
        # Deterministic sort id
        first_m = min(members, key=lambda x: x["did"])
        sort_id = (
            tuple(sorted((ep[0], ep[1], ep_ver_strs[ep][r]) for ep, r in first_m["moved"].items())),
            first_m["did"],
        )
        bundles.append(
            {
                "members": members,
                "np_slots": np_slots,
                "plain_cnt": plain_cnt,
                "sort_id": sort_id,
                "active": True,
            }
        )

    # 10. Iterative Marginal-ROI Bundle Selection (dynamically pricing opened non-plain slots at 0!)
    planned_on: dict[str, dict[tuple[str, str], int]] = defaultdict(dict)
    opened_nonplain: set[tuple[str, str, int]] = set()
    used_slots = 0

    total_est_slots = sum(len(b["np_slots"]) + b["plain_cnt"] for b in bundles)
    use_gap_weight = total_est_slots <= slots * 2.5

    # Bound active bundle pool on very large fleets to keep O(slots * B) tightly bounded
    max_bundles = max(slots * 4 + 50, 300)
    if len(bundles) > max_bundles:
        def _raw_roi(b: dict[str, Any]) -> float:
            c = max(1, len(b["np_slots"]) + b["plain_cnt"])
            s = sum(m["gap_score"] if use_gap_weight else m["gain0"] for m in b["members"])
            return s / c
        bundles = heapq.nlargest(max_bundles, bundles, key=_raw_roi)

    while used_slots < slots:
        best_b: tuple[tuple[float, float, int, Any], int, list[dict[str, Any]], int, set[tuple[str, str, int]]] | None = None
        rem_slots = slots - used_slots

        for b_idx, b in enumerate(bundles):
            if not b["active"]:
                continue
            # Filter to members that still add value and are compatible with `planned_on[did]`
            valid_members: list[dict[str, Any]] = []
            tot_score = 0.0
            tot_d0 = 0.0
            new_np: set[tuple[str, str, int]] = set()
            plain_add = 0

            for m in b["members"]:
                did = m["did"]
                cur_plan = planned_on.get(did)
                moved = m["moved"]
                if cur_plan:
                    # Check compatibility: no package moved to a different version
                    conflict = False
                    adds_new = False
                    for ep, r in moved.items():
                        prev_r = cur_plan.get(ep)
                        if prev_r is not None:
                            if prev_r != r:
                                conflict = True
                                break
                        else:
                            adds_new = True
                    if conflict or not adds_new:
                        continue
                    combined = {**cur_plan, **moved}
                    if _first_broken(did, combined) is not None:
                        continue
                    # Compute marginal gain of the newly added moves only
                    delta_moved = {ep: r for ep, r in moved.items() if ep not in cur_plan}
                    mg, md, _cc = _eval_action_map(did, delta_moved)
                    if mg <= 0.0:
                        continue
                    ms = mg * (1.0 + 0.12 * (dep_gap[did] - 1)) if use_gap_weight else mg
                    for ep, r in delta_moved.items():
                        if ep[0] == "plain":
                            plain_add += 1
                        else:
                            sk = (ep[0], ep[1], r)
                            if sk not in opened_nonplain:
                                new_np.add(sk)
                    valid_members.append({"did": did, "moved": delta_moved})
                    tot_score += ms
                    tot_d0 += md
                else:
                    for ep, r in moved.items():
                        if ep[0] == "plain":
                            plain_add += 1
                        else:
                            sk = (ep[0], ep[1], r)
                            if sk not in opened_nonplain:
                                new_np.add(sk)
                    valid_members.append(m)
                    tot_score += m["gap_score"] if use_gap_weight else m["gain0"]
                    tot_d0 += m["day0"]

            if not valid_members:
                b["active"] = False
                continue

            m_cost = len(new_np) + plain_add
            if m_cost > rem_slots:
                continue

            # Marginal ROI: 0-cost free piggybacks get infinite ROI and are taken immediately!
            roi = float("inf") if m_cost == 0 else (tot_score / m_cost)
            # Negative sort_id tie-break isn't directly reversible, use tuple with positive comparison
            bkey = (roi, tot_score, tot_d0, -m_cost)
            if best_b is None or bkey > best_b[0] or (bkey == best_b[0] and b["sort_id"] < bundles[best_b[1]]["sort_id"]):
                best_b = (bkey, b_idx, valid_members, m_cost, new_np)

        if best_b is None:
            break

        _, chosen_idx, v_members, m_cost, new_np = best_b
        bundles[chosen_idx]["active"] = False
        for vm in v_members:
            did = vm["did"]
            planned_on[did].update(vm["moved"])
        opened_nonplain.update(new_np)
        used_slots += m_cost

    # 11. Exact Rule-4 Backfill: if `used_slots < slots`, ensure NO valid single-deployment
    #     upgrade set satisfying Rule 3 within remaining slots can close any still-open exposure!
    if used_slots < slots:
        # Order all remaining un-upgraded exposed `(did, ep)` by highest immediate day-0 risk first
        rem_exposed: list[tuple[float, str, tuple[str, str]]] = []
        for did, eps in exposed_eps_by_dep.items():
            cur_plan = planned_on.get(did, empty_dict)
            crit = dep_crit[did]
            for ep in eps:
                if ep in cur_plan:
                    continue
                elist = exps_by_dep_ep[(did, ep)]
                w_sum = crit * sum(d0 for _, _, _, _, d0 in elist)
                rem_exposed.append((-w_sum, did, ep))
        rem_exposed.sort(key=lambda x: (x[0], x[1], x[2]))

        # Keep walking until a full pass adds nothing or `used_slots == slots`
        changed = True
        while changed and used_slots < slots:
            changed = False
            for _nw, did, ep in rem_exposed:
                if used_slots >= slots:
                    break
                cur_plan = planned_on[did]
                if ep in cur_plan:
                    continue
                rem_slots = slots - used_slots
                # Check ALL closing releases of `ep` (not just pruned top-k) for 100% Rule 4 completeness!
                vks = ep_ver_keys.get(ep)
                if not vks:
                    continue
                nxt = dep_nxt[did].get(ep, len(vks))
                tbl = _get_ep_eval_table(did, ep)
                if tbl is None:
                    continue
                out_g, out_d, out_cc, out_nc = tbl
                all_closing = [r for r in range(nxt, len(vks)) if out_cc[r] > 0]
                if not all_closing:
                    continue
                all_closing.sort(key=lambda r: (-out_g[r], -out_d[r], -out_cc[r], out_nc[r], -r))

                best_fill: tuple[tuple[int, float, int], dict[tuple[str, str], int]] | None = None
                for r in all_closing:
                    sol = _find_repair_set(did, ep, r, cur_plan, opened_nonplain, rem_slots, max_visits=250)
                    if sol is None:
                        continue
                    # Compute exact marginal slot cost
                    new_np_fill: set[tuple[str, str, int]] = set()
                    p_fill = 0
                    for s_ep, s_r in sol.items():
                        if s_ep in cur_plan:
                            continue
                        if s_ep[0] == "plain":
                            p_fill += 1
                        else:
                            sk = (s_ep[0], s_ep[1], s_r)
                            if sk not in opened_nonplain:
                                new_np_fill.add(sk)
                    mc = len(new_np_fill) + p_fill
                    if mc > rem_slots:
                        continue
                    fg0, _, _ = _eval_action_map(did, sol)
                    fkey = (mc, -fg0, len(sol))
                    if best_fill is None or fkey < best_fill[0]:
                        best_fill = (fkey, sol)
                    if mc == 0 and fg0 >= 0.0:
                        break

                if best_fill is not None:
                    sol = best_fill[1]
                    for s_ep, s_r in sol.items():
                        if s_ep not in cur_plan:
                            cur_plan[s_ep] = s_r
                            if s_ep[0] == "plain":
                                used_slots += 1
                            else:
                                sk = (s_ep[0], s_ep[1], s_r)
                                if sk not in opened_nonplain:
                                    opened_nonplain.add(sk)
                                    used_slots += 1
                    changed = True

    # 12. Emit final upgrades in deterministic order using exact released version spellings
    upgrades: list[dict[str, str]] = []
    for did in sorted(planned_on):
        for ep in sorted(planned_on[did]):
            r_idx = planned_on[did][ep]
            upgrades.append(
                {
                    "deployment_id": did,
                    "ecosystem": ep[0],
                    "package": ep[1],
                    "version": ep_ver_strs[ep][r_idx],
                }
            )
    return upgrades


# ---------------------------------------------------------------------------
# Fast No-Requires Path (Preserves Stage 2 Ultra-Fast 1D Sweep & Horizon Solver)
# ---------------------------------------------------------------------------

def _choose_no_requires(
    day: int,
    slots: int,
    deployments: list[dict[str, Any]],
    releases: list[dict[str, Any]],
    advisories: list[dict[str, Any]],
    exposures: list[dict[str, Any]],
) -> list[dict[str, str]]:
    dow = day % 7
    use_horizon_solver = (slots <= HORIZON_MAX_SLOTS) and (len(exposures) <= HORIZON_MAX_EXPOSURES)

    ver_cache: dict[tuple[str, str], Any] = {}

    def _pver(eco: str, v_str: str) -> Any:
        ck = (eco, v_str)
        vk = ver_cache.get(ck)
        if vk is None:
            vk = _ver_key(eco, v_str)
            ver_cache[ck] = vk
        return vk

    dep_crit: dict[str, int] = {}
    dep_windows: dict[str, set[int]] = {}
    today_dep_ids: set[str] = set()
    dep_pkg_ver: dict[tuple[str, str, str], Any] = {}

    for dep in deployments:
        did = dep["deployment_id"]
        wins = set(dep["windows"])
        in_today = dow in wins
        if in_today:
            today_dep_ids.add(did)
        if not use_horizon_solver and not in_today:
            continue
        dep_crit[did] = dep["criticality"]
        dep_windows[did] = wins
        for pkg_entry in dep.get("packages", ()):
            eco = pkg_entry.get("ecosystem", "plain")
            pkg = pkg_entry["package"]
            dep_pkg_ver[(did, eco, pkg)] = _pver(eco, pkg_entry["version"])

    if not today_dep_ids:
        return []

    rels_by_ep: dict[tuple[str, str], list[tuple[Any, str]]] = defaultdict(list)
    seen_rel: set[tuple[str, str, Any]] = set()
    for rel in releases:
        if rel.get("yanked") or rel.get("yanked_day") is not None:
            continue
        eco = rel.get("ecosystem", "plain")
        pkg = rel["package"]
        v_str = rel["version"]
        vk = _pver(eco, v_str)
        rkey = (eco, pkg, vk)
        if rkey in seen_rel:
            continue
        seen_rel.add(rkey)
        rels_by_ep[(eco, pkg)].append((vk, v_str))

    ep_ver_keys: dict[tuple[str, str], list[Any]] = {}
    ep_ver_strs: dict[tuple[str, str], list[str]] = {}
    for ep, items in rels_by_ep.items():
        items.sort(key=lambda x: x[0])
        ep_ver_keys[ep] = [x[0] for x in items]
        ep_ver_strs[ep] = [x[1] for x in items]

    adv_fast_tbl: dict[str, tuple[int, bool, tuple[float, ...], tuple[float, ...], tuple[str, str]]] = {}
    adv_list: list[tuple[int, tuple[str, str], int, int, bool, float, float, int, list[tuple[int, int]]]] = []
    ep_adv_indices: dict[tuple[str, str], list[int]] = defaultdict(list)

    ep_diff_cnt: dict[tuple[str, str], list[int]] = {}
    ep_diff_g0: dict[tuple[str, str], list[float]] = {}
    ep_diff_d0: dict[tuple[str, str], list[float]] = {}

    const_g0 = _CONST_G0
    p_g0 = _P_G0
    exp_g0 = _EXP_G0
    num_buckets = HORIZON_DAYS + 2

    for adv in advisories:
        eco = adv.get("ecosystem", "plain")
        pkg = adv["package"]
        ep = (eco, pkg)
        vks = ep_ver_keys.get(ep)
        if not vks:
            continue
        r_len = len(vks)
        sev = adv["severity"]
        lik = adv["likelihood"]
        exp_day = adv.get("exploited_day")
        is_exp = exp_day is not None and exp_day <= day

        if sev == 0:
            g0_tbl = (0.0,) * num_buckets
            d0_tbl = (0.0,) * num_buckets
        elif is_exp:
            g0_tbl = tuple(sev * exp_g0[bi] for bi in range(num_buckets))
            d0_tbl = (sev * 50.0,) + (sev * 10.0,) * (num_buckets - 1)
        else:
            p = lik / 1000.0
            g0_tbl = tuple(sev * (const_g0[bi] + p_g0[bi] * p) for bi in range(num_buckets))
            d0_tbl = (sev * 5.0,) + (float(sev),) * (num_buckets - 1)

        off = deadline_offset(sev)
        new_b_idx = (off + 1) if off < HORIZON_DAYS else _MAX_BUCKET
        new_g0 = g0_tbl[new_b_idx]
        new_d0 = d0_tbl[new_b_idx]

        raw_slices: list[tuple[int, int]] = []
        for rng in adv["ranges"]:
            lo_str = rng.get("introduced")
            hi_str = rng.get("fixed")
            lo_i = 0 if lo_str is None else bisect_left(vks, _pver(eco, lo_str))
            hi_i = r_len if hi_str is None else bisect_left(vks, _pver(eco, hi_str))
            if lo_i < hi_i:
                raw_slices.append((lo_i, hi_i))

        if len(raw_slices) > 1:
            raw_slices.sort()
            merged: list[tuple[int, int]] = []
            for lo_i, hi_i in raw_slices:
                if merged and lo_i <= merged[-1][1]:
                    if hi_i > merged[-1][1]:
                        merged[-1] = (merged[-1][0], hi_i)
                else:
                    merged.append((lo_i, hi_i))
        else:
            merged = raw_slices

        adv_idx = len(adv_list)
        rec = (adv_idx, ep, sev, lik, is_exp, new_g0, new_d0, new_b_idx, merged)
        adv_list.append(rec)
        aid = adv["advisory_id"]
        adv_fast_tbl[aid] = (adv_idx, is_exp, g0_tbl, d0_tbl, ep)
        ep_adv_indices[ep].append(adv_idx)

        if merged:
            dc = ep_diff_cnt.get(ep)
            if dc is None:
                dc = [0] * (r_len + 1)
                dg = [0.0] * (r_len + 1)
                dd = [0.0] * (r_len + 1)
                ep_diff_cnt[ep] = dc
                ep_diff_g0[ep] = dg
                ep_diff_d0[ep] = dd
            else:
                dg = ep_diff_g0[ep]
                dd = ep_diff_d0[ep]
            for lo_i, hi_i in merged:
                dc[lo_i] += 1
                dc[hi_i] -= 1
                if new_g0 != 0.0:
                    dg[lo_i] += new_g0
                    dg[hi_i] -= new_g0
                if new_d0 != 0.0:
                    dd[lo_i] += new_d0
                    dd[hi_i] -= new_d0

    ep_all_cnt: dict[tuple[str, str], list[int]] = {}
    ep_all_g0: dict[tuple[str, str], list[float]] = {}
    ep_all_d0: dict[tuple[str, str], list[float]] = {}
    ep_max_clean: dict[tuple[str, str], int] = {}

    for ep, vks in ep_ver_keys.items():
        r_len = len(vks)
        dc = ep_diff_cnt.get(ep)
        if dc is None:
            ep_max_clean[ep] = r_len - 1
            ep_all_cnt[ep] = [0] * r_len
            ep_all_g0[ep] = [0.0] * r_len
            ep_all_d0[ep] = [0.0] * r_len
        else:
            dg = ep_diff_g0[ep]
            dd = ep_diff_d0[ep]
            cnt_arr = [0] * r_len
            g0_arr = [0.0] * r_len
            d0_arr = [0.0] * r_len
            c_acc = 0
            g_acc = 0.0
            d_acc = 0.0
            max_clean = -1
            for i in range(r_len):
                c_acc += dc[i]
                g_acc += dg[i]
                d_acc += dd[i]
                cnt_arr[i] = c_acc
                g0_arr[i] = g_acc
                d0_arr[i] = d_acc
                if c_acc == 0:
                    max_clean = i
            ep_all_cnt[ep] = cnt_arr
            ep_all_g0[ep] = g0_arr
            ep_all_d0[ep] = d0_arr
            ep_max_clean[ep] = max_clean

    dep_clean_acc: dict[str, dict[tuple[str, str], list[Any]]] = {}
    dep_unclean_acc: dict[str, dict[tuple[str, str], tuple[int, list[tuple[int, int, bool, float, float]]]]] = {}
    clean_exps_for_horizon: dict[tuple[str, str, str], list[tuple[int, int, bool]]] = defaultdict(list)
    has_any_upgradeable = False

    for (did, eco, pkg), cur_vk in dep_pkg_ver.items():
        ep = (eco, pkg)
        vks = ep_ver_keys.get(ep)
        if not vks:
            continue
        nxt = bisect_right(vks, cur_vk)
        if nxt >= len(vks):
            continue
        has_any_upgradeable = True
        mc = ep_max_clean[ep]
        if mc >= nxt:
            dmap = dep_clean_acc.get(did)
            if dmap is None:
                dmap = {}
                dep_clean_acc[did] = dmap
            dmap[ep] = [mc, 0.0, 0.0, 0, nxt]
        else:
            umap = dep_unclean_acc.get(did)
            if umap is None:
                umap = {}
                dep_unclean_acc[did] = umap
            umap[ep] = (nxt, [])

    if not has_any_upgradeable:
        return []

    max_b = _MAX_BUCKET
    h_days = HORIZON_DAYS
    fast_get = adv_fast_tbl.get
    clean_dep_get = dep_clean_acc.get
    unclean_dep_get = dep_unclean_acc.get

    if not use_horizon_solver and not dep_unclean_acc:
        prev_did: Any = None
        dmap_cur: Any = None
        prev_ep: Any = None
        acc_cur: Any = None
        for exp in exposures:
            did = exp["deployment_id"]
            if did != prev_did:
                prev_did = did
                dmap_cur = clean_dep_get(did)
                prev_ep = None
                acc_cur = None
            if dmap_cur is None:
                continue
            ft = fast_get(exp["advisory_id"])
            if ft is None:
                continue
            ep = ft[4]
            if ep is not prev_ep:
                prev_ep = ep
                acc_cur = dmap_cur.get(ep)
            if acc_cur is None:
                continue
            diff = exp["fix_by"] - day
            if diff < 0:
                b_idx = 0
            elif diff >= h_days:
                b_idx = max_b
            else:
                b_idx = diff + 1
            if not ft[1] and exp["exploited"]:
                sev = adv_list[ft[0]][2]
                acc_cur[1] += sev * exp_g0[b_idx]
                acc_cur[2] += sev * (50.0 if b_idx == 0 else 10.0)
            else:
                acc_cur[1] += ft[2][b_idx]
                acc_cur[2] += ft[3][b_idx]
            acc_cur[3] += 1
    else:
        for exp in exposures:
            did = exp["deployment_id"]
            ft = fast_get(exp["advisory_id"])
            if ft is None:
                continue
            adv_idx, is_exp, g0_tbl, d0_tbl, ep = ft
            dmap = clean_dep_get(did)
            acc = dmap.get(ep) if dmap is not None else None
            if acc is not None:
                diff = exp["fix_by"] - day
                if diff < 0:
                    b_idx = 0
                elif diff >= h_days:
                    b_idx = max_b
                else:
                    b_idx = diff + 1
                if not is_exp and exp.get("exploited"):
                    sev = adv_list[adv_idx][2]
                    acc[1] += sev * exp_g0[b_idx]
                    acc[2] += sev * (50.0 if b_idx == 0 else 10.0)
                    eff_exp = True
                else:
                    acc[1] += g0_tbl[b_idx]
                    acc[2] += d0_tbl[b_idx]
                    eff_exp = is_exp
                acc[3] += 1
                if use_horizon_solver:
                    clean_exps_for_horizon[(did, ep[0], ep[1])].append((adv_idx, b_idx, eff_exp))
            else:
                umap = unclean_dep_get(did)
                if umap is None:
                    continue
                uentry = umap.get(ep)
                if uentry is None:
                    continue
                diff = exp["fix_by"] - day
                if diff < 0:
                    b_idx = 0
                elif diff >= h_days:
                    b_idx = max_b
                else:
                    b_idx = diff + 1
                if not is_exp and exp.get("exploited"):
                    sev = adv_list[adv_idx][2]
                    g0 = sev * exp_g0[b_idx]
                    d0 = sev * (50.0 if b_idx == 0 else 10.0)
                    eff_exp = True
                else:
                    g0 = g0_tbl[b_idx]
                    d0 = d0_tbl[b_idx]
                    eff_exp = is_exp
                uentry[1].append((adv_idx, b_idx, eff_exp, g0, d0))

    unclean_per_r_cache: dict[
        tuple[tuple[str, str], tuple[tuple[int, int, bool], ...]],
        tuple[
            list[tuple[tuple[int, int, int, int, int], int, float, float, int, int] | None],
            list[tuple[int, float, float, int, int] | None],
        ],
    ] = {}

    def _get_unclean_tables(
        ep: tuple[str, str],
        u_list: list[tuple[int, int, bool, float, float]],
    ) -> tuple[
        list[tuple[tuple[int, int, int, int, int], int, float, float, int, int] | None],
        list[tuple[int, float, float, int, int] | None],
    ]:
        sig_items = sorted((a_i, b_i, e_f) for a_i, b_i, e_f, _g, _d in u_list)
        ck = (ep, tuple(sig_items))
        entry = unclean_per_r_cache.get(ck)
        if entry is not None:
            return entry

        r_len = len(ep_ver_keys[ep])
        d_hit = [0] * (r_len + 1)
        d_adj_g0 = [0.0] * (r_len + 1)
        d_adj_d0 = [0.0] * (r_len + 1)
        tot_open_g0 = 0.0
        tot_open_d0 = 0.0
        n_open = len(u_list)

        for a_i, _b_i, _e_f, og0, od0 in u_list:
            tot_open_g0 += og0
            tot_open_d0 += od0
            _ai, _ap, _sv, _lk, _ie, ng0, nd0, _nb, slices = adv_list[a_i]
            dg = og0 - ng0
            dd = od0 - nd0
            for lo_i, hi_i in slices:
                d_hit[lo_i] += 1
                d_hit[hi_i] -= 1
                if dg != 0.0:
                    d_adj_g0[lo_i] += dg
                    d_adj_g0[hi_i] -= dg
                if dd != 0.0:
                    d_adj_d0[lo_i] += dd
                    d_adj_d0[hi_i] -= dd

        all_cnt = ep_all_cnt[ep]
        all_g0 = ep_all_g0[ep]
        all_d0 = ep_all_d0[ep]

        hit_acc = 0
        ag_acc = 0.0
        ad_acc = 0.0
        per_r: list[tuple[tuple[int, int, int, int, int], int, float, float, int, int] | None] = [None] * r_len

        for r in range(r_len):
            hit_acc += d_hit[r]
            ag_acc += d_adj_g0[r]
            ad_acc += d_adj_d0[r]
            closed_c = n_open - hit_acc
            if closed_c <= 0:
                continue
            new_c = all_cnt[r] - hit_acc
            ug0 = tot_open_g0 - all_g0[r] - ag_acc
            ud0 = tot_open_d0 - all_d0[r] - ad_acc
            skey = (int(ug0 * 1_000_000.0), int(ud0 * 1_000_000.0), closed_c, -new_c, r)
            per_r[r] = (skey, r, ug0, ud0, closed_c, new_c)

        suffix_best: list[tuple[int, float, float, int, int] | None] = [None] * r_len
        best_so_far: tuple[tuple[int, int, int, int, int], int, float, float, int, int] | None = None
        for r in range(r_len - 1, -1, -1):
            cand = per_r[r]
            if cand is not None and (best_so_far is None or cand[0] > best_so_far[0]):
                best_so_far = cand
            if best_so_far is not None:
                _, br, bug0, bud0, bcc, bnc = best_so_far
                suffix_best[r] = (br, bug0, bud0, bcc, bnc)

        entry = (per_r, suffix_best)
        unclean_per_r_cache[ck] = entry
        return entry

    plain_today_jobs: list[dict[str, Any]] = []
    plain_positive_jobs: list[dict[str, Any]] = []
    nonplain_today_by_ep: dict[tuple[str, str], list[dict[str, Any]]] = defaultdict(list)
    nonplain_future_by_ep: dict[tuple[str, str], list[dict[str, Any]]] = defaultdict(list)

    for did, dmap in dep_clean_acc.items():
        crit = dep_crit[did]
        eligible_today = did in today_dep_ids
        wins = dep_windows[did]
        for ep, acc in dmap.items():
            cnt = acc[3]
            if cnt == 0:
                continue
            eco, pkg = ep
            target_idx = acc[0]
            nxt = acc[4]
            net_g0 = crit * acc[1]
            net_d0 = crit * acc[2]
            ver_str = ep_ver_strs[ep][target_idx]
            ver_key = ep_ver_keys[ep][target_idx]
            open_recs = clean_exps_for_horizon.get((did, eco, pkg)) if use_horizon_solver else None

            rec_item = {
                "deployment_id": did,
                "ecosystem": eco,
                "package": pkg,
                "version": ver_str,
                "target_idx": target_idx,
                "nxt": nxt,
                "criticality": crit,
                "windows_set": wins,
                "eligible_today": eligible_today,
                "gain0": net_g0,
                "day0": net_d0,
                "score_key": (int(net_g0 * 1_000_000.0), int(net_d0 * 1_000_000.0), cnt, 0, ver_key),
                "is_clean": True,
                "per_r": None,
                "open_records": open_recs,
                "sort_id": ("plain", did, pkg),
            }
            if eco == "plain":
                if eligible_today:
                    plain_today_jobs.append(rec_item)
                if net_g0 > 0.0:
                    plain_positive_jobs.append(rec_item)
            else:
                if eligible_today:
                    nonplain_today_by_ep[ep].append(rec_item)
                elif use_horizon_solver and net_g0 > 0.0:
                    nonplain_future_by_ep[ep].append(rec_item)

    for did, umap in dep_unclean_acc.items():
        crit = dep_crit[did]
        eligible_today = did in today_dep_ids
        wins = dep_windows[did]
        for ep, (nxt, u_list) in umap.items():
            if not u_list:
                continue
            eco, pkg = ep
            per_r, suffix_best = _get_unclean_tables(ep, u_list)
            cached = suffix_best[nxt]
            if cached is None:
                continue
            target_idx, unit_g0, unit_d0, closed_c, new_c = cached
            net_g0 = crit * unit_g0
            net_d0 = crit * unit_d0
            ver_str = ep_ver_strs[ep][target_idx]
            ver_key = ep_ver_keys[ep][target_idx]
            open_recs = [(a_i, b_i, e_f) for a_i, b_i, e_f, _g, _d in u_list] if use_horizon_solver else None

            rec_item = {
                "deployment_id": did,
                "ecosystem": eco,
                "package": pkg,
                "version": ver_str,
                "target_idx": target_idx,
                "nxt": nxt,
                "criticality": crit,
                "windows_set": wins,
                "eligible_today": eligible_today,
                "gain0": net_g0,
                "day0": net_d0,
                "score_key": (int(net_g0 * 1_000_000.0), int(net_d0 * 1_000_000.0), closed_c, -new_c, ver_key),
                "is_clean": False,
                "per_r": per_r,
                "open_records": open_recs,
                "sort_id": ("plain", did, pkg),
            }
            if eco == "plain":
                if eligible_today:
                    plain_today_jobs.append(rec_item)
                if net_g0 > 0.0:
                    plain_positive_jobs.append(rec_item)
            else:
                if eligible_today:
                    nonplain_today_by_ep[ep].append(rec_item)
                elif use_horizon_solver and net_g0 > 0.0:
                    nonplain_future_by_ep[ep].append(rec_item)

    if not plain_today_jobs and not nonplain_today_by_ep:
        return []

    def _member_eval_at_target(m: dict[str, Any], target_idx: int) -> tuple[float, float, int, int] | None:
        if target_idx < m["nxt"]:
            return None
        if m["is_clean"]:
            if target_idx == m["target_idx"] or ep_all_cnt[(m["ecosystem"], m["package"])][target_idx] == 0:
                return (m["gain0"], m["day0"], m["score_key"][2], 0)
            return None
        cand = m["per_r"][target_idx]
        if cand is None:
            return None
        _, _, ug0, ud0, cc, nc = cand
        crit = m["criticality"]
        return (crit * ug0, crit * ud0, cc, nc)

    bundle_today_jobs: list[dict[str, Any]] = []
    nonplain_leftover_today: list[dict[str, Any]] = []

    for ep, members in nonplain_today_by_ep.items():
        eco, pkg = ep
        v_strs = ep_ver_strs[ep]
        v_keys = ep_ver_keys[ep]

        distinct_targets = {m["target_idx"] for m in members}
        if len(distinct_targets) == 1:
            t_idx = next(iter(distinct_targets))
            pos_members = [m for m in members if m["gain0"] > 0.0]
            nonpos_members = [m for m in members if m["gain0"] <= 0.0]
            if pos_members:
                tot_g0 = sum(m["gain0"] for m in pos_members)
                tot_d0 = sum(m["day0"] for m in pos_members)
                bundle_today_jobs.append(
                    {
                        "is_bundle": True,
                        "ecosystem": eco,
                        "package": pkg,
                        "target_idx": t_idx,
                        "version": v_strs[t_idx],
                        "members": pos_members,
                        "nonpos_piggyback": nonpos_members,
                        "gain0": tot_g0,
                        "day0": tot_d0,
                        "eligible_today": True,
                        "sort_id": (eco, pkg, v_strs[t_idx]),
                        "score_key": (int(tot_g0 * 1_000_000.0), int(tot_d0 * 1_000_000.0), len(pos_members), 0, v_keys[t_idx]),
                    }
                )
            else:
                nonplain_leftover_today.extend(nonpos_members)
            continue

        unclaimed = [m for m in members if m["gain0"] > 0.0]
        nonpos_pool = [m for m in members if m["gain0"] <= 0.0]
        cand_targets = sorted(distinct_targets, reverse=True)

        while unclaimed:
            best_bundle: tuple[tuple[int, int, int, int], int, list[tuple[dict[str, Any], float, float]]] | None = None
            for t_idx in cand_targets:
                covered: list[tuple[dict[str, Any], float, float]] = []
                tot_g0 = 0.0
                tot_d0 = 0.0
                for m in unclaimed:
                    ev = _member_eval_at_target(m, t_idx)
                    if ev is not None and ev[0] > 0.0:
                        covered.append((m, ev[0], ev[1]))
                        tot_g0 += ev[0]
                        tot_d0 += ev[1]
                if not covered:
                    continue
                bkey = (int(tot_g0 * 1_000_000.0), int(tot_d0 * 1_000_000.0), len(covered), t_idx)
                if best_bundle is None or bkey > best_bundle[0]:
                    best_bundle = (bkey, t_idx, covered)

            if best_bundle is None:
                break

            _, chosen_t, covered_list = best_bundle
            claimed_dids = {m["deployment_id"] for m, _, _ in covered_list}
            bundle_members: list[dict[str, Any]] = []
            tot_g0 = 0.0
            tot_d0 = 0.0
            for m, mg0, md0 in covered_list:
                m_copy = dict(m)
                m_copy["target_idx"] = chosen_t
                m_copy["version"] = v_strs[chosen_t]
                m_copy["gain0"] = mg0
                m_copy["day0"] = md0
                bundle_members.append(m_copy)
                tot_g0 += mg0
                tot_d0 += md0

            piggy: list[dict[str, Any]] = []
            still_nonpos: list[dict[str, Any]] = []
            for nm in nonpos_pool:
                ev = _member_eval_at_target(nm, chosen_t)
                if ev is not None and ev[0] >= 0.0:
                    nm_copy = dict(nm)
                    nm_copy["target_idx"] = chosen_t
                    nm_copy["version"] = v_strs[chosen_t]
                    piggy.append(nm_copy)
                else:
                    still_nonpos.append(nm)
            nonpos_pool = still_nonpos

            bundle_today_jobs.append(
                {
                    "is_bundle": True,
                    "ecosystem": eco,
                    "package": pkg,
                    "target_idx": chosen_t,
                    "version": v_strs[chosen_t],
                    "members": bundle_members,
                    "nonpos_piggyback": piggy,
                    "gain0": tot_g0,
                    "day0": tot_d0,
                    "eligible_today": True,
                    "sort_id": (eco, pkg, v_strs[chosen_t]),
                    "score_key": (int(tot_g0 * 1_000_000.0), int(tot_d0 * 1_000_000.0), len(bundle_members), 0, v_keys[chosen_t]),
                }
            )
            unclaimed = [m for m in unclaimed if m["deployment_id"] not in claimed_dids]

        nonplain_leftover_today.extend(nonpos_pool)

    leftover_slots_needed = len({(m["ecosystem"], m["package"], m["target_idx"]) for m in nonplain_leftover_today})
    total_today_slots_if_all = len(plain_today_jobs) + len(bundle_today_jobs) + leftover_slots_needed

    if total_today_slots_if_all <= slots:
        upgrades: list[dict[str, str]] = []
        used_dep_ep: set[tuple[str, str, str]] = set()
        for b in sorted(bundle_today_jobs, key=lambda x: (-x["gain0"], x["sort_id"])):
            for m in b["members"] + b["nonpos_piggyback"]:
                key = (m["deployment_id"], b["ecosystem"], b["package"])
                if key not in used_dep_ep:
                    used_dep_ep.add(key)
                    upgrades.append({"deployment_id": m["deployment_id"], "ecosystem": b["ecosystem"], "package": b["package"], "version": b["version"]})
        for j in sorted(plain_today_jobs, key=lambda x: (-x["gain0"], x["deployment_id"], x["package"])):
            key = (j["deployment_id"], "plain", j["package"])
            if key not in used_dep_ep:
                used_dep_ep.add(key)
                upgrades.append({"deployment_id": j["deployment_id"], "ecosystem": "plain", "package": j["package"], "version": j["version"]})
        for m in sorted(nonplain_leftover_today, key=lambda x: (-x["score_key"][0], x["deployment_id"], x["ecosystem"], x["package"])):
            key = (m["deployment_id"], m["ecosystem"], m["package"])
            if key not in used_dep_ep:
                used_dep_ep.add(key)
                upgrades.append({"deployment_id": m["deployment_id"], "ecosystem": m["ecosystem"], "package": m["package"], "version": m["version"]})
        return upgrades

    chosen_upgrades: list[dict[str, str]] = []
    chosen_dep_ep: set[tuple[str, str, str]] = set()
    opened_nonplain_targets: set[tuple[str, str, int]] = set()
    used_slots = 0

    def _emit_bundle(b: dict[str, Any]) -> None:
        nonlocal used_slots
        eco, pkg, t_idx, ver = b["ecosystem"], b["package"], b["target_idx"], b["version"]
        added_any = False
        for m in b["members"]:
            k = (m["deployment_id"], eco, pkg)
            if k not in chosen_dep_ep:
                chosen_dep_ep.add(k)
                chosen_upgrades.append({"deployment_id": m["deployment_id"], "ecosystem": eco, "package": pkg, "version": ver})
                added_any = True
        for m in b["nonpos_piggyback"]:
            k = (m["deployment_id"], eco, pkg)
            if k not in chosen_dep_ep and m["gain0"] >= 0.0:
                chosen_dep_ep.add(k)
                chosen_upgrades.append({"deployment_id": m["deployment_id"], "ecosystem": eco, "package": pkg, "version": ver})
                added_any = True
        if added_any:
            slot_key = (eco, pkg, t_idx)
            if slot_key not in opened_nonplain_targets:
                opened_nonplain_targets.add(slot_key)
                used_slots += 1

    def _emit_plain(j: dict[str, Any]) -> None:
        nonlocal used_slots
        k = (j["deployment_id"], "plain", j["package"])
        if k not in chosen_dep_ep:
            chosen_dep_ep.add(k)
            chosen_upgrades.append({"deployment_id": j["deployment_id"], "ecosystem": "plain", "package": j["package"], "version": j["version"]})
            used_slots += 1

    all_today_pos_slots: list[dict[str, Any]] = [j for j in plain_positive_jobs if j["eligible_today"]] + bundle_today_jobs

    if all_today_pos_slots:
        if not use_horizon_solver:
            backlog_ratio = len(all_today_pos_slots) / max(1, slots)
            gap_cache: dict[str, int] = {}

            def _dep_gap(did: str) -> int:
                g = gap_cache.get(did)
                if g is None:
                    g = min(((w - dow) % 7) or 7 for w in dep_windows[did])
                    gap_cache[did] = g
                return g

            for item in all_today_pos_slots:
                if backlog_ratio <= 2.0:
                    if item.get("is_bundle"):
                        score = sum(m["gain0"] * (1.0 + 0.08 * (_dep_gap(m["deployment_id"]) - 1)) for m in item["members"])
                    else:
                        score = item["gain0"] * (1.0 + 0.08 * (_dep_gap(item["deployment_id"]) - 1))
                else:
                    score = item["gain0"]
                item["_greedy_key"] = (-score, -item["day0"], item["sort_id"])

            if len(all_today_pos_slots) > slots * 3:
                top_items = heapq.nsmallest(slots, all_today_pos_slots, key=lambda x: x["_greedy_key"])
            else:
                all_today_pos_slots.sort(key=lambda x: x["_greedy_key"])
                top_items = all_today_pos_slots
            for item in top_items:
                if used_slots >= slots:
                    break
                if item.get("is_bundle"):
                    _emit_bundle(item)
                else:
                    _emit_plain(item)
        else:
            curve_cache: dict[tuple[int, int, bool], list[float]] = {}

            def _get_curve(a_i: int, b_i: int, e_f: bool) -> list[float]:
                k = (a_i, b_i, e_f)
                c = curve_cache.get(k)
                if c is None:
                    _, _, sev, lik, _, _, _, _, _ = adv_list[a_i]
                    c = _unit_curve(sev, e_f, lik, b_i)
                    curve_cache[k] = c
                return c

            def _member_gains_curve(m: dict[str, Any]) -> list[float]:
                open_recs = m["open_records"] or ()
                if m["is_clean"] and ep_all_cnt[(m["ecosystem"], m["package"])][m["target_idx"]] == 0:
                    closed_curves = [_get_curve(a_i, b_i, e_f) for a_i, b_i, e_f in open_recs]
                    new_curves: list[list[float]] = []
                else:
                    t_idx = m["target_idx"]
                    open_set = {a_i for a_i, _, _ in open_recs}
                    closed_curves = []
                    for a_i, b_i, e_f in open_recs:
                        slices = adv_list[a_i][8]
                        if not any(lo_i <= t_idx < hi_i for lo_i, hi_i in slices):
                            closed_curves.append(_get_curve(a_i, b_i, e_f))
                    new_curves = []
                    for a_i in ep_adv_indices.get((m["ecosystem"], m["package"]), ()):
                        if a_i in open_set:
                            continue
                        slices = adv_list[a_i][8]
                        if any(lo_i <= t_idx < hi_i for lo_i, hi_i in slices):
                            _, _, _, _, is_exp, _, _, nb_i, _ = adv_list[a_i]
                            new_curves.append(_get_curve(a_i, nb_i, is_exp))
                return _build_job_gains_curve(m["criticality"], closed_curves, new_curves, HORIZON_DAYS)

            future_jobs: list[dict[str, Any]] = [j for j in plain_positive_jobs if not j["eligible_today"]]
            for ep, f_members in nonplain_future_by_ep.items():
                eco, pkg = ep
                by_target: dict[int, list[dict[str, Any]]] = defaultdict(list)
                for fm in f_members:
                    by_target[fm["target_idx"]].append(fm)
                for t_idx, group in by_target.items():
                    union_wins: set[int] = set()
                    for gm in group:
                        union_wins.update(gm["windows_set"])
                    union_wins.discard(dow)
                    if not union_wins:
                        continue
                    future_jobs.append(
                        {
                            "is_bundle": True,
                            "ecosystem": eco,
                            "package": pkg,
                            "target_idx": t_idx,
                            "version": ep_ver_strs[ep][t_idx],
                            "members": group,
                            "nonpos_piggyback": [],
                            "windows_set": union_wins,
                            "gain0": sum(gm["gain0"] for gm in group),
                            "eligible_today": False,
                            "sort_id": (eco, pkg, ep_ver_strs[ep][t_idx], "future"),
                        }
                    )

            max_today = max(slots * 3 + 30, 150)
            max_future = min(HORIZON_DAYS * slots, 300)
            today_pool = sorted(all_today_pos_slots, key=lambda x: (-x["gain0"], x["sort_id"]))[:max_today]
            future_pool = sorted(future_jobs, key=lambda x: (-x["gain0"], x["sort_id"]))[:max_future]
            solver_jobs = today_pool + future_pool

            for sj in solver_jobs:
                if sj.get("is_bundle"):
                    agg_gains = [0.0] * HORIZON_DAYS
                    union_wins = set()
                    for m in sj["members"]:
                        m_wins = m["windows_set"]
                        union_wins.update(m_wins)
                        m_gains = _member_gains_curve(m)
                        next_ok = HORIZON_DAYS
                        eff_m = [0.0] * HORIZON_DAYS
                        for k in range(HORIZON_DAYS - 1, -1, -1):
                            if ((day + k) % 7) in m_wins:
                                next_ok = k
                            eff_m[k] = m_gains[next_ok] if next_ok < HORIZON_DAYS else 0.0
                        for k in range(HORIZON_DAYS):
                            agg_gains[k] += eff_m[k]
                    sj["gains"] = agg_gains
                    if sj["eligible_today"]:
                        sj["windows_set"] = union_wins
                else:
                    sj["gains"] = _member_gains_curve(sj)

            day0_indices = _solve_horizon_schedule(solver_jobs, day, slots, HORIZON_DAYS)
            for idx in day0_indices:
                if used_slots >= slots:
                    break
                sj = solver_jobs[idx]
                if sj.get("is_bundle"):
                    _emit_bundle(sj)
                else:
                    _emit_plain(sj)

    if used_slots < slots:
        for ep, members in nonplain_today_by_ep.items():
            eco, pkg = ep
            for m in members:
                if (m["deployment_id"], eco, pkg) in chosen_dep_ep:
                    continue
                for (o_eco, o_pkg, o_tidx) in opened_nonplain_targets:
                    if o_eco == eco and o_pkg == pkg:
                        ev = _member_eval_at_target(m, o_tidx)
                        if ev is not None:
                            chosen_dep_ep.add((m["deployment_id"], eco, pkg))
                            chosen_upgrades.append({"deployment_id": m["deployment_id"], "ecosystem": eco, "package": pkg, "version": ep_ver_strs[ep][o_tidx]})
                            break

        remaining_cands: list[tuple[tuple[int, int, int, int, Any], str, dict[str, Any]]] = []
        for j in plain_today_jobs:
            if (j["deployment_id"], "plain", j["package"]) not in chosen_dep_ep:
                remaining_cands.append((j["score_key"], "plain", j))
        for b in bundle_today_jobs:
            if (b["ecosystem"], b["package"], b["target_idx"]) not in opened_nonplain_targets:
                if any((m["deployment_id"], b["ecosystem"], b["package"]) not in chosen_dep_ep for m in b["members"]):
                    remaining_cands.append((b["score_key"], "bundle", b))
        for m in nonplain_leftover_today:
            if (m["deployment_id"], m["ecosystem"], m["package"]) not in chosen_dep_ep:
                remaining_cands.append((m["score_key"], "nonplain_single", m))

        remaining_cands.sort(
            key=lambda item: (
                -item[0][0],
                -item[0][1],
                -item[0][2],
                -item[0][3],
                item[2].get("sort_id", (item[2].get("deployment_id", ""), item[2].get("package", ""))),
            )
        )

        for _skey, kind, obj in remaining_cands:
            if used_slots >= slots:
                break
            if kind == "plain":
                _emit_plain(obj)
            elif kind == "bundle":
                _emit_bundle(obj)
            else:
                did = obj["deployment_id"]
                eco = obj["ecosystem"]
                pkg = obj["package"]
                t_idx = obj["target_idx"]
                k = (did, eco, pkg)
                if k in chosen_dep_ep:
                    continue
                slot_key = (eco, pkg, t_idx)
                if slot_key not in opened_nonplain_targets:
                    if used_slots >= slots:
                        continue
                    opened_nonplain_targets.add(slot_key)
                    used_slots += 1
                chosen_dep_ep.add(k)
                chosen_upgrades.append({"deployment_id": did, "ecosystem": eco, "package": pkg, "version": obj["version"]})

    return chosen_upgrades
