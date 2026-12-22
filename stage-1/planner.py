"""Patch planner for Exposure Stage 1.

Implements `choose(day, slots, deployments, releases, advisories, exposures)` using
only the Python standard library.

Design:
1. Per-package 1D interval sweep over sorted releases:
   - Each advisory's ranges are mapped via binary search onto sorted release
     indices and merged into disjoint intervals.
   - A single linear difference-array sweep per package computes exact per-release
     advisory counts and new-exposure costs in O(A * R_ranges * log R + R), plus
     `max_clean_idx[pkg]` (newest release outside every known advisory).
2. Single-pass exposure scoring with exact closed-form 16-bucket horizon weights:
   - When `max_clean_idx[pkg] > cur_idx`, the newest clean release is provably
     optimal (closes 100% of open exposures, opens 0 new exposures) in O(1).
   - Otherwise, a cached 1D difference-array sweep over releases `> cur_idx`
     finds the exact optimal target version across all advisories in O(E_pair + R).
3. Multi-day window-aware slot selection:
   - Ordinary scale (`slots <= 150` and `len(exposures) <= 8000`): solves a
     14-day window-aware assignment with greedy initialization + exact
     positive-cycle refinement on the (H + 2)-node residual graph.
   - Extreme scale (e.g. 180,000 exposures or 1,000 slots): bounded O(N log N)
     gap-aware greedy selection preserving bundled closures, regression
     avoidance, overdue cliffs, and exploitation likelihood.
4. Enforces Stage 1 §1 Rules 3 and 4 strictly (including zero-weight or
   negative-net-gain fillable closures if slots remain).
"""

from __future__ import annotations

from bisect import bisect_left, bisect_right
from collections import defaultdict
from typing import Any


HORIZON_DAYS = 14
TAIL_DAYS = 7
MAX_AUGMENTATIONS = 50
HORIZON_MAX_SLOTS = 150
HORIZON_MAX_EXPOSURES = 8000


def _precompute_bucket_tables() -> tuple[tuple[float, ...], tuple[float, ...], tuple[float, ...]]:
    """Precompute exact horizon+tail unit-severity multipliers for overdue buckets.

    Bucket index `b_idx` in 0..HORIZON_DAYS+1 corresponds to `b = b_idx - 1`
    where `b = clamp(fix_by - plan_day, -1, HORIZON_DAYS)`:
      - b = -1 (b_idx = 0): already overdue on plan_day (eval_day > fix_by for all k >= 0)
      - b = 0..H-1 (b_idx = 1..H): becomes overdue starting at k = b + 1
      - b = H (b_idx = H + 1): never overdue during k = 0..H-1
    """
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


_CONST_G0, _P_G0, _EXP_G0 = _precompute_bucket_tables()
_MAX_BUCKET = HORIZON_DAYS + 1


def parse_version(version: str) -> tuple[int, int, int]:
    """Parse a MAJOR.MINOR.PATCH string into a comparable 3-tuple of ints."""
    a, b, c = version.split(".")
    return (int(a), int(b), int(c))


def deadline_offset(severity: int) -> int:
    """Return fix-by offset in days for a given severity (§9)."""
    if severity >= 90:
        return 7
    if severity >= 70:
        return 30
    if severity >= 40:
        return 90
    return 180


def version_in_range(
    ver: tuple[int, int, int],
    intro: tuple[int, int, int] | None,
    fixed: tuple[int, int, int] | None,
) -> bool:
    """Check half-open range membership [introduced, fixed) (§3)."""
    if intro is not None and ver < intro:
        return False
    if fixed is not None and ver >= fixed:
        return False
    return True


def _unit_curve(
    severity: int,
    is_exploited: bool,
    likelihood: int,
    b_idx: int,
) -> list[float]:
    """Return expected daily weight per unit criticality for k = 0..HORIZON_DAYS-1."""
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
    """Compute cumulative gain[k] = net loss saved over [day+k, day+horizon+TAIL_DAYS)
    if upgraded on day `day + k`, for k = 0..horizon-1.
    """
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
    """Assign positive-gain jobs to days 0..horizon-1 (capacity `slots` each)
    or `horizon` (unscheduled) to maximize total gain.

    Uses greedy initialization followed by exact positive-cycle improvements on
    the (horizon + 2)-node residual graph:
      - 0..horizon-1: calendar days (capacity `slots`)
      - horizon: unscheduled pool (infinite capacity)
      - horizon + 1: virtual HUB mediating non-balanced day shifts.
    """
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
            key=lambda i, _k=k: (-jobs[i]["gains"][_k], jobs[i]["deployment_id"], jobs[i]["package"])
        )

    def _init_key(idx: int) -> tuple[float, float, str, str]:
        job = jobs[idx]
        allowed = job_allowed[idx]
        best_g = job["gains"][allowed[0]] if allowed else 0.0
        second_g = job["gains"][allowed[1]] if len(allowed) > 1 else 0.0
        regret = best_g - second_g
        return (-best_g, -regret, job["deployment_id"], job["package"])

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
    today_indices.sort(
        key=lambda i: (-jobs[i]["gains"][0], jobs[i]["deployment_id"], jobs[i]["package"])
    )
    return today_indices


def choose(
    day: int,
    slots: int,
    deployments: list[dict[str, Any]],
    releases: list[dict[str, Any]],
    advisories: list[dict[str, Any]],
    exposures: list[dict[str, Any]],
) -> list[dict[str, str]]:
    """Choose up to `slots` upgrades for `day` minimizing quarter risk loss.

    Inputs:
        day: non-negative integer plan day.
        slots: integer slot budget (0..1000).
        deployments: list of unwrapped deployment records including `packages`.
        releases: list of unwrapped release records.
        advisories: list of unwrapped advisory records.
        exposures: list of unwrapped open exposure records.

    Returns:
        List of `{"deployment_id": ..., "package": ..., "version": ...}` dicts
        satisfying §1 rules 3 and 4.
    """
    if slots <= 0 or not exposures or not deployments or not releases:
        return []

    dow = day % 7
    use_horizon_solver = (slots <= HORIZON_MAX_SLOTS) and (len(exposures) <= HORIZON_MAX_EXPOSURES)

    # 1. Index deployments & inventories (cache parsed versions)
    ver_cache: dict[str, tuple[int, int, int]] = {}

    def _pver(v_str: str) -> tuple[int, int, int]:
        vt = ver_cache.get(v_str)
        if vt is None:
            a, b, c = v_str.split(".")
            vt = (int(a), int(b), int(c))
            ver_cache[v_str] = vt
        return vt

    dep_crit: dict[str, int] = {}
    dep_windows: dict[str, set[int]] = {}
    today_dep_ids: set[str] = set()
    active_dep_ids: set[str] = set()
    dep_pkg_ver: dict[tuple[str, str], tuple[int, int, int]] = {}

    for dep in deployments:
        did = dep["deployment_id"]
        wins = set(dep["windows"])
        in_today = dow in wins
        if in_today:
            today_dep_ids.add(did)
        if not use_horizon_solver and not in_today:
            continue
        active_dep_ids.add(did)
        dep_crit[did] = dep["criticality"]
        dep_windows[did] = wins
        for pkg_entry in dep.get("packages", ()):
            dep_pkg_ver[(did, pkg_entry["package"])] = _pver(pkg_entry["version"])

    if not today_dep_ids:
        return []

    # 2. Index releases per package sorted ascending by parsed version
    rels_by_pkg: dict[str, list[tuple[tuple[int, int, int], str]]] = defaultdict(list)
    seen_rel: set[tuple[str, str]] = set()
    for rel in releases:
        pkg = rel["package"]
        v_str = rel["version"]
        key = (pkg, v_str)
        if key in seen_rel:
            continue
        seen_rel.add(key)
        rels_by_pkg[pkg].append((_pver(v_str), v_str))

    pkg_ver_tuples: dict[str, list[tuple[int, int, int]]] = {}
    pkg_ver_strs: dict[str, list[str]] = {}
    for pkg, items in rels_by_pkg.items():
        items.sort(key=lambda x: x[0])
        pkg_ver_tuples[pkg] = [x[0] for x in items]
        pkg_ver_strs[pkg] = [x[1] for x in items]

    # 3. Precompute per-advisory metadata, merged release-index slices, fast 16-bucket
    #    scalar lookup tables, and per-package 1D difference-array coverage.
    adv_info: dict[str, tuple[int, str, int, int, bool, float, float, int, list[tuple[int, int]]]] = {}
    adv_fast_tbl: dict[str, tuple[int, bool, tuple[float, ...], tuple[float, ...]]] = {}
    adv_list: list[tuple[int, str, int, int, bool, float, float, int, list[tuple[int, int]]]] = []
    pkg_adv_indices: dict[str, list[int]] = defaultdict(list)

    # Temporary difference arrays per package
    pkg_diff_cnt: dict[str, list[int]] = {}
    pkg_diff_g0: dict[str, list[float]] = {}
    pkg_diff_d0: dict[str, list[float]] = {}

    const_g0 = _CONST_G0
    p_g0 = _P_G0
    exp_g0 = _EXP_G0
    num_buckets = HORIZON_DAYS + 2

    for adv in advisories:
        pkg = adv["package"]
        vts = pkg_ver_tuples.get(pkg)
        if not vts:
            continue
        r_len = len(vts)
        sev = adv["severity"]
        lik = adv["likelihood"]
        exp_day = adv.get("exploited_day")
        is_exp = exp_day is not None and exp_day <= day

        # Precompute exact 16-bucket (g0, d0) tuples for O(1) lookup in exposure loop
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

        # New exposure if opened on `day` has fix_by = day + deadline(sev) -> b = deadline(sev)
        off = deadline_offset(sev)
        new_b_idx = (off + 1) if off < HORIZON_DAYS else _MAX_BUCKET
        new_g0 = g0_tbl[new_b_idx]
        new_d0 = d0_tbl[new_b_idx]

        # Map each range to [lo_idx, hi_idx) via binary search and merge overlaps
        raw_slices: list[tuple[int, int]] = []
        for rng in adv["ranges"]:
            lo_str = rng.get("introduced")
            hi_str = rng.get("fixed")
            lo_i = 0 if lo_str is None else bisect_left(vts, _pver(lo_str))
            hi_i = r_len if hi_str is None else bisect_left(vts, _pver(hi_str))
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
        rec = (adv_idx, pkg, sev, lik, is_exp, new_g0, new_d0, new_b_idx, merged)
        adv_list.append(rec)
        aid = adv["advisory_id"]
        adv_info[aid] = rec
        adv_fast_tbl[aid] = (adv_idx, is_exp, g0_tbl, d0_tbl)
        pkg_adv_indices[pkg].append(adv_idx)

        if merged:
            dc = pkg_diff_cnt.get(pkg)
            if dc is None:
                dc = [0] * (r_len + 1)
                dg = [0.0] * (r_len + 1)
                dd = [0.0] * (r_len + 1)
                pkg_diff_cnt[pkg] = dc
                pkg_diff_g0[pkg] = dg
                pkg_diff_d0[pkg] = dd
            else:
                dg = pkg_diff_g0[pkg]
                dd = pkg_diff_d0[pkg]
            for lo_i, hi_i in merged:
                dc[lo_i] += 1
                dc[hi_i] -= 1
                if new_g0 != 0.0:
                    dg[lo_i] += new_g0
                    dg[hi_i] -= new_g0
                if new_d0 != 0.0:
                    dd[lo_i] += new_d0
                    dd[hi_i] -= new_d0

    # Prefix-sum per package -> ALL_ADV_CNT, ALL_ADV_NEW_G0, ALL_ADV_NEW_D0, max_clean_idx
    pkg_all_cnt: dict[str, list[int]] = {}
    pkg_all_g0: dict[str, list[float]] = {}
    pkg_all_d0: dict[str, list[float]] = {}
    pkg_max_clean: dict[str, int] = {}

    for pkg, vts in pkg_ver_tuples.items():
        r_len = len(vts)
        dc = pkg_diff_cnt.get(pkg)
        if dc is None:
            pkg_max_clean[pkg] = r_len - 1
            pkg_all_cnt[pkg] = [0] * r_len
            pkg_all_g0[pkg] = [0.0] * r_len
            pkg_all_d0[pkg] = [0.0] * r_len
        else:
            dg = pkg_diff_g0[pkg]
            dd = pkg_diff_d0[pkg]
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
            pkg_all_cnt[pkg] = cnt_arr
            pkg_all_g0[pkg] = g0_arr
            pkg_all_d0[pkg] = d0_arr
            pkg_max_clean[pkg] = max_clean

    # 4. Precompute per-deployment lookup tables for clean fast-path accumulators
    #    and unclean pairs, avoiding per-exposure tuple allocations & dict rehashing.
    #    dep_clean_acc[did][pkg] = [target_idx, g0_sum, d0_sum, count]
    #    dep_unclean_acc[did][pkg] = (nxt_idx, list_of_records)
    dep_clean_acc: dict[str, dict[str, list[Any]]] = {}
    dep_unclean_acc: dict[str, dict[str, tuple[int, list[tuple[int, int, bool, float, float]]]]] = {}
    clean_exps_for_horizon: dict[tuple[str, str], list[tuple[int, int, bool]]] = defaultdict(list)
    has_any_upgradeable = False

    for (did, pkg), cur_vt in dep_pkg_ver.items():
        vts = pkg_ver_tuples.get(pkg)
        if not vts:
            continue
        nxt = bisect_right(vts, cur_vt)
        if nxt >= len(vts):
            continue
        has_any_upgradeable = True
        mc = pkg_max_clean[pkg]
        if mc >= nxt:
            dmap = dep_clean_acc.get(did)
            if dmap is None:
                dmap = {}
                dep_clean_acc[did] = dmap
            dmap[pkg] = [mc, 0.0, 0.0, 0]
        else:
            umap = dep_unclean_acc.get(did)
            if umap is None:
                umap = {}
                dep_unclean_acc[did] = umap
            umap[pkg] = (nxt, [])

    if not has_any_upgradeable:
        return []

    # 5. SINGLE ultra-tight pass over `exposures` with O(1) precomputed bucket lookup!
    max_b = _MAX_BUCKET
    h_days = HORIZON_DAYS
    fast_get = adv_fast_tbl.get
    clean_dep_get = dep_clean_acc.get
    unclean_dep_get = dep_unclean_acc.get

    if not use_horizon_solver and not dep_unclean_acc:
        # Ultra-fast specialized loop for large-scale clean-fixable fleets (zero extra branches)
        for exp in exposures:
            dmap = clean_dep_get(exp["deployment_id"])
            if dmap is None:
                continue
            acc = dmap.get(exp["package"])
            if acc is None:
                continue
            ft = fast_get(exp["advisory_id"])
            if ft is None:
                continue
            diff = exp["fix_by"] - day
            if diff < 0:
                b_idx = 0
            elif diff >= h_days:
                b_idx = max_b
            else:
                b_idx = diff + 1
            if not ft[1] and exp.get("exploited"):
                sev = adv_list[ft[0]][2]
                acc[1] += sev * exp_g0[b_idx]
                acc[2] += sev * (50.0 if b_idx == 0 else 10.0)
            else:
                acc[1] += ft[2][b_idx]
                acc[2] += ft[3][b_idx]
            acc[3] += 1
    else:
        for exp in exposures:
            did = exp["deployment_id"]
            dmap = clean_dep_get(did)
            acc = dmap.get(exp["package"]) if dmap is not None else None
            if acc is not None:
                ft = fast_get(exp["advisory_id"])
                if ft is None:
                    continue
                diff = exp["fix_by"] - day
                if diff < 0:
                    b_idx = 0
                elif diff >= h_days:
                    b_idx = max_b
                else:
                    b_idx = diff + 1
                adv_idx, is_exp, g0_tbl, d0_tbl = ft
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
                    clean_exps_for_horizon[(did, exp["package"])].append((adv_idx, b_idx, eff_exp))
            else:
                umap = unclean_dep_get(did)
                if umap is None:
                    continue
                uentry = umap.get(exp["package"])
                if uentry is None:
                    continue
                ft = fast_get(exp["advisory_id"])
                if ft is None:
                    continue
                diff = exp["fix_by"] - day
                if diff < 0:
                    b_idx = 0
                elif diff >= h_days:
                    b_idx = max_b
                else:
                    b_idx = diff + 1
                adv_idx, is_exp, g0_tbl, d0_tbl = ft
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

    # 6. Construct candidate jobs from clean fast-path pairs and cached 1D-sweep unclean pairs
    today_jobs: list[dict[str, Any]] = []
    positive_jobs: list[dict[str, Any]] = []

    # 6a. Clean fast-path pairs (O(1) per pair!)
    for did, dmap in dep_clean_acc.items():
        crit = dep_crit[did]
        eligible_today = did in today_dep_ids
        wins = dep_windows[did]
        for pkg, acc in dmap.items():
            cnt = acc[3]
            if cnt == 0:
                continue
            target_idx = acc[0]
            net_g0 = crit * acc[1]
            net_d0 = crit * acc[2]
            ver_str = pkg_ver_strs[pkg][target_idx]
            ver_tuple = pkg_ver_tuples[pkg][target_idx]

            job = {
                "deployment_id": did,
                "package": pkg,
                "version": ver_str,
                "target_idx": target_idx,
                "criticality": crit,
                "windows_set": wins,
                "eligible_today": eligible_today,
                "gain0": net_g0,
                "score_key": (
                    int(net_g0 * 1_000_000.0),
                    int(net_d0 * 1_000_000.0),
                    cnt,
                    0,
                    ver_tuple,
                ),
                "is_clean": True,
                "open_records": clean_exps_for_horizon.get((did, pkg)) if use_horizon_solver else None,
            }
            if eligible_today:
                today_jobs.append(job)
            if net_g0 > 0.0:
                positive_jobs.append(job)

    # 6b. Unclean pairs: cached full-package 1D difference-array sweep + suffix-max!
    #     Keyed by (pkg, sig) WITHOUT `nxt` so deployments at different versions with the
    #     same open-exposure signature share ONE sweep and answer any `nxt` in O(1)!
    unclean_suffix_cache: dict[
        tuple[str, tuple[tuple[int, int, bool], ...]],
        list[tuple[int, float, float, int, int] | None],
    ] = {}

    for did, umap in dep_unclean_acc.items():
        crit = dep_crit[did]
        eligible_today = did in today_dep_ids
        wins = dep_windows[did]
        for pkg, (nxt, u_list) in umap.items():
            if not u_list:
                continue
            vts = pkg_ver_tuples[pkg]
            r_len = len(vts)

            sig_items = sorted((a_i, b_i, e_f) for a_i, b_i, e_f, _g, _d in u_list)
            ck = (pkg, tuple(sig_items))
            suffix_best = unclean_suffix_cache.get(ck)
            if suffix_best is None:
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

                all_cnt = pkg_all_cnt[pkg]
                all_g0 = pkg_all_g0[pkg]
                all_d0 = pkg_all_d0[pkg]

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

                suffix_best = [None] * r_len
                best_so_far: tuple[tuple[int, int, int, int, int], int, float, float, int, int] | None = None
                for r in range(r_len - 1, -1, -1):
                    cand = per_r[r]
                    if cand is not None and (best_so_far is None or cand[0] > best_so_far[0]):
                        best_so_far = cand
                    if best_so_far is not None:
                        _, br, bug0, bud0, bcc, bnc = best_so_far
                        suffix_best[r] = (br, bug0, bud0, bcc, bnc)
                unclean_suffix_cache[ck] = suffix_best

            cached = suffix_best[nxt]
            if cached is None:
                continue

            target_idx, unit_g0, unit_d0, closed_c, new_c = cached
            net_g0 = crit * unit_g0
            net_d0 = crit * unit_d0
            ver_str = pkg_ver_strs[pkg][target_idx]
            ver_tuple = vts[target_idx]

            job = {
                "deployment_id": did,
                "package": pkg,
                "version": ver_str,
                "target_idx": target_idx,
                "criticality": crit,
                "windows_set": wins,
                "eligible_today": eligible_today,
                "gain0": net_g0,
                "score_key": (
                    int(net_g0 * 1_000_000.0),
                    int(net_d0 * 1_000_000.0),
                    closed_c,
                    -new_c,
                    ver_tuple,
                ),
                "is_clean": False,
                "open_records": [(a_i, b_i, e_f) for a_i, b_i, e_f, _g, _d in u_list] if use_horizon_solver else None,
            }
            if eligible_today:
                today_jobs.append(job)
            if net_g0 > 0.0:
                positive_jobs.append(job)

    if not today_jobs:
        return []

    # Fast path: if all eligible jobs today fit in `slots`, Rule 4 requires taking all of them!
    if len(today_jobs) <= slots:
        today_jobs.sort(
            key=lambda j: (-j["gain0"], j["deployment_id"], j["package"])
        )
        return [
            {
                "deployment_id": j["deployment_id"],
                "package": j["package"],
                "version": j["version"],
            }
            for j in today_jobs
        ]

    # 7. Select up to `slots` upgrades
    chosen_pairs: set[tuple[str, str]] = set()
    chosen_upgrades: list[dict[str, str]] = []

    if positive_jobs:
        if not use_horizon_solver:
            today_pos = [j for j in positive_jobs if j["eligible_today"]]
            backlog_ratio = len(today_pos) / max(1, slots)
            if backlog_ratio <= 2.0:
                gap_cache: dict[str, int] = {}
                for j in today_pos:
                    did = j["deployment_id"]
                    g = gap_cache.get(did)
                    if g is None:
                        g = min(((w - dow) % 7) or 7 for w in j["windows_set"])
                        gap_cache[did] = g
                    j["_greedy_key"] = (
                        -(j["gain0"] * (1.0 + 0.08 * (g - 1))),
                        -j["score_key"][1],
                        did,
                        j["package"],
                    )
            else:
                for j in today_pos:
                    j["_greedy_key"] = (
                        -j["gain0"],
                        -j["score_key"][1],
                        j["deployment_id"],
                        j["package"],
                    )
            today_pos.sort(key=lambda j: j["_greedy_key"])
            for j in today_pos[:slots]:
                pair = (j["deployment_id"], j["package"])
                if pair not in chosen_pairs:
                    chosen_pairs.add(pair)
                    chosen_upgrades.append(
                        {
                            "deployment_id": j["deployment_id"],
                            "package": j["package"],
                            "version": j["version"],
                        }
                    )
        else:
            max_today = max(slots * 3 + 30, 150)
            max_future = min(HORIZON_DAYS * slots, 300)
            if len(positive_jobs) > max_today + max_future:
                today_pos = [j for j in positive_jobs if j["eligible_today"]]
                future_pos = [j for j in positive_jobs if not j["eligible_today"]]
                today_pos.sort(
                    key=lambda j: (-j["gain0"], j["deployment_id"], j["package"])
                )
                future_pos.sort(
                    key=lambda j: (-j["gain0"], j["deployment_id"], j["package"])
                )
                solver_jobs = today_pos[:max_today] + future_pos[:max_future]
            else:
                solver_jobs = positive_jobs

            curve_cache: dict[tuple[int, int, bool], list[float]] = {}

            def _get_curve(a_i: int, b_i: int, e_f: bool) -> list[float]:
                k = (a_i, b_i, e_f)
                c = curve_cache.get(k)
                if c is None:
                    _, _, sev, lik, _, _, _, _, _ = adv_list[a_i]
                    c = _unit_curve(sev, e_f, lik, b_i)
                    curve_cache[k] = c
                return c

            for j in solver_jobs:
                open_recs = j["open_records"] or ()
                if j["is_clean"]:
                    closed_curves = [_get_curve(a_i, b_i, e_f) for a_i, b_i, e_f in open_recs]
                    new_curves: list[list[float]] = []
                else:
                    t_idx = j["target_idx"]
                    open_set = {a_i for a_i, _, _ in open_recs}
                    closed_curves = []
                    for a_i, b_i, e_f in open_recs:
                        slices = adv_list[a_i][8]
                        still_hit = any(lo_i <= t_idx < hi_i for lo_i, hi_i in slices)
                        if not still_hit:
                            closed_curves.append(_get_curve(a_i, b_i, e_f))
                    new_curves = []
                    for a_i in pkg_adv_indices.get(j["package"], ()):
                        if a_i in open_set:
                            continue
                        slices = adv_list[a_i][8]
                        if any(lo_i <= t_idx < hi_i for lo_i, hi_i in slices):
                            _, _, _, _, is_exp, _, _, nb_i, _ = adv_list[a_i]
                            new_curves.append(_get_curve(a_i, nb_i, is_exp))

                j["gains"] = _build_job_gains_curve(
                    j["criticality"], closed_curves, new_curves, HORIZON_DAYS
                )

            day0_indices = _solve_horizon_schedule(solver_jobs, day, slots, HORIZON_DAYS)
            for idx in day0_indices:
                j = solver_jobs[idx]
                pair = (j["deployment_id"], j["package"])
                if pair not in chosen_pairs:
                    chosen_pairs.add(pair)
                    chosen_upgrades.append(
                        {
                            "deployment_id": j["deployment_id"],
                            "package": j["package"],
                            "version": j["version"],
                        }
                    )

    # 8. Strict Rule 4 backfill: fill any remaining slots from remaining today-eligible
    #    jobs (including zero-weight or negative-net-gain closures).
    if len(chosen_upgrades) < slots:
        remaining = [
            j
            for j in today_jobs
            if (j["deployment_id"], j["package"]) not in chosen_pairs
        ]
        remaining.sort(
            key=lambda j: (
                -j["score_key"][0],
                -j["score_key"][1],
                -j["score_key"][2],
                -j["score_key"][3],
                j["deployment_id"],
                j["package"],
            )
        )
        for j in remaining:
            if len(chosen_upgrades) >= slots:
                break
            chosen_pairs.add((j["deployment_id"], j["package"]))
            chosen_upgrades.append(
                {
                    "deployment_id": j["deployment_id"],
                    "package": j["package"],
                    "version": j["version"],
                }
            )

    return chosen_upgrades
