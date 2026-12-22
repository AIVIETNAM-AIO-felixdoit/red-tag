"""Patch planner for Exposure Stage 1.

Implements `choose(day, slots, deployments, releases, advisories, exposures)` using
only the Python standard library.

Design:
1. Pre-parses versions and advisory ranges into per-package bitmasks for fast
   exact membership checks and equivalence-class deduplication of candidate
   target releases.
2. Evaluates each (deployment, package) with open exposure(s) using precomputed
   scalar horizon totals (unit_gain0, unit_day0) across distinct (closed_mask,
   new_mask) release outcomes:
   - credits closing currently open exposures (preserving exact fix_by cliffs),
   - accounts for exposures that remain open or are newly opened at the target
     version (with new fix_by = day + deadline(severity)),
   - models expected future exploitation using advisory likelihood (per mille),
   - breaks ties toward fewer residual exposures and newer safe releases.
3. Builds full 14-day gain curves only for the bounded top candidate pool and
   solves a multi-day (H = 14) window-aware slot assignment using greedy
   initialization followed by exact positive-cycle improvements on the
   (H + 2)-node residual graph (days 0..H-1, unscheduled, and capacity HUB).
4. Enforces Stage 1 §1 Rules 3 and 4 strictly (including zero-weight or
   negative-net-gain fillable closures if slots remain).
"""

from __future__ import annotations

from collections import defaultdict
from typing import Any


HORIZON_DAYS = 14
MAX_AUGMENTATIONS = 50
HORIZON_MAX_SLOTS = 150
HORIZON_MAX_PAIRS = 2500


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


def _unit_curve_and_scalars(
    severity: int,
    exploited_day: int | None,
    likelihood: int,
    fix_by: int,
    plan_day: int,
    horizon: int,
) -> tuple[list[float], float, float]:
    """Return (unit_curve, unit_gain0, unit_day0) per unit criticality.

    unit_curve[k] is expected daily weight per unit criticality on `plan_day + k`.
    unit_gain0 = sum(unit_curve) + 7.0 * unit_curve[-1] (matches full horizon+tail).
    unit_day0  = unit_curve[0] (exact deterministic §11 unit weight on `plan_day`).
    """
    if severity == 0:
        return ([0.0] * horizon, 0.0, 0.0)
    curve = [0.0] * horizon
    p = likelihood / 1000.0
    is_exp = exploited_day is not None and exploited_day <= plan_day
    total = 0.0
    for k in range(horizon):
        eval_day = plan_day + k
        ov = 5.0 if eval_day > fix_by else 1.0
        if is_exp or (exploited_day is not None and exploited_day <= eval_day):
            em = 10.0
        elif k == 0:
            em = 1.0
        else:
            p_exp = p * (k / 60.0)
            if p_exp > p:
                p_exp = p
            em = 1.0 + 9.0 * p_exp
        val = severity * ov * em
        curve[k] = val
        total += val
    gain0 = total + 7.0 * curve[horizon - 1]
    return (curve, gain0, curve[0])


def _build_job_gains_curve(
    criticality: int,
    closed_curves: list[list[float]],
    new_curves: list[list[float]],
    horizon: int,
) -> list[float]:
    """Compute cumulative gain[k] = net loss saved over [day+k, day+horizon+7)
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
        tail_bonus = tail_daily * 7.0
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

    # 1. Index deployments and current package inventories (parse each version once)
    ver_cache: dict[str, tuple[int, int, int]] = {}

    def _pver(v_str: str) -> tuple[int, int, int]:
        vt = ver_cache.get(v_str)
        if vt is None:
            vt = parse_version(v_str)
            ver_cache[v_str] = vt
        return vt

    dep_by_id: dict[str, dict[str, Any]] = {}
    dep_windows: dict[str, set[int]] = {}
    dep_pkg_ver: dict[tuple[str, str], tuple[int, int, int]] = {}
    for dep in deployments:
        dep_id = dep["deployment_id"]
        dep_by_id[dep_id] = dep
        dep_windows[dep_id] = set(dep["windows"])
        for pkg_entry in dep.get("packages", ()):
            dep_pkg_ver[(dep_id, pkg_entry["package"])] = _pver(pkg_entry["version"])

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
    for pkg_list in rels_by_pkg.values():
        pkg_list.sort(key=lambda item: item[0])

    # 3. Index advisories per package with bit indices and precomputed new-exposure curves/scalars
    adv_by_id: dict[str, dict[str, Any]] = {}
    advs_by_pkg: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for adv in advisories:
        pkg = adv["package"]
        pkg_advs = advs_by_pkg[pkg]
        bit = 1 << len(pkg_advs)
        parsed_ranges = [
            (
                _pver(r["introduced"]) if r.get("introduced") is not None else None,
                _pver(r["fixed"]) if r.get("fixed") is not None else None,
            )
            for r in adv["ranges"]
        ]
        sev = adv["severity"]
        lik = adv["likelihood"]
        exp_day = adv.get("exploited_day")
        new_fix_by = day + deadline_offset(sev)
        new_curve, new_g0, new_d0 = _unit_curve_and_scalars(
            sev, exp_day, lik, new_fix_by, day, HORIZON_DAYS
        )
        adv_rec = {
            "advisory_id": adv["advisory_id"],
            "package": pkg,
            "bit": bit,
            "severity": sev,
            "likelihood": lik,
            "exploited_day": exp_day,
            "parsed_ranges": parsed_ranges,
            "new_curve": new_curve,
            "new_g0": new_g0,
            "new_d0": new_d0,
        }
        pkg_advs.append(adv_rec)
        adv_by_id[adv["advisory_id"]] = adv_rec

    # 4. Precompute affected advisory bitmask for every released (package, version)
    rels_with_mask: dict[str, list[tuple[tuple[int, int, int], str, int]]] = {}
    for pkg, pkg_rels in rels_by_pkg.items():
        pkg_advs = advs_by_pkg.get(pkg)
        if not pkg_advs:
            rels_with_mask[pkg] = [(vt, vs, 0) for vt, vs in pkg_rels]
        else:
            masked_list: list[tuple[tuple[int, int, int], str, int]] = []
            for vt, vs in pkg_rels:
                mask = 0
                for adv_rec in pkg_advs:
                    for intro, fixed in adv_rec["parsed_ranges"]:
                        if version_in_range(vt, intro, fixed):
                            mask |= adv_rec["bit"]
                            break
                masked_list.append((vt, vs, mask))
            rels_with_mask[pkg] = masked_list

    # 5. Group open exposures by (deployment_id, package)
    exps_by_pair: dict[tuple[str, str], list[dict[str, Any]]] = defaultdict(list)
    for exp in exposures:
        pair = (exp["deployment_id"], exp["package"])
        if pair in dep_pkg_ver and exp["advisory_id"] in adv_by_id:
            exps_by_pair[pair].append(exp)

    if not exps_by_pair:
        return []

    use_horizon_solver = (slots <= HORIZON_MAX_SLOTS) and (len(exps_by_pair) <= HORIZON_MAX_PAIRS)

    # Cache (curve, g0, d0) by (advisory_id, fix_by) across deployments
    open_curve_cache: dict[tuple[str, int], tuple[list[float], float, float]] = {}

    def _get_open_entry(
        adv_rec: dict[str, Any], fix_by: int, exp_flag: bool
    ) -> tuple[list[float], float, float]:
        exp_day = adv_rec["exploited_day"]
        if exp_day is None and exp_flag:
            exp_day = day
        ck = (adv_rec["advisory_id"], fix_by)
        if exp_day == adv_rec["exploited_day"]:
            cached = open_curve_cache.get(ck)
            if cached is not None:
                return cached
        entry = _unit_curve_and_scalars(
            adv_rec["severity"],
            exp_day,
            adv_rec["likelihood"],
            fix_by,
            day,
            HORIZON_DAYS,
        )
        if exp_day == adv_rec["exploited_day"]:
            open_curve_cache[ck] = entry
        return entry

    # 6. Select best target version per (deployment_id, package) using O(1) scalar math!
    today_jobs: list[dict[str, Any]] = []
    positive_jobs: list[dict[str, Any]] = []
    outcome_cache: dict[
        tuple[str, tuple[int, int, int], int],
        dict[tuple[int, int], tuple[tuple[int, int, int], str]],
    ] = {}

    for (dep_id, pkg), pair_exps in exps_by_pair.items():
        dep = dep_by_id.get(dep_id)
        if dep is None:
            continue
        windows_set = dep_windows[dep_id]
        eligible_today = dow in windows_set
        if not use_horizon_solver and not eligible_today:
            continue
        pkg_rels = rels_with_mask.get(pkg)
        if not pkg_rels:
            continue

        cur_ver_tuple = dep_pkg_ver[(dep_id, pkg)]

        open_mask = 0
        open_bit_entry: dict[int, tuple[list[float], float, float]] = {}
        for e in pair_exps:
            adv_rec = adv_by_id[e["advisory_id"]]
            bit = adv_rec["bit"]
            open_mask |= bit
            open_bit_entry[bit] = _get_open_entry(
                adv_rec, e["fix_by"], bool(e.get("exploited", False))
            )

        ock = (pkg, cur_ver_tuple, open_mask)
        outcome_best_ver = outcome_cache.get(ock)
        if outcome_best_ver is None:
            outcome_best_ver = {}
            for cand_tuple, cand_str, aff_mask in pkg_rels:
                if cand_tuple <= cur_ver_tuple:
                    continue
                closed_mask = open_mask & ~aff_mask
                if closed_mask == 0:
                    continue
                new_mask = aff_mask & ~open_mask
                outcome_best_ver[(closed_mask, new_mask)] = (cand_tuple, cand_str)
            outcome_cache[ock] = outcome_best_ver

        if not outcome_best_ver:
            continue

        crit = dep["criticality"]
        pkg_advs = advs_by_pkg.get(pkg, ())

        best_choice: tuple[
            tuple[int, int, int, int, tuple[int, int, int]],
            str,
            float,
            int,
            int,
        ] | None = None

        for (closed_mask, new_mask), (cand_tuple, cand_str) in outcome_best_ver.items():
            u_g0 = 0.0
            u_d0 = 0.0
            m = closed_mask
            while m:
                lsb = m & -m
                _c, g0, d0 = open_bit_entry[lsb]
                u_g0 += g0
                u_d0 += d0
                m ^= lsb

            if new_mask:
                m = new_mask
                while m:
                    lsb = m & -m
                    adv_rec = pkg_advs[lsb.bit_length() - 1]
                    u_g0 -= adv_rec["new_g0"]
                    u_d0 -= adv_rec["new_d0"]
                    m ^= lsb

            net_g0 = crit * u_g0
            net_d0 = crit * u_d0

            # Quantize to micro-units for exact deterministic comparisons
            score_key = (
                int(net_g0 * 1_000_000.0),
                int(net_d0 * 1_000_000.0),
                closed_mask.bit_count(),
                -new_mask.bit_count(),
                cand_tuple,
            )
            if best_choice is None or score_key > best_choice[0]:
                best_choice = (score_key, cand_str, net_g0, closed_mask, new_mask)

        assert best_choice is not None
        _score_key, best_ver_str, best_g0, best_closed, best_new = best_choice
        job = {
            "deployment_id": dep_id,
            "package": pkg,
            "version": best_ver_str,
            "criticality": crit,
            "windows_set": windows_set,
            "eligible_today": eligible_today,
            "gain0": best_g0,
            "score_key": _score_key,
            "closed_mask": best_closed,
            "new_mask": best_new,
            "open_bit_entry": open_bit_entry,
        }
        if eligible_today:
            today_jobs.append(job)
        if best_g0 > 0.0:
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

    # 7. Select up to `slots` upgrades:
    #    - Ordinary scale: full 14-day window-aware horizon optimizer with positive-cycle refinement.
    #    - Extreme large scale (e.g. 300x30, 1000 slots): bounded O(N log N) greedy fallback
    #      preserving bundled closures, regression avoidance, overdue cliffs, and likelihood.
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

            for j in solver_jobs:
                open_bit_entry = j["open_bit_entry"]
                closed_curves: list[list[float]] = []
                m = j["closed_mask"]
                while m:
                    lsb = m & -m
                    closed_curves.append(open_bit_entry[lsb][0])
                    m ^= lsb
                new_curves: list[list[float]] = []
                m = j["new_mask"]
                if m:
                    pkg_advs = advs_by_pkg.get(j["package"], ())
                    while m:
                        lsb = m & -m
                        new_curves.append(pkg_advs[lsb.bit_length() - 1]["new_curve"])
                        m ^= lsb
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
