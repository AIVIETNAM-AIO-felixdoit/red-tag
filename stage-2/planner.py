"""Patch planner for Exposure Stage 2 (ecosystems & shared-target slots).

Implements `choose(day, slots, deployments, releases, advisories, exposures)` using
only the Python standard library (and `versions.key(ecosystem, version)` when available).

Design:
1. Package identity is `(ecosystem, package)` with canonical version ordering via
   `versions.key(ecosystem, version)` across `plain`, `wren`, `heron`, and `crane`.
2. Per-(ecosystem, package) 1D interval sweep over sorted releases:
   - Maps advisory ranges via binary search on canonical version keys and merges
     overlaps into disjoint index slices.
   - Single linear difference-array sweep computes per-release advisory counts,
     new-exposure costs, and `max_clean_idx[(eco, pkg)]`.
3. Single-pass exposure scoring with exact closed-form 16-bucket horizon weights:
   - O(1) clean fast path when `max_clean_idx[(eco, pkg)] >= nxt`.
   - Cached full-package 1D difference-array + suffix-max sweep keyed by
     `(eco, pkg, open_sig)` for packages without a clean newer release.
4. Shared-slot bundling for non-plain ecosystems (`wren`, `heron`, `crane`):
   - Aggregates net risk savings across ALL eligible deployments sharing a
     `(ecosystem, package, target_version_key)` slot (1 slot upgrades all of them!).
   - Keeps individual 1-slot modeling for `plain` packages.
   - Ordinary scale (`slots <= 150` and `len(exposures) <= 8000`): 14-day
     window-aware horizon optimizer with exact positive-cycle refinement.
   - Extreme scale: bounded O(N log N) gap-aware greedy selection.
5. Enforces Stage 2 Rules 3 & 4 strictly (including free piggybacking onto
   already-opened non-plain slots and mandatory backfill if `used_slots < slots`).
"""

from __future__ import annotations

from bisect import bisect_left, bisect_right
from collections import defaultdict
from functools import total_ordering
import heapq
import re
from typing import Any

try:
    import versions as _versions_mod
except ImportError:  # pragma: no cover - fallback for standalone testing
    _versions_mod = None


HORIZON_DAYS = 14
TAIL_DAYS = 7
MAX_AUGMENTATIONS = 50
HORIZON_MAX_SLOTS = 150
HORIZON_MAX_EXPOSURES = 8000


# ---------------------------------------------------------------------------
# Fallback canonical version keys (used only if `versions.py` is absent)
# ---------------------------------------------------------------------------

_HERON_RE = re.compile(
    r"^(?:(\d+)!)?(\d+(?:\.\d+){0,4})(?:(\.dev|\.post|rc|a|b)(\d+))?$"
)
_HERON_SUFFIX_RANK = {".dev": 0, "a": 1, "b": 2, "rc": 3, None: 4, ".post": 5}


def _crane_char_rank(ch: str) -> int:
    if ch == "~":
        return -1
    if ch == ".":
        return 1000
    if ch == "+":
        return 1001
    return ord(ch)


def _crane_split_part(part: str) -> tuple[tuple[tuple[int, ...], int], ...]:
    pairs: list[tuple[tuple[int, ...], int]] = []
    i = 0
    n = len(part)
    while i < n:
        nd: list[int] = []
        while i < n and not ("0" <= part[i] <= "9"):
            nd.append(_crane_char_rank(part[i]))
            i += 1
        nd.append(0)  # end-of-run sentinel: '~' (-1) < end (0) < letters < '.' < '+'
        d_start = i
        while i < n and ("0" <= part[i] <= "9"):
            i += 1
        num = int(part[d_start:i]) if i > d_start else 0
        pairs.append((tuple(nd), num))
    # Normalize trailing ((0,), 0) pairs for exact equivalence
    while pairs and pairs[-1] == ((0,), 0):
        pairs.pop()
    return tuple(pairs)


@total_ordering
class _CranePartKey:
    __slots__ = ("pairs",)

    def __init__(self, pairs: tuple[tuple[tuple[int, ...], int], ...]) -> None:
        self.pairs = pairs

    def __eq__(self, other: object) -> bool:
        if not isinstance(other, _CranePartKey):
            return NotImplemented
        return self.pairs == other.pairs

    def __hash__(self) -> int:
        return hash(self.pairs)

    def __lt__(self, other: object) -> bool:
        if not isinstance(other, _CranePartKey):
            return NotImplemented
        a = self.pairs
        b = other.pairs
        la, lb = len(a), len(b)
        m = la if la > lb else lb
        zero = ((0,), 0)
        for i in range(m):
            pa = a[i] if i < la else zero
            pb = b[i] if i < lb else zero
            if pa != pb:
                return pa < pb
        return False


def _fallback_ver_key(ecosystem: str, version: str) -> Any:
    if ecosystem == "plain":
        a, b, c = version.split(".")
        return (int(a), int(b), int(c))
    if ecosystem == "wren":
        core = version.split("+", 1)[0]
        if "-" in core:
            main, pre = core.split("-", 1)
            a, b, c = main.split(".")
            pre_key = tuple(
                (1, int(tok)) if tok.isdigit() else (0, tok) for tok in pre.split(".")
            )
            return (int(a), int(b), int(c), 0, pre_key)
        a, b, c = core.split(".")
        return (int(a), int(b), int(c), 1, ())
    if ecosystem == "heron":
        m = _HERON_RE.match(version)
        if not m:
            raise ValueError(f"invalid heron version: {version!r}")
        epoch = int(m.group(1)) if m.group(1) is not None else 0
        rel_nums = [int(x) for x in m.group(2).split(".")]
        while len(rel_nums) < 5:
            rel_nums.append(0)
        suf_kind = m.group(3)
        suf_num = int(m.group(4)) if m.group(4) is not None else 0
        return (epoch, tuple(rel_nums), _HERON_SUFFIX_RANK[suf_kind], suf_num)
    if ecosystem == "crane":
        rest = version
        if ":" in rest:
            ep_str, rest = rest.split(":", 1)
            epoch = int(ep_str)
        else:
            epoch = 0
        if "-" in rest:
            up, rev = rest.rsplit("-", 1)
        else:
            up, rev = rest, "0"
        return (epoch, _CranePartKey(_crane_split_part(up)), _CranePartKey(_crane_split_part(rev)))
    raise ValueError(f"unknown ecosystem: {ecosystem!r}")


def _ver_key(ecosystem: str, version: str) -> Any:
    if _versions_mod is not None:
        return _versions_mod.key(ecosystem, version)
    return _fallback_ver_key(ecosystem, version)


# ---------------------------------------------------------------------------
# Precomputed exact 16-bucket risk multipliers
# ---------------------------------------------------------------------------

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


_CONST_G0, _P_G0, _EXP_G0 = _precompute_bucket_tables()
_MAX_BUCKET = HORIZON_DAYS + 1


def parse_version(version: str) -> tuple[int, int, int]:
    """Parse a plain MAJOR.MINOR.PATCH string (kept for helper compatibility)."""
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


def version_in_range(ver: Any, intro: Any | None, fixed: Any | None) -> bool:
    """Check half-open range membership [introduced, fixed) using comparable keys."""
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
    """Assign 1-slot jobs (individual plain upgrades or non-plain target bundles)
    to days 0..horizon-1 (capacity `slots` each) or `horizon` (unscheduled).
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
    """Choose upgrades taking at most `slots` slots on `day` minimizing quarter loss.

    Inputs:
        day: non-negative integer plan day.
        slots: integer slot budget (0..1000).
        deployments: list of unfrozen unwrapped deployment records including `packages`.
        releases: list of non-yanked unwrapped release records.
        advisories: list of unwrapped advisory records.
        exposures: list of unwrapped open exposure records for supplied deployments.

    Returns:
        List of `{"deployment_id", "ecosystem", "package", "version"}` dicts
        satisfying Stage 2 Rules 3 and 4.
    """
    if slots <= 0 or not exposures or not deployments or not releases:
        return []

    dow = day % 7
    use_horizon_solver = (slots <= HORIZON_MAX_SLOTS) and (len(exposures) <= HORIZON_MAX_EXPOSURES)

    # Cache canonical version keys per (ecosystem, version_str)
    ver_cache: dict[tuple[str, str], Any] = {}

    def _pver(eco: str, v_str: str) -> Any:
        ck = (eco, v_str)
        vk = ver_cache.get(ck)
        if vk is None:
            vk = _ver_key(eco, v_str)
            ver_cache[ck] = vk
        return vk

    # 1. Index deployments & inventories
    dep_crit: dict[str, int] = {}
    dep_windows: dict[str, set[int]] = {}
    today_dep_ids: set[str] = set()
    dep_pkg_ver: dict[tuple[str, str, str], Any] = {}  # (did, eco, pkg) -> ver_key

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

    # 2. Index non-yanked releases per (ecosystem, package) sorted ascending by canonical key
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

    # 3. Precompute per-advisory metadata, merged release-index slices, fast 16-bucket
    #    scalar lookup tables, and per-(ecosystem, package) 1D difference-array coverage.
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

    # Prefix-sum per (ecosystem, package)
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

    # 4. Precompute per-deployment lookup tables keyed by did -> (eco, pkg)
    #    dep_clean_acc[did][ep] = [target_idx, g0_sum, d0_sum, count, nxt_idx]
    #    dep_unclean_acc[did][ep] = (nxt_idx, list_of_records)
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

    # 5. SINGLE tight pass over `exposures` with O(1) precomputed bucket lookup!
    max_b = _MAX_BUCKET
    h_days = HORIZON_DAYS
    fast_get = adv_fast_tbl.get
    clean_dep_get = dep_clean_acc.get
    unclean_dep_get = dep_unclean_acc.get

    if not use_horizon_solver and not dep_unclean_acc:
        # Ultra-fast zero-allocation loop exploiting exposure ordering by deployment_id
        prev_did: Any = None
        dmap: Any = None
        prev_ep: Any = None
        acc: Any = None
        for exp in exposures:
            did = exp["deployment_id"]
            if did != prev_did:
                prev_did = did
                dmap = clean_dep_get(did)
                prev_ep = None
                acc = None
            if dmap is None:
                continue
            ft = fast_get(exp["advisory_id"])
            if ft is None:
                continue
            ep = ft[4]
            if ep is not prev_ep:
                prev_ep = ep
                acc = dmap.get(ep)
            if acc is None:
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
                acc[1] += sev * exp_g0[b_idx]
                acc[2] += sev * (50.0 if b_idx == 0 else 10.0)
            else:
                acc[1] += ft[2][b_idx]
                acc[2] += ft[3][b_idx]
            acc[3] += 1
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

    # 6. Build per-deployment upgrade options (plain + non-plain)
    #    For unclean pairs, cache the full-package 1D sweep arrays keyed by (ep, sig)
    #    so both suffix-max AND cross-deployment shared target evaluation are O(1)!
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

    # Collect per-(did, eco, pkg) member records
    # Plain records become individual 1-slot jobs; non-plain records are bundled by (eco, pkg, target_idx)!
    plain_today_jobs: list[dict[str, Any]] = []
    plain_positive_jobs: list[dict[str, Any]] = []

    nonplain_today_by_ep: dict[tuple[str, str], list[dict[str, Any]]] = defaultdict(list)
    nonplain_future_by_ep: dict[tuple[str, str], list[dict[str, Any]]] = defaultdict(list)

    # 6a. Clean fast-path entries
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
                "score_key": (
                    int(net_g0 * 1_000_000.0),
                    int(net_d0 * 1_000_000.0),
                    cnt,
                    0,
                    ver_key,
                ),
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

    # 6b. Unclean entries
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
                "score_key": (
                    int(net_g0 * 1_000_000.0),
                    int(net_d0 * 1_000_000.0),
                    closed_c,
                    -new_c,
                    ver_key,
                ),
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

    # 7. Group non-plain today members into optimal disjoint shared-target 1-slot bundles!
    #    Each bundle represents ONE slot `(eco, pkg, target_idx)` upgrading all positive
    #    eligible deployments that benefit from `target_idx`.
    def _member_eval_at_target(m: dict[str, Any], target_idx: int) -> tuple[float, float, int, int] | None:
        """Return (net_g0, net_d0, closed_c, new_c) if member `m` can legally close >=1 exposure at `target_idx`."""
        if target_idx < m["nxt"]:
            return None
        if m["is_clean"]:
            if target_idx == m["target_idx"]:
                return (m["gain0"], m["day0"], m["score_key"][2], 0)
            # If another release is also completely clean, same value as m["target_idx"]
            if ep_all_cnt[(m["ecosystem"], m["package"])][target_idx] == 0:
                return (m["gain0"], m["day0"], m["score_key"][2], 0)
            return None
        per_r = m["per_r"]
        cand = per_r[target_idx]
        if cand is None:
            return None
        _, _, ug0, ud0, cc, nc = cand
        crit = m["criticality"]
        return (crit * ug0, crit * ud0, cc, nc)

    bundle_today_jobs: list[dict[str, Any]] = []
    # Also keep non-positive today members for strict Rule 4 backfill if needed
    nonplain_leftover_today: list[dict[str, Any]] = []

    for ep, members in nonplain_today_by_ep.items():
        eco, pkg = ep
        v_strs = ep_ver_strs[ep]
        v_keys = ep_ver_keys[ep]

        # Fast path: if all members already share the exact same target_idx (e.g., max_clean_idx!)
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

        # General multi-target submodular greedy bundle partitioning for this (eco, pkg):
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
                # Clone light member view pinned to chosen_t
                m_copy = dict(m)
                m_copy["target_idx"] = chosen_t
                m_copy["version"] = v_strs[chosen_t]
                m_copy["gain0"] = mg0
                m_copy["day0"] = md0
                bundle_members.append(m_copy)
                tot_g0 += mg0
                tot_d0 += md0

            # Also check if any non-positive member can piggyback onto chosen_t for free if needed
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

    # 8. Fast path: if ALL today slots (plain + non-plain bundles + leftover non-plain targets)
    #    fit inside `slots`, take everything immediately (100% Rule 4 compliant)!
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
                    upgrades.append(
                        {
                            "deployment_id": m["deployment_id"],
                            "ecosystem": b["ecosystem"],
                            "package": b["package"],
                            "version": b["version"],
                        }
                    )
        for j in sorted(plain_today_jobs, key=lambda x: (-x["gain0"], x["deployment_id"], x["package"])):
            key = (j["deployment_id"], "plain", j["package"])
            if key not in used_dep_ep:
                used_dep_ep.add(key)
                upgrades.append(
                    {
                        "deployment_id": j["deployment_id"],
                        "ecosystem": "plain",
                        "package": j["package"],
                        "version": j["version"],
                    }
                )
        for m in sorted(nonplain_leftover_today, key=lambda x: (-x["score_key"][0], x["deployment_id"], x["ecosystem"], x["package"])):
            key = (m["deployment_id"], m["ecosystem"], m["package"])
            if key not in used_dep_ep:
                used_dep_ep.add(key)
                upgrades.append(
                    {
                        "deployment_id": m["deployment_id"],
                        "ecosystem": m["ecosystem"],
                        "package": m["package"],
                        "version": m["version"],
                    }
                )
        return upgrades

    # 9. Slot-constrained optimization: choose up to `slots` best 1-slot jobs
    #    (plain single-deployment jobs + non-plain shared-target bundles)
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
                chosen_upgrades.append(
                    {"deployment_id": m["deployment_id"], "ecosystem": eco, "package": pkg, "version": ver}
                )
                added_any = True
        for m in b["nonpos_piggyback"]:
            # Free zero-cost piggyback (only zero-or-positive net gain members were put here)
            k = (m["deployment_id"], eco, pkg)
            if k not in chosen_dep_ep and m["gain0"] >= 0.0:
                chosen_dep_ep.add(k)
                chosen_upgrades.append(
                    {"deployment_id": m["deployment_id"], "ecosystem": eco, "package": pkg, "version": ver}
                )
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
            chosen_upgrades.append(
                {
                    "deployment_id": j["deployment_id"],
                    "ecosystem": "plain",
                    "package": j["package"],
                    "version": j["version"],
                }
            )
            used_slots += 1

    all_today_pos_slots: list[dict[str, Any]] = [j for j in plain_positive_jobs if j["eligible_today"]] + bundle_today_jobs

    if all_today_pos_slots:
        if not use_horizon_solver:
            # Bounded O(N log N) gap-aware greedy selection for dense/1000-slot inputs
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
                        # Weight each member by its own window gap
                        w_sum = 0.0
                        for m in item["members"]:
                            g = _dep_gap(m["deployment_id"])
                            w_sum += m["gain0"] * (1.0 + 0.08 * (g - 1))
                        score = w_sum
                    else:
                        g = _dep_gap(item["deployment_id"])
                        score = item["gain0"] * (1.0 + 0.08 * (g - 1))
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
            # Full 14-day window-aware horizon optimizer (exact positive-cycle refinement)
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

            # Build future-window jobs (plain future + non-plain future grouped by (ep, target_idx, day_of_week))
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
                    # Aggregate daily gain curve across bundle members; if deferred to day k > 0,
                    # each member can only upgrade at its first window >= k.
                    agg_gains = [0.0] * HORIZON_DAYS
                    union_wins: set[int] = set()
                    for m in sj["members"]:
                        m_wins = m["windows_set"]
                        union_wins.update(m_wins)
                        m_gains = _member_gains_curve(m)
                        # Precompute earliest allowed offset >= k for this member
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

    # 10. Strict Rule 4 backfill: if `used_slots < slots`, fill remaining slots with any
    #     remaining eligible closing upgrades (preferring already-opened non-plain slots
    #     at 0 extra slot cost, then highest/least-negative remaining upgrades).
    if used_slots < slots:
        # First pass: piggyback any remaining non-plain members onto already-opened targets (0 extra slots!)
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
                            chosen_upgrades.append(
                                {
                                    "deployment_id": m["deployment_id"],
                                    "ecosystem": eco,
                                    "package": pkg,
                                    "version": ep_ver_strs[ep][o_tidx],
                                }
                            )
                            break

        # Second pass: open new slots from remaining plain + non-plain candidates until `used_slots == slots`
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
                chosen_upgrades.append(
                    {
                        "deployment_id": did,
                        "ecosystem": eco,
                        "package": pkg,
                        "version": obj["version"],
                    }
                )

    return chosen_upgrades
