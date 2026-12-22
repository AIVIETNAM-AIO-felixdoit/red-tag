"""Current and historical fleet projection. Only scans can replace a deployment's inventory."""
from bisect import bisect_left, bisect_right
from collections import defaultdict
import re

import planner
from validation import ID, fields, require
from versions import ECOSYSTEMS, key as version

DAY_RE = re.compile(r"0|[1-9][0-9]*")


def identity(record):
    return record.get("ecosystem", "plain"), record["package"]


def covered(v, spans):
    return any((lo is None or lo <= v) and (hi is None or v < hi) for lo, hi in spans)


def deadline(day, severity):
    return day + (7 if severity >= 90 else 30 if severity >= 70 else 90 if severity >= 40 else 180)


def compute_via(inv, release_reqs):
    """For each running `(eco, pkg)` in `inv`, return sorted unique top-level package names reaching it."""
    if not inv:
        return {}
    edges = {}
    required = set()
    for name, ver_str in inv.items():
        eco = name[0]
        vk = version(eco, ver_str)
        req_pkgs = release_reqs.get(name, {}).get(vk, ())
        outs = []
        for req_pkg in req_pkgs:
            dep_name = (eco, req_pkg)
            if dep_name in inv:
                outs.append(dep_name)
                required.add(dep_name)
        edges[name] = outs

    via = {name: set() for name in inv}
    for top in inv:
        if top in required:
            continue
        top_pkg = top[1]
        seen = {top}
        stack = [top]
        while stack:
            cur = stack.pop()
            via[cur].add(top_pkg)
            for nxt in edges[cur]:
                if nxt not in seen:
                    seen.add(nxt)
                    stack.append(nxt)
    return {name: sorted(names) for name, names in via.items()}


class ReleaseIndex:
    """Sweep range boundaries once per package, sharing targets across deployments."""
    def __init__(self, releases, ranges, advisories, yanked):
        versions_sorted = sorted(releases)
        self.values = [releases[v] for v in versions_sorted]
        self.positions = {value: i for i, value in enumerate(versions_sorted)}
        n = len(versions_sorted)
        toggles = [0] * (n + 1)
        deltas = [0] * (n + 1)
        for bit, (aid, spans) in enumerate(ranges.items()):
            adv = advisories[aid]
            weight = adv["severity"] * (10 if adv["exploited_day"] is not None else 1)
            end = 0
            for lo, hi in sorted(spans, key=lambda span: span[0] or ()):
                left = max(end, bisect_left(versions_sorted, lo) if lo else 0)
                right = bisect_left(versions_sorted, hi) if hi else n
                if left < right:
                    toggles[left] ^= 1 << bit
                    toggles[right] ^= 1 << bit
                    deltas[left] += weight
                    deltas[right] -= weight
                    end = right
        self.masks, self.risk = [], []
        mask = risk = 0
        for i in range(n):
            mask ^= toggles[i]
            risk += deltas[i]
            self.masks.append(mask)
            self.risk.append(risk)
        available = (i for i, v in enumerate(versions_sorted) if v not in yanked)
        self.ranked = sorted(available, key=lambda i: (self.risk[i], self.masks[i].bit_count(), -i))
        self.persistent = self.masks.copy()
        for i in range(n - 2, -1, -1):
            self.persistent[i] &= self.persistent[i + 1]
        self.targets = {}

    def target(self, value):
        if value not in self.targets:
            i = self.positions[value]
            current = self.masks[i]
            self.targets[value] = None
            if current != self.persistent[i]:
                for j in self.ranked:
                    if j > i and current & ~self.masks[j]:
                        self.targets[value] = self.risk[i] - self.risk[j], self.values[j]
                        break
        return self.targets[value]


class Fleet:
    def __init__(self, seed):
        self.day = 0
        self.min_as_of = 0
        self.tokens = {seed[r + "_token"]: r for r in ("feed", "scanner", "ops")}
        self.tokens.update({t["token"]: "team/" + t["team_id"] for t in seed["teams"]})
        self.active = {caller: token for token, caller in self.tokens.items()}
        self.deployments = {
            d["deployment_id"]: dict(d, packages=[], last_scan_day=None)
            for d in seed["deployments"]
        }
        self.releases = {}
        self.release_reqs = defaultdict(dict)  # (eco, pkg) -> {ver_key: tuple(req_pkg_names)}
        self.has_requires = False
        self.versions = defaultdict(dict)
        self.yanked = defaultdict(set)
        self.freezes = defaultdict(list)
        self.indexes = {}
        self.advisories = {}
        self.by_package = defaultdict(dict)
        self.coverage = defaultdict(dict)
        self.inventory = {did: {} for did in self.deployments}
        self.opened = {}
        self.planned = set()
        self.open_ids = {did: set() for did in self.deployments}
        self.order = {}
        self.via_cache = {}
        self.due = defaultdict(int)
        self.risk_by_due = defaultdict(int)
        self.exploited = 0

        # Stage 3 historical state for O(log M) `as_of` reads (zero per-day materialization!)
        self.snap_days = []   # strictly increasing mutation days < self.day
        self.snap_data = []   # parallel (open_n, exp_n, tuple(due.items()), tuple(risk_by_due.items()))
        self.sorted_deps = sorted(self.deployments)
        self.settings_days = {did: [0] for did in self.deployments}
        self.settings_vals = {
            did: [(d["criticality"], list(d["windows"]))]
            for did, d in self.deployments.items()
        }
        self.scan_days = {did: [] for did in self.deployments}
        self.scan_vals = {did: [] for did in self.deployments}
        # exp_intervals[did][aid] = list of [opened_day, fix_by, closed_day_or_None]
        self.exp_intervals = {did: defaultdict(list) for did in self.deployments}
        self.hist_via_cache = {}
        self.release_req_spans = defaultdict(dict)  # (eco, pkg) -> {ver_key: tuple((dep_name, lo, hi), ...)}

    def freeze_days_before(self, new_day):
        """Record ONE compact snapshot at `self.day` before advancing to `new_day > self.day`.
        O(distinct fix_by buckets) time and space — safe even for day = 10**30!"""
        if new_day <= self.day:
            return
        if self.day >= self.min_as_of:
            snap = (len(self.opened), self.exploited,
                    tuple(self.due.items()), tuple(self.risk_by_due.items()))
            if self.snap_days and self.snap_days[-1] == self.day:
                self.snap_data[-1] = snap
            else:
                self.snap_days.append(self.day)
                self.snap_data.append(snap)

    def authorize(self, headers, allowed):
        auth = headers.get("Authorization", "")
        scheme, _, token = auth.partition(" ")
        caller = self.tokens.get(token)
        require(scheme.lower() == "bearer" and caller and self.active[caller] == token,
                401, "unauthenticated")
        require(caller.partition("/")[0] in allowed, 403, "forbidden")
        return caller

    def parse_as_of(self, query):
        if "as_of" not in query:
            return None
        raw = query["as_of"][0]
        require(DAY_RE.fullmatch(raw))
        val = int(raw)
        require(self.min_as_of <= val <= self.day)
        return val

    def _scan_at(self, did, as_of):
        days = self.scan_days[did]
        idx = bisect_right(days, as_of) - 1
        if idx < 0:
            return {}, [], None
        inv, pkgs = self.scan_vals[did][idx]
        return inv, pkgs, days[idx]

    def _via_for_current(self, did):
        cached = self.via_cache.get(did)
        if cached is None:
            cached = compute_via(self.inventory[did], self.release_reqs)
            self.via_cache[did] = cached
        return cached

    def _via_at(self, did, as_of, inv):
        if as_of == self.day:
            return self._via_for_current(did)
        ck = (did, as_of)
        cached = self.hist_via_cache.get(ck)
        if cached is None:
            cached = compute_via(inv, self.release_reqs)
            if len(self.hist_via_cache) > 4096:
                self.hist_via_cache.clear()
            self.hist_via_cache[ck] = cached
        return cached

    def deployment(self, did, caller, query=None):
        dep = self.deployments.get(did)
        require(dep and (not caller.startswith("team/") or caller == "team/" + dep["team_id"]),
                404, "not_found")
        if query is None:
            return dep
        fields(query, "", "as_of")
        require(all(len(values) == 1 for values in query.values()))
        as_of = self.parse_as_of(query)
        if as_of is None or as_of == self.day:
            return dep
        s_idx = bisect_right(self.settings_days[did], as_of) - 1
        crit, wins = self.settings_vals[did][s_idx]
        _inv, pkgs, last_day = self._scan_at(did, as_of)
        return dict(
            deployment_id=did,
            team_id=dep["team_id"],
            criticality=crit,
            windows=wins,
            packages=pkgs,
            last_scan_day=last_day,
        )

    def advisory(self, aid):
        require(aid in self.advisories, 404, "not_found")
        return self.advisories[aid]

    def affected(self, name, value):
        if value is None:
            return frozenset()
        cache = self.coverage[name]
        v = version(name[0], value)
        if v not in cache:
            cache[v] = frozenset(aid for aid, spans in self.by_package[name].items()
                                 if covered(v, spans))
        return cache[v]

    def account(self, did, aid, delta):
        """Aggregate base risk by deadline so time advances require no fleet scan."""
        fix_by = self.opened[did, aid][1]
        adv = self.advisories[aid]
        flagged = adv["exploited_day"] is not None
        weight = self.deployments[did]["criticality"] * adv["severity"] * (10 if flagged else 1)
        self.exploited += delta * flagged
        self.due[fix_by] += delta
        self.risk_by_due[fix_by] += delta * weight
        if not self.due[fix_by]:
            del self.due[fix_by], self.risk_by_due[fix_by]

    def update_exposure(self, did, aid, exposed, dates=None):
        key = did, aid
        if exposed == (key in self.opened):
            return
        intervals = self.exp_intervals[did][aid]
        if exposed:
            opened = self.day if dates is None else dates[aid]
            require(type(opened) is int and self.advisories[aid]["published_day"] <= opened <= self.day)
            fb = deadline(opened, self.advisories[aid]["severity"])
            self.opened[key] = opened, fb
            self.open_ids[did].add(aid)
            self.account(did, aid, 1)
            intervals.append([opened, fb, None])
        else:
            self.account(did, aid, -1)
            del self.opened[key]
            self.open_ids[did].remove(aid)
            if intervals and intervals[-1][2] is None:
                if intervals[-1][0] == self.day:
                    intervals.pop()
                else:
                    intervals[-1][2] = self.day
        self.order.pop(did, None)

    def exposure(self, did, aid, day):
        opened, fix_by = self.opened[did, aid]
        adv = self.advisories[aid]
        name = identity(adv)
        via = self._via_for_current(did).get(name, [])
        return dict(deployment_id=did, advisory_id=aid, ecosystem=name[0], package=name[1],
                    version=self.inventory[did][name], via=via, opened_day=opened, fix_by=fix_by,
                    exploited=adv["exploited_day"] is not None, overdue=day > fix_by)

    def _hist_exposure_ids(self, did, as_of, eco):
        """Return sorted list of (aid, opened_day, fix_by) open on `did` at end of `as_of`."""
        matches = []
        for aid, intervals in self.exp_intervals[did].items():
            if eco is not None and self.advisories[aid]["ecosystem"] != eco:
                continue
            # Binary/reverse check: usually 1-2 intervals per (did, aid)
            for op, fb, cl in intervals:
                if op <= as_of and (cl is None or as_of < cl):
                    matches.append((aid, op, fb))
                    break
        matches.sort(key=lambda item: item[0])
        return matches

    def exposures(self, caller, query):
        fields(query, "", "deployment_id after limit ecosystem as_of")
        require(all(len(values) == 1 for values in query.values()))
        did = query.get("deployment_id", [None])[0]
        if did is not None:
            self.deployment(did, caller)
        eco = query.get("ecosystem", [None])[0]
        require(eco is None or eco in ECOSYSTEMS)
        limit = query.get("limit", ["100"])[0]
        require(re.fullmatch("[0-9]+", limit) and 1 <= int(limit) <= 500)
        after = ()
        if "after" in query:
            after = tuple(query["after"][0].split("/"))
            require(len(after) == 2 and all(ID.fullmatch(part) for part in after))
        # Checked after `limit` and `after` per Stage 3 spec
        as_of = self.parse_as_of(query)
        limit = int(limit)
        rows = []
        team = caller.partition("/")[2]

        if as_of is None or as_of == self.day:
            for dep in [did] if did else self.sorted_deps:
                if after and dep < after[0]:
                    continue
                if team and self.deployments[dep]["team_id"] != team:
                    continue
                if dep not in self.order:
                    self.order[dep] = {None: sorted(self.open_ids[dep])}
                order = self.order[dep]
                if eco not in order:
                    order[eco] = [aid for aid in order[None] if self.advisories[aid]["ecosystem"] == eco]
                ids = order[eco]
                start = bisect_right(ids, after[1]) if after and dep == after[0] else 0
                for i in range(start, len(ids)):
                    if len(rows) == limit:
                        return dict(exposures=rows, has_more=True)
                    rows.append(self.exposure(dep, ids[i], self.day))
            return dict(exposures=rows, has_more=False)

        # Historical `as_of < self.day`
        for dep in [did] if did else self.sorted_deps:
            if after and dep < after[0]:
                continue
            if team and self.deployments[dep]["team_id"] != team:
                continue
            items = self._hist_exposure_ids(dep, as_of, eco)
            if not items:
                continue
            start = 0
            if after and dep == after[0]:
                aids_only = [it[0] for it in items]
                start = bisect_right(aids_only, after[1])
            if start >= len(items):
                continue
            inv, _pkgs, _ld = self._scan_at(dep, as_of)
            via_map = self._via_at(dep, as_of, inv)
            for i in range(start, len(items)):
                if len(rows) == limit:
                    return dict(exposures=rows, has_more=True)
                aid, opened, fix_by = items[i]
                adv = self.advisories[aid]
                name = identity(adv)
                exp_day = adv["exploited_day"]
                rows.append(dict(
                    deployment_id=dep,
                    advisory_id=aid,
                    ecosystem=name[0],
                    package=name[1],
                    version=inv[name],
                    via=via_map.get(name, []),
                    opened_day=opened,
                    fix_by=fix_by,
                    exploited=exp_day is not None and exp_day <= as_of,
                    overdue=as_of > fix_by,
                ))
        return dict(exposures=rows, has_more=False)

    def summary(self, query=None):
        as_of = None
        if query is not None:
            fields(query, "", "as_of")
            require(all(len(values) == 1 for values in query.values()))
            as_of = self.parse_as_of(query)
        if as_of is not None and as_of < self.day:
            idx = bisect_right(self.snap_days, as_of) - 1
            if idx < 0:
                return dict(day=as_of, open_exposures=0, overdue=0, exploited_open=0, risk=0)
            open_n, exp_n, due_items, risk_items = self.snap_data[idx]
            overdue = sum(n for due, n in due_items if as_of > due)
            risk = sum(val * (5 if as_of > due else 1) for due, val in risk_items)
            return dict(day=as_of, open_exposures=open_n, overdue=overdue,
                        exploited_open=exp_n, risk=risk)
        overdue = sum(n for due, n in self.due.items() if self.day > due)
        risk = sum(value * (5 if self.day > due else 1) for due, value in self.risk_by_due.items())
        return dict(day=self.day, open_exposures=len(self.opened),
                    overdue=overdue, exploited_open=self.exploited, risk=risk)

    def _rule3_ok_for_dep(self, did, moved_vks):
        """Return True iff applying `moved_vks: dict[(eco, pkg) -> ver_key]` on `did` satisfies Rule 3."""
        inv = self.inventory[did]
        # Build post-upgrade version keys lazily
        after = {name: version(name[0], val) for name, val in inv.items()}
        after.update(moved_vks)
        req_spans = self.release_req_spans
        for name, vk in after.items():
            spans = req_spans.get(name, {}).get(vk)
            if not spans:
                continue
            name_moved = name in moved_vks
            for dep_name, lo, hi in spans:
                if name_moved or dep_name in moved_vks:
                    dv = after.get(dep_name)
                    if dv is None or (lo is not None and dv < lo) or (hi is not None and dv >= hi):
                        return False
        return True

    def choose(self, day, slots):
        if not slots:
            return []
        active = {did: dep for did, dep in self.deployments.items()
                  if not any(lo <= day <= hi for lo, hi in self.freezes.get(did, ()))}
        if len(self.opened) <= 30000:
            releases = [
                (dict(row, yanked=True) if v in self.yanked[name] else row)
                for (name, v), row in self.releases.items()
            ]
            exposures = [self.exposure(did, aid, day) for did, aid in self.opened if did in active]
            return planner.choose(day, slots, list(active.values()), releases,
                                  list(self.advisories.values()), exposures)

        # Dense fast path (> 30,000 open exposures): use per-package ReleaseIndex,
        # enforcing Stage 3 Rule 3 for every candidate and combined deployment plan!
        gains = defaultdict(int)
        groups = defaultdict(list)
        has_req = self.has_requires
        req_spans = self.release_req_spans
        dep_after = {}
        dep_rev = {}
        dow = day % 7
        for did, dep in active.items():
            if dow not in dep["windows"]:
                continue
            inv = self.inventory[did]
            inv_vks = {n: version(n[0], v) for n, v in inv.items()} if has_req else None
            # Precompute reverse requirements ON each package for this deployment: d_name -> {h_name: (lo, hi)}
            rev_reqs = None
            if has_req:
                dep_after[did] = inv_vks
                rev_reqs = defaultdict(dict)
                for h_name, h_vk in inv_vks.items():
                    spans = req_spans.get(h_name, {}).get(h_vk)
                    if spans:
                        for d_name, lo, hi in spans:
                            rev_reqs[d_name][h_name] = (lo, hi)
                dep_rev[did] = rev_reqs
            for name, value in inv.items():
                idx = self.indexes.get(name)
                if idx is None:
                    idx = ReleaseIndex(self.versions[name], self.by_package[name],
                                       self.advisories, self.yanked[name])
                    self.indexes[name] = idx
                cur_vk = inv_vks[name] if has_req else version(name[0], value)
                choice = idx.target(cur_vk)
                if choice is None:
                    continue
                gain, target = choice
                if has_req:
                    t_vk = version(name[0], target)
                    # Verify Rule 3 for single move `{name: t_vk}`; if blocked, try next ranked valid target
                    ok = True
                    for d_name, lo, hi in req_spans.get(name, {}).get(t_vk, ()):
                        dv = inv_vks.get(d_name)
                        if dv is None or (lo is not None and dv < lo) or (hi is not None and dv >= hi):
                            ok = False
                            break
                    if ok and name in rev_reqs:
                        for lo, hi in rev_reqs[name].values():
                            if (lo is not None and t_vk < lo) or (hi is not None and t_vk >= hi):
                                ok = False
                                break
                    if not ok:
                        # Search ReleaseIndex.ranked for highest-gain Rule-3-valid single upgrade
                        i_pos = idx.positions[cur_vk]
                        cur_mask = idx.masks[i_pos]
                        found = None
                        for j in idx.ranked:
                            if j > i_pos and (cur_mask & ~idx.masks[j]):
                                cand_str = idx.values[j]
                                c_vk = version(name[0], cand_str)
                                c_ok = True
                                for d_name, lo, hi in req_spans.get(name, {}).get(c_vk, ()):
                                    dv = inv_vks.get(d_name)
                                    if dv is None or (lo is not None and dv < lo) or (hi is not None and dv >= hi):
                                        c_ok = False
                                        break
                                if c_ok and name in rev_reqs:
                                    for lo, hi in rev_reqs[name].values():
                                        if (lo is not None and c_vk < lo) or (hi is not None and c_vk >= hi):
                                            c_ok = False
                                            break
                                if c_ok:
                                    found = (idx.risk[i_pos] - idx.risk[j], cand_str)
                                    break
                        if found is None:
                            continue
                        gain, target = found
                group = (name, target, did if name[0] == "plain" else "")
                gains[group] += gain * dep["criticality"]
                groups[group].append(did)

        ranked_groups = sorted(groups, key=lambda g: (-gains[g], g))
        if not has_req:
            selected = ranked_groups[:slots]
            return [dict(deployment_id=did, ecosystem=g[0][0], package=g[0][1], version=g[1])
                    for g in selected for did in groups[g]]

        # Enforce combined Rule 3 per deployment incrementally in O(deg(name))
        planned_vks = defaultdict(dict)
        upgrades = []
        used_slots = 0
        for g in ranked_groups:
            if used_slots >= slots:
                break
            name, target, _ = g
            t_vk = version(name[0], target)
            t_spans = req_spans.get(name, {}).get(t_vk, ())
            added = []
            for did in groups[g]:
                if name in planned_vks[did]:
                    continue
                after = dep_after[did]
                rev = dep_rev[did]
                ok = True
                for d_name, lo, hi in t_spans:
                    dv = after.get(d_name)
                    if dv is None or (lo is not None and dv < lo) or (hi is not None and dv >= hi):
                        ok = False
                        break
                if ok and name in rev:
                    for lo, hi in rev[name].values():
                        if (lo is not None and t_vk < lo) or (hi is not None and t_vk >= hi):
                            ok = False
                            break
                if ok:
                    old_vk = after[name]
                    for d_name, _lo, _hi in req_spans.get(name, {}).get(old_vk, ()):
                        d_map = rev.get(d_name)
                        if d_map is not None:
                            d_map.pop(name, None)
                    for d_name, lo, hi in t_spans:
                        rev[d_name][name] = (lo, hi)
                    after[name] = t_vk
                    planned_vks[did][name] = t_vk
                    added.append(did)
            if added:
                used_slots += 1
                for did in added:
                    upgrades.append(dict(deployment_id=did, ecosystem=name[0], package=name[1], version=target))
        if used_slots < slots:
            # Fallback to full dependency-aware planner for Rule 4 co-upgrades, passing only
            # today's eligible deployments and lightweight exposure dicts (no via() computation).
            eligible_deps = [dep for did, dep in active.items() if dow in dep["windows"] and self.open_ids[did]]
            if eligible_deps:
                yanked = self.yanked
                releases = [
                    (dict(row, yanked=True) if (name in yanked and v in yanked[name]) else row)
                    for (name, v), row in self.releases.items()
                ]
                opened = self.opened
                advisories = self.advisories
                exposures = [
                    {
                        "deployment_id": did,
                        "advisory_id": aid,
                        "fix_by": opened[did, aid][1],
                        "exploited": advisories[aid]["exploited_day"] is not None,
                    }
                    for dep in eligible_deps
                    for did in (dep["deployment_id"],)
                    for aid in self.open_ids[did]
                ]
                return planner.choose(day, slots, eligible_deps, releases,
                                      list(advisories.values()), exposures)
        return upgrades

    def perform(self, action, target, body, recorded=None, caller="ops", dates=None):
        """Finish all state checks before applying a successful event."""
        day = body["day"]
        require(day >= self.day, 409, "stale_time")

        if action in ("releases", "yanks"):
            name = identity(body)
            v = version(name[0], body["version"])
            if action == "releases":
                require((name, v) not in self.releases, 409, "already_released")
                self.freeze_days_before(day)
                reqs = body.get("requires", [])
                release = dict(body, ecosystem=name[0], requires=reqs)
                self.releases[name, v] = release
                self.release_reqs[name][v] = tuple(r["package"] for r in reqs)
                if reqs:
                    self.has_requires = True
                    eco = name[0]
                    self.release_req_spans[name][v] = tuple(
                        ((eco, r["package"]),
                         version(eco, r["range"]["introduced"]) if r["range"]["introduced"] is not None else None,
                         version(eco, r["range"]["fixed"]) if r["range"]["fixed"] is not None else None)
                        for r in reqs
                    )
                self.versions[name][v] = body["version"]
                result = 201, {"release": release}
            else:
                require((name, v) in self.releases, 409, "unknown_release")
                require(v not in self.yanked[name], 409, "already_yanked")
                self.freeze_days_before(day)
                self.yanked[name].add(v)
                result = 200, {"yank": dict(ecosystem=name[0], package=name[1],
                                            version=self.versions[name][v], day=day)}
            self.indexes.pop(name, None)
        elif action == "freezes":
            did = body["deployment_id"]
            self.deployment(did, caller)
            self.freeze_days_before(day)
            self.freezes[did].append((body["from"], body["until"]))
            result = 201, {"freeze": body}
        elif action == "advisories":
            aid, name = body["advisory_id"], identity(body)
            require(aid not in self.advisories, 409, "already_exists")
            self.freeze_days_before(day)
            adv = dict(body, ecosystem=name[0], published_day=day, exploited_day=None)
            del adv["day"]
            self.advisories[aid] = adv
            spans = [(version(name[0], s["introduced"]) if s["introduced"] else None,
                      version(name[0], s["fixed"]) if s["fixed"] else None) for s in body["ranges"]]
            self.by_package[name][aid] = spans
            self.coverage.pop(name, None)
            self.indexes.pop(name, None)
            self.day = day
            for did, packages in self.inventory.items():
                if name in packages:
                    self.update_exposure(did, aid, covered(version(name[0], packages[name]), spans))
            result = 201, {"advisory": adv}
        elif action == "exploited":
            adv = self.advisories[target]
            require(adv["exploited_day"] is None, 409, "already_exploited")
            self.freeze_days_before(day)
            affected = [did for did in self.deployments if (did, target) in self.opened]
            for did in affected:
                self.account(did, target, -1)
            adv["exploited_day"] = day
            self.indexes.pop(identity(adv), None)
            for did in affected:
                self.account(did, target, 1)
            result = 200, {"advisory": adv}
        elif action == "tokens":
            target_caller = body["role"] if "role" in body else "team/" + body["team_id"]
            require(target_caller in self.active, 404, "not_found")
            require(body["token"] not in self.tokens, 409, "token_taken")
            self.freeze_days_before(day)
            self.tokens[body["token"]] = target_caller
            self.active[target_caller] = body["token"]
            result = 200, {"token": {k: v for k, v in body.items() if k != "token"}}
        elif action == "changes":
            dep = self.deployments[target]
            self.freeze_days_before(day)
            affected = self.open_ids[target] if "criticality" in body else ()
            for aid in affected:
                self.account(target, aid, -1)
            dep.update({k: v for k, v in body.items() if k != "day"})
            for aid in affected:
                self.account(target, aid, 1)
            # Record end-of-day settings timeline
            sd = self.settings_days[target]
            sv = self.settings_vals[target]
            snap = (dep["criticality"], list(dep["windows"]))
            if sd[-1] == day:
                sv[-1] = snap
            else:
                sd.append(day)
                sv.append(snap)
            result = 200, {"deployment": dep}
        elif action == "scans":
            dep = self.deployments[target]
            old = self.inventory[target]
            packages = body["packages"]
            new = {}
            for p in packages:
                name = identity(p)
                v = p["version"]
                if old.get(name) != v:
                    require(version(name[0], v) in self.versions.get(name, ()), 409, "unknown_release")
                new[name] = v
            self.freeze_days_before(day)
            self.day = day
            for name in old.keys() | new.keys():
                if old.get(name) != new.get(name):
                    before = self.affected(name, old.get(name))
                    after = self.affected(name, new.get(name))
                    for aid in before ^ after:
                        self.update_exposure(target, aid, aid in after, dates)
            self.inventory[target] = new
            sorted_pkgs = sorted(
                (p if "ecosystem" in p else dict(p, ecosystem="plain") for p in packages),
                key=identity,
            )
            dep.update(last_scan_day=day, packages=sorted_pkgs)
            self.via_cache.pop(target, None)
            # Record end-of-day scan timeline
            sc_days = self.scan_days[target]
            sc_vals = self.scan_vals[target]
            snap_scan = (new, sorted_pkgs)
            if sc_days and sc_days[-1] == day:
                sc_vals[-1] = snap_scan
            else:
                sc_days.append(day)
                sc_vals.append(snap_scan)
            result = 200, {"deployment": dep}
        else:
            require(action == "plans")
            require(day not in self.planned, 409, "already_planned")
            self.freeze_days_before(day)
            upgrades = (recorded["plan"]["upgrades"] if recorded is not None
                        else self.choose(day, body["slots"]))
            self.planned.add(day)
            result = 201, {"plan": dict(body, upgrades=upgrades)}
        self.day = day
        return result
