"""Current fleet projection. Only scans can replace a deployment's inventory."""
from bisect import bisect_left, bisect_right
from collections import defaultdict
import re

import planner
from validation import ID, fields, require
from versions import ECOSYSTEMS, key as version


def identity(record):
    return record.get("ecosystem", "plain"), record["package"]


def covered(v, spans):
    return any((lo is None or lo <= v) and (hi is None or v < hi) for lo, hi in spans)


def deadline(day, severity):
    return day + (7 if severity >= 90 else 30 if severity >= 70 else 90 if severity >= 40 else 180)


class ReleaseIndex:
    """Sweep range boundaries once per package, sharing targets across deployments."""
    def __init__(self, releases, ranges, advisories, yanked):
        versions = sorted(releases)
        self.values = [releases[v] for v in versions]
        self.positions = {value: i for i, value in enumerate(versions)}
        n = len(versions)
        toggles = [0] * (n + 1)
        deltas = [0] * (n + 1)
        for bit, (aid, spans) in enumerate(ranges.items()):
            adv = advisories[aid]
            weight = adv["severity"] * (10 if adv["exploited_day"] is not None else 1)
            end = 0
            # Trim overlap so each advisory contributes at most once per release.
            for lo, hi in sorted(spans, key=lambda span: span[0] or ()):
                left = max(end, bisect_left(versions, lo) if lo else 0)
                right = bisect_left(versions, hi) if hi else n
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
        available = (i for i, v in enumerate(versions) if v not in yanked)
        self.ranked = sorted(available, key=lambda i: (self.risk[i], self.masks[i].bit_count(), -i))
        # A bit in the suffix intersection can never be cleared by an upgrade.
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
        self.tokens = {seed[r + "_token"]: r for r in ("feed", "scanner", "ops")}
        self.tokens.update({t["token"]: "team/" + t["team_id"] for t in seed["teams"]})
        self.active = {caller: token for token, caller in self.tokens.items()}
        self.deployments = {
            d["deployment_id"]: dict(d, packages=[], last_scan_day=None)
            for d in seed["deployments"]
        }
        self.releases = {}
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
        self.due = defaultdict(int)
        self.risk_by_due = defaultdict(int)
        self.exploited = 0

    def authorize(self, headers, allowed):
        auth = headers.get("Authorization", "")
        scheme, _, token = auth.partition(" ")
        caller = self.tokens.get(token)
        require(scheme.lower() == "bearer" and caller and self.active[caller] == token,
                401, "unauthenticated")
        require(caller.partition("/")[0] in allowed, 403, "forbidden")
        return caller

    def deployment(self, did, caller):
        dep = self.deployments.get(did)
        require(dep and (not caller.startswith("team/") or caller == "team/" + dep["team_id"]),
                404, "not_found")
        return dep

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
        if exposed:
            opened = self.day if dates is None else dates[aid]
            require(type(opened) is int and self.advisories[aid]["published_day"] <= opened <= self.day)
            self.opened[key] = opened, deadline(opened, self.advisories[aid]["severity"])
            self.open_ids[did].add(aid)
            self.account(did, aid, 1)
        else:
            self.account(did, aid, -1)
            del self.opened[key]
            self.open_ids[did].remove(aid)
        self.order.pop(did, None)

    def exposure(self, did, aid, day):
        opened, fix_by = self.opened[did, aid]
        adv = self.advisories[aid]
        name = identity(adv)
        return dict(deployment_id=did, advisory_id=aid, ecosystem=name[0], package=name[1],
                    version=self.inventory[did][name], opened_day=opened, fix_by=fix_by,
                    exploited=adv["exploited_day"] is not None, overdue=day > fix_by)

    def exposures(self, caller, query):
        fields(query, "", "deployment_id after limit ecosystem")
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
        limit = int(limit)
        rows = []
        team = caller.partition("/")[2]
        for dep in [did] if did else sorted(self.deployments):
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

    def summary(self):
        overdue = sum(n for due, n in self.due.items() if self.day > due)
        risk = sum(value * (5 if self.day > due else 1) for due, value in self.risk_by_due.items())
        return dict(day=self.day, open_exposures=len(self.opened),
                    overdue=overdue, exploited_open=self.exploited, risk=risk)

    def choose(self, day, slots):
        if not slots:
            return []
        active = {did: dep for did, dep in self.deployments.items()
                  if not any(lo <= day <= hi for lo, hi in self.freezes.get(did, ()))}
        if len(self.opened) <= 30000:
            releases = [row for (name, v), row in self.releases.items() if v not in self.yanked[name]]
            exposures = [self.exposure(did, aid, day) for did, aid in self.opened if did in active]
            return planner.choose(day, slots, list(active.values()), releases,
                                  list(self.advisories.values()), exposures)

        # Each pair nominates its best closing release. Shared targets compete
        # for slots by the total net reduction across all their deployments.
        gains = defaultdict(int)
        groups = defaultdict(list)
        for did, dep in active.items():
            if day % 7 not in dep["windows"]:
                continue
            for name, value in self.inventory[did].items():
                if name not in self.indexes:
                    self.indexes[name] = ReleaseIndex(self.versions[name], self.by_package[name],
                                                      self.advisories, self.yanked[name])
                choice = self.indexes[name].target(version(name[0], value))
                if choice is not None:
                    gain, target = choice
                    group = (name, target, did if name[0] == "plain" else "")
                    gains[group] += gain * dep["criticality"]
                    groups[group].append(did)
        selected = sorted(groups, key=lambda g: (-gains[g], g))[:slots]
        return [dict(deployment_id=did, ecosystem=g[0][0], package=g[0][1], version=g[1])
                for g in selected for did in groups[g]]

    def perform(self, action, target, body, recorded=None, caller="ops", dates=None):
        """Finish all state checks before applying a successful event."""
        day = body["day"]
        require(day >= self.day, 409, "stale_time")
        if action in ("releases", "yanks"):
            name = identity(body)
            v = version(name[0], body["version"])
            if action == "releases":
                require((name, v) not in self.releases, 409, "already_released")
                release = dict(body, ecosystem=name[0])
                self.releases[name, v] = release
                self.versions[name][v] = body["version"]
                result = 201, {"release": release}
            else:
                require((name, v) in self.releases, 409, "unknown_release")
                require(v not in self.yanked[name], 409, "already_yanked")
                self.yanked[name].add(v)
                result = 200, {"yank": dict(self.releases[name, v], day=day)}
            self.indexes.pop(name, None)
        elif action == "freezes":
            did = body["deployment_id"]
            self.deployment(did, caller)
            self.freezes[did].append((body["from"], body["until"]))
            result = 201, {"freeze": body}
        elif action == "advisories":
            aid, name = body["advisory_id"], identity(body)
            require(aid not in self.advisories, 409, "already_exists")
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
            affected = [did for did in self.deployments if (did, target) in self.opened]
            for did in affected:
                self.account(did, target, -1)
            adv["exploited_day"] = day
            self.indexes.pop(identity(adv), None)
            for did in affected:
                self.account(did, target, 1)
            result = 200, {"advisory": adv}
        elif action == "tokens":
            caller = body["role"] if "role" in body else "team/" + body["team_id"]
            require(caller in self.active, 404, "not_found")
            require(body["token"] not in self.tokens, 409, "token_taken")
            self.tokens[body["token"]] = caller
            self.active[caller] = body["token"]
            result = 200, {"token": {k: v for k, v in body.items() if k != "token"}}
        elif action == "changes":
            dep = self.deployments[target]
            affected = self.open_ids[target] if "criticality" in body else ()
            for aid in affected:
                self.account(target, aid, -1)
            dep.update({k: v for k, v in body.items() if k != "day"})
            for aid in affected:
                self.account(target, aid, 1)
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
            self.day = day
            for name in old.keys() | new.keys():
                if old.get(name) != new.get(name):
                    before = self.affected(name, old.get(name))
                    after = self.affected(name, new.get(name))
                    for aid in before ^ after:
                        self.update_exposure(target, aid, aid in after, dates)
            self.inventory[target] = new
            dep.update(last_scan_day=day, packages=sorted(
                (p if "ecosystem" in p else dict(p, ecosystem="plain") for p in packages),
                key=identity))
            result = 200, {"deployment": dep}
        else:
            require(action == "plans")
            require(day not in self.planned, 409, "already_planned")
            upgrades = (recorded["plan"]["upgrades"] if recorded is not None
                        else self.choose(day, body["slots"]))
            self.planned.add(day)
            result = 201, {"plan": dict(body, upgrades=upgrades)}
        self.day = day
        return result
