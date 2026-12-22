"""Current fleet projection. Only scans can replace a deployment's inventory."""
from bisect import bisect_right
from collections import defaultdict
import re

import planner
from validation import ID, fields, require, version


def covered(v, spans):
    return any((lo is None or lo <= v) and (hi is None or v < hi) for lo, hi in spans)


def deadline(day, severity):
    return day + (7 if severity >= 90 else 30 if severity >= 70 else 90 if severity >= 40 else 180)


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
        self.advisories = {}
        self.by_package = defaultdict(dict)
        self.coverage = defaultdict(dict)
        self.inventory = {did: {} for did in self.deployments}
        self.opened = {}
        self.planned = set()
        self.order = self.totals = None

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
        if value not in cache:
            v = version(value)
            cache[value] = frozenset(aid for aid, spans in self.by_package[name].items()
                                     if covered(v, spans))
        return cache[value]

    def update_exposure(self, did, aid, exposed):
        key = did, aid
        if exposed:
            if key not in self.opened:
                self.opened[key] = self.day, deadline(self.day, self.advisories[aid]["severity"])
                self.order = None
        elif self.opened.pop(key, None) is not None:
            self.order = None

    def exposure(self, did, aid, day):
        opened, fix_by = self.opened[did, aid]
        adv = self.advisories[aid]
        name = adv["package"]
        return dict(deployment_id=did, advisory_id=aid, package=name,
                    version=self.inventory[did][name], opened_day=opened, fix_by=fix_by,
                    exploited=adv["exploited_day"] is not None, overdue=day > fix_by)

    def exposures(self, caller, query):
        fields(query, "", "deployment_id after limit")
        require(all(len(values) == 1 for values in query.values()))
        did = query.get("deployment_id", [None])[0]
        if did is not None:
            self.deployment(did, caller)
        limit = query.get("limit", ["100"])[0]
        require(re.fullmatch("[0-9]+", limit) and 1 <= int(limit) <= 500)
        after = ()
        if "after" in query:
            after = tuple(query["after"][0].split("/"))
            require(len(after) == 2 and all(ID.fullmatch(part) for part in after))
        if self.order is None:
            self.order = sorted(self.opened)
        start = bisect_right(self.order, max(after, (did,) if did else ()))
        rows = []
        team = caller.partition("/")[2]
        for i in range(start, len(self.order)):
            dep, aid = self.order[i]
            if did and dep != did:
                break
            if team and self.deployments[dep]["team_id"] != team:
                continue
            if len(rows) == int(limit):
                return dict(exposures=rows, has_more=True)
            rows.append(self.exposure(dep, aid, self.day))
        return dict(exposures=rows, has_more=False)

    def summary(self):
        if self.totals is None:
            overdue = exploited = risk = 0
            for (did, aid), (_, fix_by) in self.opened.items():
                adv = self.advisories[aid]
                late = self.day > fix_by
                flagged = adv["exploited_day"] is not None
                overdue += late
                exploited += flagged
                risk += (self.deployments[did]["criticality"] * adv["severity"]
                         * (10 if flagged else 1) * (5 if late else 1))
            self.totals = dict(day=self.day, open_exposures=len(self.opened),
                               overdue=overdue, exploited_open=exploited, risk=risk)
        return self.totals

    def perform(self, action, target, body, recorded=None):
        """Finish all state checks before applying a successful event."""
        day = body["day"]
        require(day >= self.day, 409, "stale_time")
        if action == "releases":
            key = body["package"], body["version"]
            require(key not in self.releases, 409, "already_released")
            self.releases[key] = body
            result = 201, {"release": body}
        elif action == "advisories":
            aid, name = body["advisory_id"], body["package"]
            require(aid not in self.advisories, 409, "already_exists")
            adv = dict(body, published_day=day, exploited_day=None)
            del adv["day"]
            self.advisories[aid] = adv
            spans = [(version(s["introduced"]) if s["introduced"] else None,
                      version(s["fixed"]) if s["fixed"] else None) for s in body["ranges"]]
            self.by_package[name][aid] = spans
            self.coverage.pop(name, None)
            self.day = day
            for did, packages in self.inventory.items():
                if name in packages:
                    self.update_exposure(did, aid, covered(version(packages[name]), spans))
            result = 201, {"advisory": adv}
        elif action == "exploited":
            adv = self.advisories[target]
            require(adv["exploited_day"] is None, 409, "already_exploited")
            adv["exploited_day"] = day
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
            dep.update({k: v for k, v in body.items() if k != "day"})
            result = 200, {"deployment": dep}
        elif action == "scans":
            dep = self.deployments[target]
            old = self.inventory[target]
            new = {p["package"]: p["version"] for p in body["packages"]}
            require(all(pair in self.releases for pair in new.items()), 409, "unknown_release")
            self.day = day
            for name in old.keys() | new.keys():
                if old.get(name) != new.get(name):
                    before = self.affected(name, old.get(name))
                    after = self.affected(name, new.get(name))
                    for aid in before ^ after:
                        self.update_exposure(target, aid, aid in after)
            self.inventory[target] = new
            dep.update(last_scan_day=day, packages=sorted(body["packages"], key=lambda p: p["package"]))
            result = 200, {"deployment": dep}
        else:
            require(action == "plans")
            require(day not in self.planned, 409, "already_planned")
            upgrades = recorded["plan"]["upgrades"] if recorded is not None else planner.choose(
                day, body["slots"], list(self.deployments.values()), list(self.releases.values()),
                list(self.advisories.values()), [self.exposure(*key, day) for key in self.opened])
            self.planned.add(day)
            result = 201, {"plan": dict(body, upgrades=upgrades)}
        self.day = day
        self.totals = None
        return result
