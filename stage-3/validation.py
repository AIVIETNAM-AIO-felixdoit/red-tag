"""Wire format validation. State-dependent checks happen after retry lookup."""
import re

import versions

ID = re.compile(r"[A-Za-z0-9_.:-]{1,64}")
PACKAGE = re.compile(r"[a-z0-9][a-z0-9-]{0,63}")


class Error(Exception):
    def __init__(self, status, code):
        self.status = status
        self.body = {"error": {"code": code, "message": code.replace("_", " ")}}


def require(ok, status=422, code="validation_failed"):
    if not ok:
        raise Error(status, code)


def fields(obj, required, optional=""):
    keys = set(required.split())
    require(isinstance(obj, dict) and keys <= obj.keys() <= keys.union(optional.split()))


def integer(n, low=0, high=None):
    require(type(n) is int and n >= low and (high is None or n <= high))


def string(value, pattern=None):
    require(isinstance(value, str) and value and (not pattern or pattern.fullmatch(value)))


def version(eco, value):
    string(value)
    try:
        return versions.key(eco, value)
    except ValueError:
        raise Error(422, "validation_failed") from None


def span_range(eco, span):
    fields(span, "introduced fixed")
    start, end = span["introduced"], span["fixed"]
    lo = version(eco, start) if start is not None else None
    hi = version(eco, end) if end is not None else None
    require(lo is None or hi is None or lo < hi)


def package(item):
    string(item["package"], PACKAGE)
    eco = item.get("ecosystem", "plain")
    require(eco in versions.ECOSYSTEMS)
    version(eco, item["version"])
    return eco, item["package"]


def settings(body):
    if "criticality" in body:
        integer(body["criticality"], 1, 5)
    if "windows" in body:
        windows = body["windows"]
        require(isinstance(windows, list) and windows)
        for day in windows:
            integer(day, 0, 6)
        require(len(windows) == len(set(windows)))


def reset(body):
    fields(body, "teams deployments feed_token scanner_token ops_token")
    require(isinstance(body["teams"], list) and isinstance(body["deployments"], list))
    tokens = [body[role + "_token"] for role in ("feed", "scanner", "ops")]
    teams = set()
    for team in body["teams"]:
        fields(team, "team_id token")
        string(team["team_id"], ID)
        require(team["team_id"] not in teams)
        teams.add(team["team_id"])
        tokens.append(team["token"])
    for token in tokens:
        string(token)
    require(len(set(tokens)) == len(tokens))
    deployments = set()
    for dep in body["deployments"]:
        fields(dep, "deployment_id team_id criticality windows")
        string(dep["deployment_id"], ID)
        string(dep["team_id"], ID)
        require(dep["team_id"] in teams and dep["deployment_id"] not in deployments)
        deployments.add(dep["deployment_id"])
        settings(dep)


def mutation(action, body):
    require(isinstance(body, dict))
    integer(body.get("day"))
    if action == "releases":
        fields(body, "day package version", "ecosystem requires")
        eco, pkg = package(body)
        if "requires" in body:
            reqs = body["requires"]
            require(isinstance(reqs, list) and len(reqs) <= 10)
            seen = set()
            for req in reqs:
                fields(req, "package range")
                string(req["package"], PACKAGE)
                require(req["package"] != pkg and req["package"] not in seen)
                seen.add(req["package"])
                span_range(eco, req["range"])
    elif action == "yanks":
        fields(body, "day package version", "ecosystem")
        package(body)
    elif action == "advisories":
        fields(body, "day package advisory_id ranges severity likelihood", "ecosystem")
        eco = body.get("ecosystem", "plain")
        require(eco in versions.ECOSYSTEMS)
        string(body["advisory_id"], ID)
        string(body["package"], PACKAGE)
        integer(body["severity"], 0, 100)
        integer(body["likelihood"], 0, 1000)
        ranges = body["ranges"]
        require(isinstance(ranges, list) and 1 <= len(ranges) <= 10)
        for span in ranges:
            span_range(eco, span)
    elif action == "exploited":
        fields(body, "day")
    elif action == "scans":
        fields(body, "day packages")
        require(isinstance(body["packages"], list))
        names = set()
        for item in body["packages"]:
            fields(item, "package version", "ecosystem")
            identity = package(item)
            require(identity not in names)
            names.add(identity)
    elif action == "freezes":
        fields(body, "deployment_id from until day")
        string(body["deployment_id"], ID)
        integer(body["from"], body["day"])
        integer(body["until"], body["from"])
    elif action == "changes":
        fields(body, "day", "criticality windows")
        require(len(body) > 1)
        settings(body)
    elif action == "tokens":
        fields(body, "day token", "role team_id")
        require(len(body) == 3)
        string(body["token"])
        if "role" in body:
            require(body["role"] in ("feed", "scanner"))
        else:
            string(body["team_id"], ID)
    elif action == "plans":
        fields(body, "day slots")
        integer(body["slots"], 0, 1000)
    else:
        require(False)
