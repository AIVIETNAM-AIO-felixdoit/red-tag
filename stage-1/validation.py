"""Wire format validation. State-dependent checks happen after retry lookup."""
import re

ID = re.compile(r"[A-Za-z0-9_.:-]{1,64}")
PACKAGE = re.compile(r"[a-z0-9][a-z0-9-]{0,63}")
VERSION = re.compile(r"(?:0|[1-9][0-9]{0,8})(?:\.(?:0|[1-9][0-9]{0,8})){2}")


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


def version(value):
    string(value, VERSION)
    return tuple(map(int, value.split(".")))


def package(item):
    string(item["package"], PACKAGE)
    version(item["version"])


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
        fields(body, "day package version")
        package(body)
    elif action == "advisories":
        fields(body, "day package advisory_id ranges severity likelihood")
        string(body["advisory_id"], ID)
        string(body["package"], PACKAGE)
        integer(body["severity"], 0, 100)
        integer(body["likelihood"], 0, 1000)
        ranges = body["ranges"]
        require(isinstance(ranges, list) and 1 <= len(ranges) <= 10)
        for span in ranges:
            fields(span, "introduced fixed")
            start, end = span["introduced"], span["fixed"]
            lo = version(start) if start is not None else None
            hi = version(end) if end is not None else None
            require(lo is None or hi is None or lo < hi)
    elif action == "exploited":
        fields(body, "day")
    elif action == "scans":
        fields(body, "day packages")
        require(isinstance(body["packages"], list))
        names = set()
        for item in body["packages"]:
            fields(item, "package version")
            package(item)
            require(item["package"] not in names)
            names.add(item["package"])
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
