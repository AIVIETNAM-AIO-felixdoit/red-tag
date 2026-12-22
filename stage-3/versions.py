"""Canonical, comparable version keys. Original text stays on wire records."""
from functools import lru_cache
import re

ECOSYSTEMS = ("plain", "wren", "heron", "crane")
NUMBER = r"(?:0|[1-9][0-9]{0,8})"
TRIPLE = rf"{NUMBER}\.{NUMBER}\.{NUMBER}"
IDS = r"[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*"
WREN = re.compile(rf"({TRIPLE})(?:-({IDS}))?(?:\+{IDS})?")
HERON = re.compile(rf"(?:({NUMBER})!)?({NUMBER}(?:\.{NUMBER}){{0,4}})(?:(a|b|rc|\.post|\.dev)({NUMBER}))?")
CRANE = re.compile(rf"(?:({NUMBER}):)?([0-9][0-9A-Za-z.+~]*)(?:-([0-9A-Za-z.+~]+))?")
SUFFIXES = (".dev", "a", "b", "rc", None, ".post")
SPECIAL = {"~": -1, ".": 128, "+": 129}


def crane_part(part):
    runs = []
    for letters, digits in re.findall(r"([^0-9]*)([0-9]*)", part):
        if len(digits) > 9:
            raise ValueError("digit run too long")
        # Both the run and the part need an explicit end marker above tilde.
        chars = tuple(SPECIAL.get(c, ord(c)) for c in letters) + (0,)
        runs.append((chars, int(digits or 0)))
    return tuple(runs)


@lru_cache(maxsize=16384)
def key(ecosystem, version):
    if not isinstance(version, str) or not 1 <= len(version) <= 64:
        raise ValueError("invalid version")
    if ecosystem == "plain" and re.fullmatch(TRIPLE, version):
        return tuple(map(int, version.split(".")))
    if ecosystem == "wren" and (match := WREN.fullmatch(version)):
        core, pre = match.groups()
        ids = []
        if pre:
            for item in pre.split("."):
                if item.isdigit():
                    if not re.fullmatch(NUMBER, item):
                        raise ValueError("invalid numeric identifier")
                    ids.append((1, int(item)))
                else:
                    ids.append((0, item))
        return tuple(map(int, core.split("."))), pre is None, tuple(ids)
    if ecosystem == "heron" and (match := HERON.fullmatch(version)):
        epoch, release, suffix, number = match.groups()
        parts = tuple(map(int, release.split(".")))
        return int(epoch or 0), parts + (0,) * (5 - len(parts)), SUFFIXES.index(suffix), int(number or 0)
    if ecosystem == "crane" and (match := CRANE.fullmatch(version)):
        epoch, upstream, revision = match.groups()
        return int(epoch or 0), crane_part(upstream), crane_part(revision or "0")
    raise ValueError("invalid version")
