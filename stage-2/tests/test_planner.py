"""Independent unit, ecosystem, shared-slot, and quarter tests for Stage 2 planner.py.

Written strictly from the Stage 1 + Stage 2 specifications.
"""

from __future__ import annotations

import os
import random
import sys
import time
import unittest
from collections import defaultdict
from functools import total_ordering
import re
from typing import Any

STAGE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if STAGE_DIR not in sys.path:
    sys.path.insert(0, STAGE_DIR)

import planner  # noqa: E402


# ---------------------------------------------------------------------------
# Independent spec reference helpers (do not share implementation with planner)
# ---------------------------------------------------------------------------

_REF_HERON = re.compile(r"^(?:(\d+)!)?(\d+(?:\.\d+){0,4})(?:(\.dev|\.post|rc|a|b)(\d+))?$")
_REF_HERON_SUF = {".dev": 0, "a": 1, "b": 2, "rc": 3, None: 4, ".post": 5}


def _ref_crane_ch(c: str) -> int:
    if c == "~":
        return -1
    if c == ".":
        return 1000
    if c == "+":
        return 1001
    return ord(c)


def _ref_crane_runs(s: str) -> list[tuple[tuple[int, ...], int]]:
    out: list[tuple[tuple[int, ...], int]] = []
    i, n = 0, len(s)
    while i < n:
        nd = []
        while i < n and not s[i].isdigit():
            nd.append(_ref_crane_ch(s[i]))
            i += 1
        nd.append(0)
        j = i
        while i < n and s[i].isdigit():
            i += 1
        out.append((tuple(nd), int(s[j:i]) if i > j else 0))
    while out and out[-1] == ((0,), 0):
        out.pop()
    return out


@total_ordering
class _RefCranePart:
    def __init__(self, s: str) -> None:
        self.runs = tuple(_ref_crane_runs(s))

    def __eq__(self, o: object) -> bool:
        return isinstance(o, _RefCranePart) and self.runs == o.runs

    def __hash__(self) -> int:
        return hash(self.runs)

    def __lt__(self, o: object) -> bool:
        assert isinstance(o, _RefCranePart)
        z = ((0,), 0)
        for i in range(max(len(self.runs), len(o.runs))):
            a = self.runs[i] if i < len(self.runs) else z
            b = o.runs[i] if i < len(o.runs) else z
            if a != b:
                return a < b
        return False


def ref_vkey(eco: str, s: str) -> Any:
    if eco == "plain":
        return tuple(int(x) for x in s.split("."))
    if eco == "wren":
        core = s.split("+", 1)[0]
        if "-" in core:
            m, pre = core.split("-", 1)
            pk = tuple((1, int(t)) if t.isdigit() else (0, t) for t in pre.split("."))
            return (*tuple(int(x) for x in m.split(".")), 0, pk)
        return (*tuple(int(x) for x in core.split(".")), 1, ())
    if eco == "heron":
        m = _REF_HERON.match(s)
        assert m, f"bad heron {s}"
        ep = int(m.group(1)) if m.group(1) else 0
        nums = [int(x) for x in m.group(2).split(".")]
        nums += [0] * (5 - len(nums))
        return (ep, tuple(nums), _REF_HERON_SUF[m.group(3)], int(m.group(4)) if m.group(4) else 0)
    if eco == "crane":
        ep, rest = (int(s.split(":", 1)[0]), s.split(":", 1)[1]) if ":" in s else (0, s)
        up, rev = rest.rsplit("-", 1) if "-" in rest else (rest, "0")
        return (ep, _RefCranePart(up), _RefCranePart(rev))
    raise AssertionError(f"unknown eco {eco}")


def ref_in_ranges(eco: str, v: str, ranges: list[dict[str, Any]]) -> bool:
    vk = ref_vkey(eco, v)
    for r in ranges:
        lo = r["introduced"]
        hi = r["fixed"]
        if (lo is None or vk >= ref_vkey(eco, lo)) and (hi is None or vk < ref_vkey(eco, hi)):
            return True
    return False


def ref_deadline(sev: int) -> int:
    if sev >= 90:
        return 7
    if sev >= 70:
        return 30
    if sev >= 40:
        return 90
    return 180


def ref_weight(dep: dict[str, Any], adv: dict[str, Any], exp: dict[str, Any], day: int) -> int:
    exp_mult = 10 if (adv["exploited_day"] is not None and adv["exploited_day"] <= day) else 1
    ov_mult = 5 if day > exp["fix_by"] else 1
    return dep["criticality"] * adv["severity"] * exp_mult * ov_mult


def count_slots(upgrades: list[dict[str, str]]) -> int:
    plain_n = 0
    nonplain_keys: set[tuple[str, str, Any]] = set()
    for u in upgrades:
        eco = u["ecosystem"]
        if eco == "plain":
            plain_n += 1
        else:
            nonplain_keys.add((eco, u["package"], ref_vkey(eco, u["version"])))
    return plain_n + len(nonplain_keys)


def verify_stage2_invariants(
    day: int,
    slots: int,
    deployments: list[dict[str, Any]],
    releases: list[dict[str, Any]],
    advisories: list[dict[str, Any]],
    exposures: list[dict[str, Any]],
    upgrades: list[dict[str, str]],
) -> None:
    """Assert Stage 2 Rules 3 & 4 (slot-counted, ecosystem-aware, exact release spelling)."""
    assert isinstance(upgrades, list)
    used_slots = count_slots(upgrades)
    assert used_slots <= slots, f"used {used_slots} slots > {slots}"

    dep_map = {d["deployment_id"]: d for d in deployments}
    adv_map = {a["advisory_id"]: a for a in advisories}
    rel_map: dict[tuple[str, str], dict[Any, str]] = defaultdict(dict)
    for r in releases:
        eco = r["ecosystem"]
        rel_map[(eco, r["package"])][ref_vkey(eco, r["version"])] = r["version"]

    seen_dep_ep: set[tuple[str, str, str]] = set()
    for u in upgrades:
        assert set(u.keys()) == {"deployment_id", "ecosystem", "package", "version"}
        did, eco, pkg, ver = u["deployment_id"], u["ecosystem"], u["package"], u["version"]
        assert did in dep_map
        dep = dep_map[did]
        assert (day % 7) in dep["windows"]
        inv = {(p["ecosystem"], p["package"]): p["version"] for p in dep["packages"]}
        assert (eco, pkg) in inv
        vk = ref_vkey(eco, ver)
        assert vk in rel_map[(eco, pkg)], f"{eco} {pkg} {ver} not released"
        assert ver == rel_map[(eco, pkg)][vk], f"upgrade must use exact release spelling {rel_map[(eco, pkg)][vk]!r}, got {ver!r}"
        assert vk > ref_vkey(eco, inv[(eco, pkg)]), f"{ver} not newer than {inv[(eco, pkg)]}"
        triple = (did, eco, pkg)
        assert triple not in seen_dep_ep, f"duplicate upgrade for {triple}"
        seen_dep_ep.add(triple)

    # Rule 4: fewer than `slots` slots only when no further legal upgrade closes an open exposure
    if used_slots < slots:
        for exp in exposures:
            did, eco, pkg = exp["deployment_id"], exp["ecosystem"], exp["package"]
            if (did, eco, pkg) in seen_dep_ep:
                continue
            dep = dep_map[did]
            if (day % 7) not in dep["windows"]:
                continue
            inv = {(p["ecosystem"], p["package"]): p["version"] for p in dep["packages"]}
            if (eco, pkg) not in inv:
                continue
            cur_vk = ref_vkey(eco, inv[(eco, pkg)])
            adv = adv_map[exp["advisory_id"]]
            for cand_vk, cand_str in rel_map[(eco, pkg)].items():
                if cand_vk > cur_vk and not ref_in_ranges(eco, cand_str, adv["ranges"]):
                    raise AssertionError(
                        f"Rule 4 violated: used {used_slots} < {slots} slots, "
                        f"but ({did}, {eco}, {pkg}) -> {cand_str} closes {exp['advisory_id']}"
                    )


def stage2_starting_policy(
    day: int,
    slots: int,
    deployments: list[dict[str, Any]],
    releases: list[dict[str, Any]],
    advisories: list[dict[str, Any]],
    exposures: list[dict[str, Any]],
) -> list[dict[str, str]]:
    """Exact Stage 2 starting policy for quarter-loss comparison."""
    if slots <= 0:
        return []
    dep_map = {d["deployment_id"]: d for d in deployments}
    adv_map = {a["advisory_id"]: a for a in advisories}
    rel_map: dict[tuple[str, str], list[tuple[Any, str]]] = defaultdict(list)
    for r in releases:
        eco = r["ecosystem"]
        rel_map[(eco, r["package"])].append((ref_vkey(eco, r["version"]), r["version"]))
    for ep in rel_map:
        rel_map[ep].sort(key=lambda x: x[0])

    # Rank open exposures eligible today with any newer closing release
    ranked: list[tuple[int, str, str, dict[str, Any]]] = []
    for exp in exposures:
        did = exp["deployment_id"]
        dep = dep_map[did]
        if (day % 7) not in dep["windows"]:
            continue
        eco, pkg = exp["ecosystem"], exp["package"]
        inv = {(p["ecosystem"], p["package"]): p["version"] for p in dep["packages"]}
        if (eco, pkg) not in inv:
            continue
        cur_vk = ref_vkey(eco, inv[(eco, pkg)])
        adv = adv_map[exp["advisory_id"]]
        if any(vk > cur_vk and not ref_in_ranges(eco, vs, adv["ranges"]) for vk, vs in rel_map.get((eco, pkg), [])):
            w = ref_weight(dep, adv, exp, day)
            ranked.append((-w, did, exp["advisory_id"], exp))
    ranked.sort(key=lambda x: (x[0], x[1], x[2]))

    chosen: list[dict[str, str]] = []
    used_triples: set[tuple[str, str, str]] = set()
    used_nonplain: set[tuple[str, str, Any]] = set()
    used_slots = 0

    for _nw, did, aid, exp in ranked:
        eco, pkg = exp["ecosystem"], exp["package"]
        if (did, eco, pkg) in used_triples:
            continue
        dep = dep_map[did]
        inv = {(p["ecosystem"], p["package"]): p["version"] for p in dep["packages"]}
        cur_vk = ref_vkey(eco, inv[(eco, pkg)])
        adv = adv_map[aid]
        for vk, vs in rel_map.get((eco, pkg), []):
            if vk <= cur_vk or ref_in_ranges(eco, vs, adv["ranges"]):
                continue
            extra = 1 if eco == "plain" else (0 if (eco, pkg, vk) in used_nonplain else 1)
            if used_slots + extra <= slots:
                used_triples.add((did, eco, pkg))
                if eco != "plain":
                    used_nonplain.add((eco, pkg, vk))
                used_slots += extra
                chosen.append({"deployment_id": did, "ecosystem": eco, "package": pkg, "version": vs})
                break
    return chosen


def simulate_stage2_quarter(
    choose_fn,
    seed: int,
    num_days: int = 90,
    num_deployments: int = 50,
    slots_per_day: int = 4,
) -> int:
    """Simulate a realistic multi-ecosystem quarter with shared slots & diverse windows."""
    rng = random.Random(seed)
    ecos = ["plain", "wren", "heron", "crane"]
    pkg_specs = [(ecos[i % 4], f"pkg-{i:02d}") for i in range(16)]

    def make_ver(eco: str, idx: int) -> str:
        if eco == "plain":
            return f"1.{idx}.0"
        if eco == "wren":
            return f"1.{idx}.0-rc.1" if idx % 3 == 1 else f"1.{idx}.0"
        if eco == "heron":
            return f"{idx}.0rc1" if idx % 3 == 1 else f"{idx}.0"
        return f"1.{idx}~rc1-1" if idx % 3 == 1 else f"1.{idx}-1"

    releases: list[dict[str, Any]] = []
    ep_versions: dict[tuple[str, str], list[str]] = defaultdict(list)
    for ep in pkg_specs:
        for k in range(5):
            v = make_ver(ep[0], k)
            releases.append({"ecosystem": ep[0], "package": ep[1], "version": v, "day": 0})
            ep_versions[ep].append(v)

    window_patterns = [[0], [2], [5], [0, 3], [1, 4], [0, 2, 4], [0, 1, 2, 3, 4, 5, 6]]
    deployments: list[dict[str, Any]] = []
    for i in range(num_deployments):
        chosen = sorted(rng.sample(pkg_specs, rng.randint(4, 8)))
        inv = [{"ecosystem": ep[0], "package": ep[1], "version": ep_versions[ep][rng.randint(0, 1)]} for ep in chosen]
        deployments.append(
            {
                "deployment_id": f"d-{i:03d}",
                "team_id": f"t-{i % 4}",
                "criticality": rng.randint(1, 5),
                "windows": sorted(rng.choice(window_patterns)),
                "packages": inv,
                "last_scan_day": 0,
            }
        )

    advisories: list[dict[str, Any]] = []
    adv_seq = 0
    open_exps: dict[tuple[str, str], dict[str, Any]] = {}

    def sync(d: int) -> None:
        adv_map = {a["advisory_id"]: a for a in advisories}
        for dep in deployments:
            did = dep["deployment_id"]
            inv = {(p["ecosystem"], p["package"]): p["version"] for p in dep["packages"]}
            for adv in advisories:
                ep = (adv["ecosystem"], adv["package"])
                key = (did, adv["advisory_id"])
                running = inv.get(ep)
                if running is not None and ref_in_ranges(ep[0], running, adv["ranges"]):
                    if key not in open_exps:
                        fb = d + ref_deadline(adv["severity"])
                        open_exps[key] = {
                            "deployment_id": did,
                            "advisory_id": adv["advisory_id"],
                            "ecosystem": ep[0],
                            "package": ep[1],
                            "version": running,
                            "opened_day": d,
                            "fix_by": fb,
                            "exploited": adv["exploited_day"] is not None,
                            "overdue": d > fb,
                        }
                    else:
                        open_exps[key]["version"] = running
                        open_exps[key]["exploited"] = adv["exploited_day"] is not None
                        open_exps[key]["overdue"] = d > open_exps[key]["fix_by"]
                else:
                    open_exps.pop(key, None)
        for e in open_exps.values():
            e["exploited"] = adv_map[e["advisory_id"]]["exploited_day"] is not None
            e["overdue"] = d > e["fix_by"]

    total_loss = 0
    for day in range(num_days):
        if day > 0 and day % 6 == 0:
            for ep in rng.sample(pkg_specs, 4):
                v = make_ver(ep[0], len(ep_versions[ep]))
                releases.append({"ecosystem": ep[0], "package": ep[1], "version": v, "day": day})
                ep_versions[ep].append(v)

        for _ in range(3 if day == 0 else (2 if day % 3 == 0 else 1)):
            ep = rng.choice(pkg_specs)
            vs = ep_versions[ep]
            adv_seq += 1
            f_idx = rng.randint(1, len(vs) - 1)
            lo = None if rng.random() < 0.35 else vs[0]
            advisories.append(
                {
                    "advisory_id": f"A-{adv_seq:04d}",
                    "ecosystem": ep[0],
                    "package": ep[1],
                    "ranges": [{"introduced": lo, "fixed": vs[f_idx]}],
                    "severity": rng.choice([30, 50, 75, 88, 95]),
                    "likelihood": rng.choice([30, 150, 400, 800]),
                    "published_day": day,
                    "exploited_day": None,
                }
            )

        for adv in advisories:
            if adv["exploited_day"] is None and rng.random() < (adv["likelihood"] / 1000.0) / 60.0:
                adv["exploited_day"] = day

        sync(day)
        exp_list = list(open_exps.values())
        upgrades = choose_fn(day, slots_per_day, deployments, releases, advisories, exp_list)
        verify_stage2_invariants(day, slots_per_day, deployments, releases, advisories, exp_list, upgrades)

        dep_map = {d["deployment_id"]: d for d in deployments}
        for u in upgrades:
            dep = dep_map[u["deployment_id"]]
            for p in dep["packages"]:
                if p["ecosystem"] == u["ecosystem"] and p["package"] == u["package"]:
                    p["version"] = u["version"]
                    break
            dep["last_scan_day"] = day

        sync(day)
        adv_map = {a["advisory_id"]: a for a in advisories}
        for e in open_exps.values():
            total_loss += ref_weight(dep_map[e["deployment_id"]], adv_map[e["advisory_id"]], e, day)

    return total_loss


class TestStage2Planner(unittest.TestCase):
    def test_ecosystem_version_order_and_equivalence(self) -> None:
        # wren: numeric pre-release NEWER than alphanumeric; build metadata ignored
        self.assertLess(planner._ver_key("wren", "1.0.0-alpha"), planner._ver_key("wren", "1.0.0-1"))
        self.assertLess(planner._ver_key("wren", "1.0.0-1"), planner._ver_key("wren", "1.0.0-2"))
        self.assertLess(planner._ver_key("wren", "1.0.0-a"), planner._ver_key("wren", "1.0.0-a.1"))
        self.assertLess(planner._ver_key("wren", "1.0.0-99"), planner._ver_key("wren", "1.0.0"))
        self.assertEqual(planner._ver_key("wren", "1.0.0+exp.1"), planner._ver_key("wren", "1.0.0+exp.2"))

        # heron: epoch, zero-padding equivalence, suffix order
        self.assertEqual(planner._ver_key("heron", "2.0"), planner._ver_key("heron", "2.0.0"))
        self.assertEqual(planner._ver_key("heron", "0!2.0"), planner._ver_key("heron", "2.0.0.0.0"))
        heron_seq = ["2.0.dev0", "2.0a0", "2.0b0", "2.0rc0", "2.0", "2.0.post0", "1!0.1"]
        for a, b in zip(heron_seq, heron_seq[1:]):
            self.assertLess(planner._ver_key("heron", a), planner._ver_key("heron", b), f"{a} !< {b}")

        # crane: epoch, tilde < end < letters < '.' < '+', leading zero equivalence, omitted rev == 0
        self.assertEqual(planner._ver_key("crane", "1.2"), planner._ver_key("crane", "1.2-0"))
        self.assertEqual(planner._ver_key("crane", "1.02-00"), planner._ver_key("crane", "1.2"))
        crane_seq = ["0~~", "0~", "0", "1.0~~", "1.0~", "1.0~rc1", "1.0", "1.0a", "1.0.1", "1.0+dfsg", "2:0.1"]
        for a, b in zip(crane_seq, crane_seq[1:]):
            self.assertLess(planner._ver_key("crane", a), planner._ver_key("crane", b), f"{a} !< {b}")

    def test_shared_slot_bundle_beats_single_plain_and_preserves_spelling(self) -> None:
        # 3 deployments on heron libz (each weight 100 -> bundle 300 in 1 slot!)
        # 1 deployment on plain libz (weight 200 in 1 slot)
        # With slots=1, planner MUST upgrade ALL 3 heron deployments to "2.0" (exact released spelling)!
        deps = [
            {"deployment_id": f"h{i}", "team_id": "t1", "criticality": 2, "windows": [0], "packages": [{"ecosystem": "heron", "package": "libz", "version": "1.0.0"}], "last_scan_day": 0}
            for i in range(3)
        ] + [
            {"deployment_id": "p0", "team_id": "t1", "criticality": 4, "windows": [0], "packages": [{"ecosystem": "plain", "package": "libz", "version": "1.0.0"}], "last_scan_day": 0}
        ]
        rels = [
            {"ecosystem": "heron", "package": "libz", "version": "1.0", "day": 0},
            {"ecosystem": "heron", "package": "libz", "version": "2.0", "day": 0},
            {"ecosystem": "plain", "package": "libz", "version": "1.0.0", "day": 0},
            {"ecosystem": "plain", "package": "libz", "version": "2.0.0", "day": 0},
        ]
        advs = [
            {"advisory_id": "AH", "ecosystem": "heron", "package": "libz", "ranges": [{"introduced": "1.0", "fixed": "2.0.0"}], "severity": 50, "likelihood": 100, "published_day": 0, "exploited_day": None},
            {"advisory_id": "AP", "ecosystem": "plain", "package": "libz", "ranges": [{"introduced": "1.0.0", "fixed": "2.0.0"}], "severity": 50, "likelihood": 100, "published_day": 0, "exploited_day": None},
        ]
        exps = [
            {"deployment_id": f"h{i}", "advisory_id": "AH", "ecosystem": "heron", "package": "libz", "version": "1.0.0", "opened_day": 0, "fix_by": 90, "exploited": False, "overdue": False}
            for i in range(3)
        ] + [
            {"deployment_id": "p0", "advisory_id": "AP", "ecosystem": "plain", "package": "libz", "version": "1.0.0", "opened_day": 0, "fix_by": 90, "exploited": False, "overdue": False}
        ]

        plan = planner.choose(0, 1, deps, rels, advs, exps)
        verify_stage2_invariants(0, 1, deps, rels, advs, exps, plan)
        self.assertEqual(len(plan), 3)
        self.assertEqual(count_slots(plan), 1)
        self.assertEqual({u["deployment_id"] for u in plan}, {"h0", "h1", "h2"})
        self.assertTrue(all(u["ecosystem"] == "heron" and u["version"] == "2.0" for u in plan))

    def test_single_shared_slot_merges_staggered_versions(self) -> None:
        # d1 runs wren 1.0.0 (A1 fixed at 1.1.0); d2 runs wren 1.1.0 (A2 fixed at 1.2.0).
        # Starting policy uses 2 slots (1.1.0 then 1.2.0); our planner upgrades BOTH to 1.2.0 in 1 slot!
        deps = [
            {"deployment_id": "d1", "team_id": "t1", "criticality": 5, "windows": [0], "packages": [{"ecosystem": "wren", "package": "core", "version": "1.0.0"}], "last_scan_day": 0},
            {"deployment_id": "d2", "team_id": "t1", "criticality": 4, "windows": [0], "packages": [{"ecosystem": "wren", "package": "core", "version": "1.1.0"}], "last_scan_day": 0},
        ]
        rels = [
            {"ecosystem": "wren", "package": "core", "version": "1.0.0", "day": 0},
            {"ecosystem": "wren", "package": "core", "version": "1.1.0", "day": 0},
            {"ecosystem": "wren", "package": "core", "version": "1.2.0", "day": 0},
        ]
        advs = [
            {"advisory_id": "A1", "ecosystem": "wren", "package": "core", "ranges": [{"introduced": "1.0.0", "fixed": "1.1.0"}], "severity": 80, "likelihood": 100, "published_day": 0, "exploited_day": None},
            {"advisory_id": "A2", "ecosystem": "wren", "package": "core", "ranges": [{"introduced": "1.1.0", "fixed": "1.2.0"}], "severity": 70, "likelihood": 100, "published_day": 0, "exploited_day": None},
        ]
        exps = [
            {"deployment_id": "d1", "advisory_id": "A1", "ecosystem": "wren", "package": "core", "version": "1.0.0", "opened_day": 0, "fix_by": 30, "exploited": False, "overdue": False},
            {"deployment_id": "d2", "advisory_id": "A2", "ecosystem": "wren", "package": "core", "version": "1.1.0", "opened_day": 0, "fix_by": 30, "exploited": False, "overdue": False},
        ]
        plan = planner.choose(0, 1, deps, rels, advs, exps)
        verify_stage2_invariants(0, 1, deps, rels, advs, exps, plan)
        self.assertEqual(len(plan), 2)
        self.assertEqual(count_slots(plan), 1)
        self.assertTrue(all(u["version"] == "1.2.0" for u in plan))

    def test_stage2_rule4_mandatory_fill_zero_and_negative(self) -> None:
        deps = [
            {"deployment_id": "d1", "team_id": "t1", "criticality": 2, "windows": [0], "packages": [{"ecosystem": "crane", "package": "net", "version": "1.0~rc1"}], "last_scan_day": 0},
            {"deployment_id": "d2", "team_id": "t1", "criticality": 2, "windows": [0], "packages": [{"ecosystem": "plain", "package": "net", "version": "1.0.0"}], "last_scan_day": 0},
        ]
        rels = [
            {"ecosystem": "crane", "package": "net", "version": "1.0~rc1", "day": 0},
            {"ecosystem": "crane", "package": "net", "version": "1.0", "day": 0},
            {"ecosystem": "plain", "package": "net", "version": "1.0.0", "day": 0},
            {"ecosystem": "plain", "package": "net", "version": "1.1.0", "day": 0},
        ]
        advs = [
            {"advisory_id": "C0", "ecosystem": "crane", "package": "net", "ranges": [{"introduced": None, "fixed": "1.0"}], "severity": 0, "likelihood": 0, "published_day": 0, "exploited_day": None},
            {"advisory_id": "P1", "ecosystem": "plain", "package": "net", "ranges": [{"introduced": "1.0.0", "fixed": "1.1.0"}], "severity": 10, "likelihood": 0, "published_day": 0, "exploited_day": None},
            {"advisory_id": "P2", "ecosystem": "plain", "package": "net", "ranges": [{"introduced": "1.1.0", "fixed": None}], "severity": 95, "likelihood": 900, "published_day": 0, "exploited_day": 0},
        ]
        exps = [
            {"deployment_id": "d1", "advisory_id": "C0", "ecosystem": "crane", "package": "net", "version": "1.0~rc1", "opened_day": 0, "fix_by": 180, "exploited": False, "overdue": False},
            {"deployment_id": "d2", "advisory_id": "P1", "ecosystem": "plain", "package": "net", "version": "1.0.0", "opened_day": 0, "fix_by": 180, "exploited": False, "overdue": False},
        ]
        plan2 = planner.choose(0, 2, deps, rels, advs, exps)
        verify_stage2_invariants(0, 2, deps, rels, advs, exps, plan2)
        self.assertEqual(count_slots(plan2), 2)

    def test_beats_stage2_starting_policy_across_quarters(self) -> None:
        for seed in (1, 7, 42, 99):
            base = simulate_stage2_quarter(stage2_starting_policy, seed=seed, num_days=90, slots_per_day=4)
            ours = simulate_stage2_quarter(planner.choose, seed=seed, num_days=90, slots_per_day=4)
            self.assertLess(
                ours,
                base * 0.90,
                f"seed={seed}: expected >10% lower Stage 2 quarter loss ({ours} vs {base})",
            )

    def test_stage2_dense_180k_crane_and_heron_latency(self) -> None:
        rnd = random.Random(11)
        vs = [f"1.{i}-1" for i in range(3000)]
        rels = [{"ecosystem": "crane", "package": "p0", "version": v, "day": 0} for v in vs]
        advs = []
        for i in range(600):
            ranges = []
            for _ in range(10):
                a = rnd.randrange(0, 2999)
                ranges.append({"introduced": vs[a], "fixed": vs[rnd.randrange(a + 1, min(3000, a + 4))]})
            ranges[0] = {"introduced": None, "fixed": vs[rnd.randrange(1500, 3000)]}
            advs.append(
                {
                    "advisory_id": f"A{i}",
                    "ecosystem": "crane",
                    "package": "p0",
                    "ranges": ranges,
                    "severity": rnd.randint(0, 100),
                    "likelihood": rnd.randint(0, 1000),
                    "published_day": 0,
                    "exploited_day": None,
                }
            )
        deps, exps = [], []
        for d in range(300):
            v = vs[rnd.randrange(0, 1000)]
            deps.append(
                {
                    "deployment_id": f"d{d}",
                    "team_id": "t",
                    "criticality": rnd.randint(1, 5),
                    "windows": list(range(7)),
                    "packages": [{"ecosystem": "crane", "package": "p0", "version": v}],
                    "last_scan_day": 0,
                }
            )
            for a in advs:
                exps.append(
                    {
                        "deployment_id": f"d{d}",
                        "advisory_id": a["advisory_id"],
                        "ecosystem": "crane",
                        "package": "p0",
                        "version": v,
                        "opened_day": 0,
                        "fix_by": 30,
                        "exploited": False,
                        "overdue": False,
                    }
                )

        t0 = time.perf_counter()
        plan = planner.choose(1, 12, deps, rels, advs, exps)
        elapsed = time.perf_counter() - t0
        self.assertEqual(len(plan), 300)  # all 300 crane deployments upgraded in 1 shared slot!
        self.assertEqual(count_slots(plan), 1)
        self.assertLess(elapsed, 0.5, f"Stage 2 dense crane 180k choose() took {elapsed:.3f}s")


if __name__ == "__main__":
    unittest.main()
