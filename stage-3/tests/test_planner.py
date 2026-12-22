"""Independent unit, dependency co-upgrade, shared-slot, and dense latency tests for Stage 3 planner.py.

Written strictly from the Stage 1–3 specifications.
"""

from __future__ import annotations

import os
import random
import sys
import time
import unittest
from collections import defaultdict
from typing import Any

STAGE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if STAGE_DIR not in sys.path:
    sys.path.insert(0, STAGE_DIR)

import planner  # noqa: E402
import versions  # noqa: E402


def _in_range(eco: str, vk: Any, rng: dict[str, Any]) -> bool:
    lo = rng.get("introduced")
    hi = rng.get("fixed")
    if lo is not None and vk < versions.key(eco, lo):
        return False
    if hi is not None and vk >= versions.key(eco, hi):
        return False
    return True


def _count_slots(upgrades: list[dict[str, str]]) -> int:
    plain_n = 0
    np_set: set[tuple[str, str, Any]] = set()
    for u in upgrades:
        eco = u["ecosystem"]
        if eco == "plain":
            plain_n += 1
        else:
            np_set.add((eco, u["package"], versions.key(eco, u["version"])))
    return plain_n + len(np_set)


def _verify_rule3(
    day: int,
    slots: int,
    deployments: list[dict[str, Any]],
    releases: list[dict[str, Any]],
    upgrades: list[dict[str, str]],
) -> None:
    assert _count_slots(upgrades) <= slots
    dep_map = {d["deployment_id"]: d for d in deployments}
    reqs_by_ep_vk: dict[tuple[str, str], dict[Any, list[dict[str, Any]]]] = defaultdict(dict)
    unyanked: dict[tuple[str, str], dict[Any, str]] = defaultdict(dict)
    for r in releases:
        eco = r.get("ecosystem", "plain")
        ep = (eco, r["package"])
        vk = versions.key(eco, r["version"])
        reqs_by_ep_vk[ep][vk] = r.get("requires", [])
        if not r.get("yanked") and r.get("yanked_day") is None:
            unyanked[ep][vk] = r["version"]

    by_dep: dict[str, dict[tuple[str, str], Any]] = defaultdict(dict)
    for u in upgrades:
        did, eco, pkg, ver = u["deployment_id"], u["ecosystem"], u["package"], u["version"]
        dep = dep_map[did]
        assert (day % 7) in dep["windows"]
        inv = {(p.get("ecosystem", "plain"), p["package"]): versions.key(p.get("ecosystem", "plain"), p["version"]) for p in dep["packages"]}
        ep = (eco, pkg)
        assert ep in inv
        vk = versions.key(eco, ver)
        assert vk in unyanked[ep] and unyanked[ep][vk] == ver
        assert vk > inv[ep]
        assert ep not in by_dep[did]
        by_dep[did][ep] = vk

    # Check Stage 3 Rule 3: every requirement OF an upgraded package AND ON an upgraded package holds
    for did, moved in by_dep.items():
        dep = dep_map[did]
        after = {(p.get("ecosystem", "plain"), p["package"]): versions.key(p.get("ecosystem", "plain"), p["version"]) for p in dep["packages"]}
        after.update(moved)
        for ep, vk in after.items():
            for req in reqs_by_ep_vk.get(ep, {}).get(vk, []):
                req_ep = (ep[0], req["package"])
                if ep in moved or req_ep in moved:
                    dv = after.get(req_ep)
                    assert dv is not None and _in_range(ep[0], dv, req["range"]), (
                        f"Rule 3 violated on {did}: {ep} requires {req_ep} in {req['range']}, got {dv}"
                    )


class TestStage3Planner(unittest.TestCase):
    def test_spec_example_co_upgrade_slots_2_vs_3(self) -> None:
        # Exact example from Stage 3 specification ("Plans"):
        # libz, api, worker at 1.0.0; both clients require libz < 1.1.0;
        # api 2.0.0 requires libz >= 1.1.0; worker 2.0.0 requires libz in [1.1.0, 2.0.0).
        # libz 1.1.0 and 2.0.0 both released.
        deps = [{
            "deployment_id": "d1", "team_id": "t1", "criticality": 4, "windows": [0],
            "packages": [
                {"ecosystem": "plain", "package": "api", "version": "1.0.0"},
                {"ecosystem": "plain", "package": "libz", "version": "1.0.0"},
                {"ecosystem": "plain", "package": "worker", "version": "1.0.0"},
            ],
            "last_scan_day": 0,
        }]
        rels = [
            {"ecosystem": "plain", "package": "libz", "version": "1.0.0", "day": 0, "requires": []},
            {"ecosystem": "plain", "package": "libz", "version": "1.1.0", "day": 0, "requires": []},
            {"ecosystem": "plain", "package": "libz", "version": "2.0.0", "day": 0, "requires": []},
            {"ecosystem": "plain", "package": "api", "version": "1.0.0", "day": 0, "requires": [{"package": "libz", "range": {"introduced": None, "fixed": "1.1.0"}}]},
            {"ecosystem": "plain", "package": "api", "version": "2.0.0", "day": 0, "requires": [{"package": "libz", "range": {"introduced": "1.1.0", "fixed": None}}]},
            {"ecosystem": "plain", "package": "worker", "version": "1.0.0", "day": 0, "requires": [{"package": "libz", "range": {"introduced": None, "fixed": "1.1.0"}}]},
            {"ecosystem": "plain", "package": "worker", "version": "2.0.0", "day": 0, "requires": [{"package": "libz", "range": {"introduced": "1.1.0", "fixed": "2.0.0"}}]},
        ]
        advs = [{
            "advisory_id": "A1", "ecosystem": "plain", "package": "libz",
            "ranges": [{"introduced": None, "fixed": "1.1.0"}],
            "severity": 90, "likelihood": 500, "published_day": 0, "exploited_day": None,
        }]
        exps = [{
            "deployment_id": "d1", "advisory_id": "A1", "ecosystem": "plain", "package": "libz",
            "version": "1.0.0", "via": ["api", "worker"], "opened_day": 0, "fix_by": 7,
            "exploited": False, "overdue": False,
        }]

        # With 2 slots: no valid set fits -> empty plan!
        p2 = planner.choose(0, 2, deps, rels, advs, exps)
        _verify_rule3(0, 2, deps, rels, p2)
        self.assertEqual(p2, [])

        # With 3 slots: MUST upgrade api->2.0.0, worker->2.0.0, libz->1.1.0 (NOT 2.0.0)!
        p3 = planner.choose(0, 3, deps, rels, advs, exps)
        _verify_rule3(0, 3, deps, rels, p3)
        by_pkg = {u["package"]: u["version"] for u in p3}
        self.assertEqual(by_pkg, {"api": "2.0.0", "libz": "1.1.0", "worker": "2.0.0"})

    def test_preexisting_broken_req_does_not_block_unrelated_upgrade(self) -> None:
        # d1 runs a@1.0.0 (requires b >= 2.0.0, BROKEN since b is 1.0.0!) AND c@1.0.0 (exposed)
        deps = [{
            "deployment_id": "d1", "team_id": "t1", "criticality": 3, "windows": [0],
            "packages": [
                {"ecosystem": "plain", "package": "a", "version": "1.0.0"},
                {"ecosystem": "plain", "package": "b", "version": "1.0.0"},
                {"ecosystem": "plain", "package": "c", "version": "1.0.0"},
            ],
            "last_scan_day": 0,
        }]
        rels = [
            {"ecosystem": "plain", "package": "a", "version": "1.0.0", "day": 0, "requires": [{"package": "b", "range": {"introduced": "2.0.0", "fixed": None}}]},
            {"ecosystem": "plain", "package": "b", "version": "1.0.0", "day": 0, "requires": []},
            {"ecosystem": "plain", "package": "c", "version": "1.0.0", "day": 0, "requires": []},
            {"ecosystem": "plain", "package": "c", "version": "1.1.0", "day": 0, "requires": []},
        ]
        advs = [{
            "advisory_id": "AC", "ecosystem": "plain", "package": "c",
            "ranges": [{"introduced": None, "fixed": "1.1.0"}],
            "severity": 80, "likelihood": 100, "published_day": 0, "exploited_day": None,
        }]
        exps = [{
            "deployment_id": "d1", "advisory_id": "AC", "ecosystem": "plain", "package": "c",
            "version": "1.0.0", "via": ["c"], "opened_day": 0, "fix_by": 30, "exploited": False, "overdue": False,
        }]
        plan = planner.choose(0, 1, deps, rels, advs, exps)
        _verify_rule3(0, 1, deps, rels, plan)
        self.assertEqual(plan, [{"deployment_id": "d1", "ecosystem": "plain", "package": "c", "version": "1.1.0"}])

    def test_cannot_upgrade_to_release_requiring_missing_package(self) -> None:
        deps = [{
            "deployment_id": "d1", "team_id": "t1", "criticality": 3, "windows": [0],
            "packages": [{"ecosystem": "wren", "package": "app", "version": "1.0.0"}],
            "last_scan_day": 0,
        }]
        rels = [
            {"ecosystem": "wren", "package": "app", "version": "1.0.0", "day": 0, "requires": []},
            {"ecosystem": "wren", "package": "app", "version": "1.1.0", "day": 0, "requires": []},
            {"ecosystem": "wren", "package": "app", "version": "2.0.0", "day": 0, "requires": [{"package": "missing-dep", "range": {"introduced": "1.0.0", "fixed": None}}]},
        ]
        advs = [{
            "advisory_id": "A1", "ecosystem": "wren", "package": "app",
            "ranges": [{"introduced": None, "fixed": "1.1.0"}],
            "severity": 80, "likelihood": 100, "published_day": 0, "exploited_day": None,
        }]
        exps = [{
            "deployment_id": "d1", "advisory_id": "A1", "ecosystem": "wren", "package": "app",
            "version": "1.0.0", "via": ["app"], "opened_day": 0, "fix_by": 30, "exploited": False, "overdue": False,
        }]
        plan = planner.choose(0, 1, deps, rels, advs, exps)
        _verify_rule3(0, 1, deps, rels, plan)
        self.assertEqual(plan, [{"deployment_id": "d1", "ecosystem": "wren", "package": "app", "version": "1.1.0"}])

    def test_shared_nonplain_co_upgrade_wave_beats_single_plain(self) -> None:
        # 8 wren deployments need 3-slot shared co-upgrade {lib: 1.1.0, api: 2.0.0, worker: 2.0.0}
        # 1 plain deployment has a 1-slot exposure (weight 300)
        # With slots=3: planner MUST spend all 3 slots on the 8-deployment shared wave (24 upgrades, 8*400=3200)
        # instead of burning 1 slot on plain (300) and leaving only 2 slots (blocking the wave)!
        deps = [
            {
                "deployment_id": f"w{i}", "team_id": "t1", "criticality": 4, "windows": [0],
                "packages": [
                    {"ecosystem": "wren", "package": "api", "version": "1.0.0"},
                    {"ecosystem": "wren", "package": "lib", "version": "1.0.0"},
                    {"ecosystem": "wren", "package": "worker", "version": "1.0.0"},
                ],
                "last_scan_day": 0,
            }
            for i in range(8)
        ] + [{
            "deployment_id": "p0", "team_id": "t1", "criticality": 3, "windows": [0],
            "packages": [{"ecosystem": "plain", "package": "solo", "version": "1.0.0"}],
            "last_scan_day": 0,
        }]
        rels = [
            {"ecosystem": "wren", "package": "lib", "version": "1.0.0", "day": 0, "requires": []},
            {"ecosystem": "wren", "package": "lib", "version": "1.1.0", "day": 0, "requires": []},
            {"ecosystem": "wren", "package": "lib", "version": "2.0.0", "day": 0, "requires": []},
            {"ecosystem": "wren", "package": "api", "version": "1.0.0", "day": 0, "requires": [{"package": "lib", "range": {"introduced": None, "fixed": "1.1.0"}}]},
            {"ecosystem": "wren", "package": "api", "version": "2.0.0", "day": 0, "requires": [{"package": "lib", "range": {"introduced": "1.1.0", "fixed": None}}]},
            {"ecosystem": "wren", "package": "worker", "version": "1.0.0", "day": 0, "requires": [{"package": "lib", "range": {"introduced": None, "fixed": "1.1.0"}}]},
            {"ecosystem": "wren", "package": "worker", "version": "2.0.0", "day": 0, "requires": [{"package": "lib", "range": {"introduced": "1.1.0", "fixed": "2.0.0"}}]},
            {"ecosystem": "plain", "package": "solo", "version": "1.0.0", "day": 0, "requires": []},
            {"ecosystem": "plain", "package": "solo", "version": "1.1.0", "day": 0, "requires": []},
        ]
        advs = [
            {"advisory_id": "AW", "ecosystem": "wren", "package": "lib", "ranges": [{"introduced": None, "fixed": "1.1.0"}], "severity": 95, "likelihood": 900, "published_day": 0, "exploited_day": None},
            {"advisory_id": "AP", "ecosystem": "plain", "package": "solo", "ranges": [{"introduced": None, "fixed": "1.1.0"}], "severity": 100, "likelihood": 100, "published_day": 0, "exploited_day": None},
        ]
        exps = [
            {"deployment_id": f"w{i}", "advisory_id": "AW", "ecosystem": "wren", "package": "lib", "version": "1.0.0", "via": ["api", "worker"], "opened_day": 0, "fix_by": 7, "exploited": False, "overdue": False}
            for i in range(8)
        ] + [
            {"deployment_id": "p0", "advisory_id": "AP", "ecosystem": "plain", "package": "solo", "version": "1.0.0", "via": ["solo"], "opened_day": 0, "fix_by": 7, "exploited": False, "overdue": False}
        ]

        plan = planner.choose(0, 3, deps, rels, advs, exps)
        _verify_rule3(0, 3, deps, rels, plan)
        self.assertEqual(_count_slots(plan), 3)
        self.assertEqual(len(plan), 24)
        self.assertEqual({u["deployment_id"] for u in plan}, {f"w{i}" for i in range(8)})

    def test_running_yanked_release_requires_still_enforced(self) -> None:
        # d1 runs yanked api@1.0.0 (requires libz < 1.1.0) and libz@1.0.0.
        # Planner must NOT break api@1.0.0's requirement and must NOT target yanked releases.
        deps = [{
            "deployment_id": "d1", "team_id": "t1", "criticality": 4, "windows": [0],
            "packages": [
                {"ecosystem": "plain", "package": "api", "version": "1.0.0"},
                {"ecosystem": "plain", "package": "libz", "version": "1.0.0"},
            ],
            "last_scan_day": 0,
        }]
        rels = [
            {"ecosystem": "plain", "package": "api", "version": "1.0.0", "day": 0, "yanked": True, "requires": [{"package": "libz", "range": {"introduced": None, "fixed": "1.1.0"}}]},
            {"ecosystem": "plain", "package": "api", "version": "2.0.0", "day": 0, "requires": [{"package": "libz", "range": {"introduced": "1.1.0", "fixed": None}}]},
            {"ecosystem": "plain", "package": "libz", "version": "1.0.0", "day": 0, "requires": []},
            {"ecosystem": "plain", "package": "libz", "version": "1.1.0", "day": 0, "requires": []},
        ]
        advs = [{
            "advisory_id": "A1", "ecosystem": "plain", "package": "libz",
            "ranges": [{"introduced": None, "fixed": "1.1.0"}],
            "severity": 90, "likelihood": 100, "published_day": 0, "exploited_day": None,
        }]
        exps = [{
            "deployment_id": "d1", "advisory_id": "A1", "ecosystem": "plain", "package": "libz",
            "version": "1.0.0", "via": ["api"], "opened_day": 0, "fix_by": 7, "exploited": False, "overdue": False,
        }]

        # With 1 slot: upgrading libz alone breaks yanked api@1.0.0 -> MUST return []!
        p1 = planner.choose(0, 1, deps, rels, advs, exps)
        _verify_rule3(0, 1, deps, rels, p1)
        self.assertEqual(p1, [])

        # With 2 slots: co-upgrades api->2.0.0 + libz->1.1.0!
        p2 = planner.choose(0, 2, deps, rels, advs, exps)
        _verify_rule3(0, 2, deps, rels, p2)
        self.assertEqual({u["package"]: u["version"] for u in p2}, {"api": "2.0.0", "libz": "1.1.0"})

    def test_no_requires_dense_180k_stays_fast(self) -> None:
        rnd = random.Random(11)
        vs = [f"1.{i}-1" for i in range(3000)]
        rels = [{"ecosystem": "crane", "package": "p0", "version": v, "day": 0, "requires": []} for v in vs]
        advs = []
        for i in range(600):
            ranges = [{"introduced": vs[a], "fixed": vs[rnd.randrange(a + 1, min(3000, a + 4))]} for _ in range(10) for a in [rnd.randrange(0, 2999)]]
            ranges[0] = {"introduced": None, "fixed": vs[rnd.randrange(1500, 3000)]}
            advs.append({"advisory_id": f"A{i}", "ecosystem": "crane", "package": "p0", "ranges": ranges, "severity": 50, "likelihood": 100, "published_day": 0, "exploited_day": None})
        deps, exps = [], []
        for d in range(300):
            v = vs[rnd.randrange(0, 1000)]
            deps.append({"deployment_id": f"d{d}", "team_id": "t", "criticality": 3, "windows": list(range(7)), "packages": [{"ecosystem": "crane", "package": "p0", "version": v}], "last_scan_day": 0})
            for a in advs:
                exps.append({"deployment_id": f"d{d}", "advisory_id": a["advisory_id"], "ecosystem": "crane", "package": "p0", "version": v, "via": ["p0"], "opened_day": 0, "fix_by": 30, "exploited": False, "overdue": False})
        t0 = time.process_time()
        plan = planner.choose(1, 12, deps, rels, advs, exps)
        dt = time.process_time() - t0
        self.assertEqual(len(plan), 300)
        self.assertEqual(_count_slots(plan), 1)
        self.assertLess(dt, 1.0, f"dense crane took {dt:.3f}s CPU time")


if __name__ == "__main__":
    unittest.main()
