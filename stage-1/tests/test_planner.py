"""Independent unit and quarter-simulation tests for Stage 1 planner.py.

Written directly from the Stage 1 specification:
- §1 Rules 3 & 4 (hard invariants)
- §3 Days, versions, ranges, windows
- §9 Exposure opening/closing/deadlines
- §10 Plans
- §11 Weights and quarter loss
- §14 Starting policy benchmark comparison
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


# ---------------------------------------------------------------------------
# Independent spec reference helpers (do not share logic with planner.py)
# ---------------------------------------------------------------------------

def ref_ver(s: str) -> tuple[int, int, int]:
    parts = s.split(".")
    assert len(parts) == 3
    return (int(parts[0]), int(parts[1]), int(parts[2]))


def ref_in_ranges(v: str, ranges: list[dict[str, Any]]) -> bool:
    vt = ref_ver(v)
    for r in ranges:
        lo = r["introduced"]
        hi = r["fixed"]
        if (lo is None or vt >= ref_ver(lo)) and (hi is None or vt < ref_ver(hi)):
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


def verify_plan_invariants(
    day: int,
    slots: int,
    deployments: list[dict[str, Any]],
    releases: list[dict[str, Any]],
    advisories: list[dict[str, Any]],
    exposures: list[dict[str, Any]],
    upgrades: list[dict[str, str]],
) -> None:
    """Assert every hard invariant of §1 Rules 3 and 4."""
    assert isinstance(upgrades, list)
    assert len(upgrades) <= slots

    dep_map = {d["deployment_id"]: d for d in deployments}
    adv_map = {a["advisory_id"]: a for a in advisories}
    rel_map: dict[str, set[str]] = defaultdict(set)
    for r in releases:
        rel_map[r["package"]].add(r["version"])

    seen_pairs: set[tuple[str, str]] = set()
    for u in upgrades:
        assert set(u.keys()) == {"deployment_id", "package", "version"}
        did, pkg, ver = u["deployment_id"], u["package"], u["version"]
        assert did in dep_map, f"unknown deployment {did}"
        dep = dep_map[did]
        assert (day % 7) in dep["windows"], f"deployment {did} not in window on day {day}"
        pkg_map = {p["package"]: p["version"] for p in dep["packages"]}
        assert pkg in pkg_map, f"deployment {did} does not run {pkg}"
        assert ver in rel_map[pkg], f"{pkg}@{ver} is not released"
        assert ref_ver(ver) > ref_ver(pkg_map[pkg]), f"{ver} is not newer than {pkg_map[pkg]}"
        pair = (did, pkg)
        assert pair not in seen_pairs, f"duplicate upgrade for {pair}"
        seen_pairs.add(pair)

    # Rule 4: fewer than `slots` only when no further upgrade allowed by 3 closes an open exposure
    if len(upgrades) < slots:
        for exp in exposures:
            did = exp["deployment_id"]
            pkg = exp["package"]
            if (did, pkg) in seen_pairs:
                continue
            dep = dep_map[did]
            if (day % 7) not in dep["windows"]:
                continue
            pkg_map = {p["package"]: p["version"] for p in dep["packages"]}
            if pkg not in pkg_map:
                continue
            cur_v = ref_ver(pkg_map[pkg])
            adv = adv_map[exp["advisory_id"]]
            for cand_v in rel_map[pkg]:
                if ref_ver(cand_v) > cur_v and not ref_in_ranges(cand_v, adv["ranges"]):
                    raise AssertionError(
                        f"Rule 4 violated: {len(upgrades)} < {slots} slots, "
                        f"but ({did}, {pkg}) -> {cand_v} closes {exp['advisory_id']}"
                    )


def starting_policy_choose(
    day: int,
    slots: int,
    deployments: list[dict[str, Any]],
    releases: list[dict[str, Any]],
    advisories: list[dict[str, Any]],
    exposures: list[dict[str, Any]],
) -> list[dict[str, str]]:
    """Exact implementation of the §14 starting policy for benchmark comparison."""
    if slots <= 0:
        return []
    dep_map = {d["deployment_id"]: d for d in deployments}
    adv_map = {a["advisory_id"]: a for a in advisories}
    rel_map: dict[str, list[str]] = defaultdict(list)
    for r in releases:
        rel_map[r["package"]].append(r["version"])
    for pkg in rel_map:
        rel_map[pkg] = sorted(set(rel_map[pkg]), key=ref_ver)

    candidates: list[tuple[int, str, str, str, str]] = []
    for exp in exposures:
        did = exp["deployment_id"]
        aid = exp["advisory_id"]
        pkg = exp["package"]
        dep = dep_map[did]
        if (day % 7) not in dep["windows"]:
            continue
        pkg_map = {p["package"]: p["version"] for p in dep["packages"]}
        if pkg not in pkg_map:
            continue
        cur_v = ref_ver(pkg_map[pkg])
        adv = adv_map[aid]
        oldest_fix = None
        for cand_v in rel_map.get(pkg, []):
            if ref_ver(cand_v) > cur_v and not ref_in_ranges(cand_v, adv["ranges"]):
                oldest_fix = cand_v
                break
        if oldest_fix is None:
            continue
        w = ref_weight(dep, adv, exp, day)
        candidates.append((-w, did, aid, pkg, oldest_fix))

    candidates.sort(key=lambda x: (x[0], x[1], x[2]))
    chosen: list[dict[str, str]] = []
    used: set[tuple[str, str]] = set()
    for _neg_w, did, _aid, pkg, ver in candidates:
        if len(chosen) >= slots:
            break
        if (did, pkg) in used:
            continue
        used.add((did, pkg))
        chosen.append({"deployment_id": did, "package": pkg, "version": ver})
    return chosen


def simulate_quarter(
    choose_fn,
    seed: int,
    num_days: int = 90,
    num_deployments: int = 60,
    num_packages: int = 18,
    slots_per_day: int = 6,
) -> int:
    """Simulate a realistic multi-day quarter and return total §11 loss."""
    rng = random.Random(seed)

    # Create deployments with diverse criticalities & window cadences
    deployments: list[dict[str, Any]] = []
    window_patterns = [
        [0], [2], [5],                 # 1 day/week (high gap!)
        [0, 3], [1, 4], [2, 5],        # 2 days/week
        [0, 2, 4], [1, 3, 5],          # 3 days/week
        [0, 1, 2, 3, 4, 5, 6],         # daily
    ]
    pkg_names = [f"pkg-{i:02d}" for i in range(num_packages)]

    # Initial releases 1.0.0 .. 1.3.0
    releases: list[dict[str, Any]] = []
    pkg_versions: dict[str, list[str]] = defaultdict(list)
    for pkg in pkg_names:
        for minor in range(4):
            v = f"1.{minor}.0"
            releases.append({"package": pkg, "version": v, "day": 0})
            pkg_versions[pkg].append(v)

    for i in range(num_deployments):
        crit = rng.choice([1, 2, 3, 4, 5])
        wins = sorted(rng.choice(window_patterns))
        k_pkgs = rng.randint(4, 10)
        chosen_pkgs = sorted(rng.sample(pkg_names, k_pkgs))
        inv = [{"package": p, "version": rng.choice(["1.0.0", "1.1.0"])} for p in chosen_pkgs]
        deployments.append(
            {
                "deployment_id": f"dep-{i:03d}",
                "team_id": f"t-{i % 5}",
                "criticality": crit,
                "windows": wins,
                "packages": inv,
                "last_scan_day": 0,
            }
        )

    advisories: list[dict[str, Any]] = []
    adv_counter = 0
    # Open exposures keyed by (deployment_id, advisory_id)
    open_exposures: dict[tuple[str, str], dict[str, Any]] = {}

    def sync_exposures(cur_day: int) -> None:
        dep_map = {d["deployment_id"]: d for d in deployments}
        adv_map = {a["advisory_id"]: a for a in advisories}
        for dep in deployments:
            did = dep["deployment_id"]
            inv = {p["package"]: p["version"] for p in dep["packages"]}
            for adv in advisories:
                aid = adv["advisory_id"]
                pkg = adv["package"]
                key = (did, aid)
                running = inv.get(pkg)
                exposed = running is not None and ref_in_ranges(running, adv["ranges"])
                if exposed:
                    if key not in open_exposures:
                        open_exposures[key] = {
                            "deployment_id": did,
                            "advisory_id": aid,
                            "package": pkg,
                            "version": running,
                            "opened_day": cur_day,
                            "fix_by": cur_day + ref_deadline(adv["severity"]),
                            "exploited": adv["exploited_day"] is not None,
                            "overdue": cur_day > (cur_day + ref_deadline(adv["severity"])),
                        }
                    else:
                        open_exposures[key]["version"] = running
                        open_exposures[key]["exploited"] = adv["exploited_day"] is not None
                        open_exposures[key]["overdue"] = cur_day > open_exposures[key]["fix_by"]
                else:
                    open_exposures.pop(key, None)

        # Refresh overdue/exploited flags on all open exposures
        for exp in open_exposures.values():
            adv = adv_map[exp["advisory_id"]]
            exp["exploited"] = adv["exploited_day"] is not None
            exp["overdue"] = cur_day > exp["fix_by"]

    total_loss = 0
    for day in range(num_days):
        # 1. Release new patch versions periodically
        if day > 0 and day % 5 == 0:
            for pkg in rng.sample(pkg_names, k=min(4, len(pkg_names))):
                next_minor = len(pkg_versions[pkg])
                v = f"1.{next_minor}.0"
                releases.append({"package": pkg, "version": v, "day": day})
                pkg_versions[pkg].append(v)

        # 2. Publish new advisories (including overlapping & regression ranges)
        n_new_adv = 4 if day == 0 else (2 if day % 3 == 0 else 1)
        for _ in range(n_new_adv):
            pkg = rng.choice(pkg_names)
            vers = pkg_versions[pkg]
            if len(vers) < 2:
                continue
            adv_counter += 1
            sev = rng.choice([25, 45, 65, 75, 85, 92, 98])
            lik = rng.choice([20, 80, 200, 450, 750, 950])
            # Mix of ranges: some start at 1.0.0, some are regressions in middle versions
            if len(vers) >= 4 and rng.random() < 0.35:
                i_idx = rng.randint(1, len(vers) - 2)
                f_idx = rng.randint(i_idx + 1, len(vers) - 1)
                ranges = [{"introduced": vers[i_idx], "fixed": vers[f_idx]}]
            else:
                f_idx = rng.randint(1, len(vers) - 1)
                intro = None if rng.random() < 0.3 else vers[0]
                ranges = [{"introduced": intro, "fixed": vers[f_idx]}]
            advisories.append(
                {
                    "advisory_id": f"ADV-{adv_counter:04d}",
                    "package": pkg,
                    "ranges": ranges,
                    "severity": sev,
                    "likelihood": lik,
                    "published_day": day,
                    "exploited_day": None,
                }
            )

        # 3. Exploitation events driven by advisory likelihood
        for adv in advisories:
            if adv["exploited_day"] is None:
                # Daily hazard proportional to likelihood / 1000 over ~90 days
                daily_p = (adv["likelihood"] / 1000.0) / 60.0
                if rng.random() < daily_p:
                    adv["exploited_day"] = day

        sync_exposures(day)

        # 4. Ask planner for today's upgrades
        exp_list = list(open_exposures.values())
        upgrades = choose_fn(day, slots_per_day, deployments, releases, advisories, exp_list)
        verify_plan_invariants(day, slots_per_day, deployments, releases, advisories, exp_list, upgrades)

        # 5. Apply upgrades (deployment teams execute plan on plan's day)
        dep_map = {d["deployment_id"]: d for d in deployments}
        for u in upgrades:
            dep = dep_map[u["deployment_id"]]
            for item in dep["packages"]:
                if item["package"] == u["package"]:
                    item["version"] = u["version"]
                    break
            dep["last_scan_day"] = day

        sync_exposures(day)

        # 6. Compute end-of-day §11 loss
        adv_map = {a["advisory_id"]: a for a in advisories}
        for exp in open_exposures.values():
            total_loss += ref_weight(dep_map[exp["deployment_id"]], adv_map[exp["advisory_id"]], exp, day)

    return total_loss


# ---------------------------------------------------------------------------
# Unit Tests
# ---------------------------------------------------------------------------

class TestPlannerSpecInvariants(unittest.TestCase):
    def test_empty_and_zero_slots(self) -> None:
        deps = [{"deployment_id": "d1", "team_id": "t1", "criticality": 5, "windows": [0], "packages": [{"package": "libz", "version": "1.0.0"}], "last_scan_day": 0}]
        rels = [{"package": "libz", "version": "1.0.0", "day": 0}, {"package": "libz", "version": "1.2.0", "day": 0}]
        advs = [{"advisory_id": "A1", "package": "libz", "ranges": [{"introduced": "1.0.0", "fixed": "1.2.0"}], "severity": 95, "likelihood": 500, "published_day": 0, "exploited_day": None}]
        exps = [{"deployment_id": "d1", "advisory_id": "A1", "package": "libz", "version": "1.0.0", "opened_day": 0, "fix_by": 7, "exploited": False, "overdue": False}]

        self.assertEqual(planner.choose(0, 0, deps, rels, advs, exps), [])
        self.assertEqual(planner.choose(1, 5, deps, rels, advs, exps), [])  # wrong window day
        self.assertEqual(planner.choose(0, 5, deps, rels, advs, []), [])

    def test_numeric_semver_comparison(self) -> None:
        deps = [{"deployment_id": "d1", "team_id": "t1", "criticality": 3, "windows": [0], "packages": [{"package": "libz", "version": "1.9.0"}], "last_scan_day": 0}]
        rels = [
            {"package": "libz", "version": "1.2.0", "day": 0},
            {"package": "libz", "version": "1.9.0", "day": 0},
            {"package": "libz", "version": "1.10.0", "day": 0},
        ]
        advs = [{"advisory_id": "A1", "package": "libz", "ranges": [{"introduced": "1.0.0", "fixed": "1.10.0"}], "severity": 80, "likelihood": 100, "published_day": 0, "exploited_day": None}]
        exps = [{"deployment_id": "d1", "advisory_id": "A1", "package": "libz", "version": "1.9.0", "opened_day": 0, "fix_by": 30, "exploited": False, "overdue": False}]

        plan = planner.choose(0, 5, deps, rels, advs, exps)
        verify_plan_invariants(0, 5, deps, rels, advs, exps, plan)
        self.assertEqual(plan, [{"deployment_id": "d1", "package": "libz", "version": "1.10.0"}])

    def test_rule4_zero_severity_and_negative_net_gain_backfill(self) -> None:
        # Even when an exposure has severity=0 OR closing A1 opens a worse A2,
        # Rule 4 requires filling slots if a legal closing upgrade exists.
        deps = [
            {"deployment_id": "d1", "team_id": "t1", "criticality": 3, "windows": [0], "packages": [{"package": "pkg-a", "version": "1.0.0"}], "last_scan_day": 0},
            {"deployment_id": "d2", "team_id": "t1", "criticality": 3, "windows": [0], "packages": [{"package": "pkg-b", "version": "1.0.0"}], "last_scan_day": 0},
        ]
        rels = [
            {"package": "pkg-a", "version": "1.0.0", "day": 0},
            {"package": "pkg-a", "version": "1.1.0", "day": 0},
            {"package": "pkg-b", "version": "1.0.0", "day": 0},
            {"package": "pkg-b", "version": "1.1.0", "day": 0},
        ]
        advs = [
            {"advisory_id": "A0", "package": "pkg-a", "ranges": [{"introduced": None, "fixed": "1.1.0"}], "severity": 0, "likelihood": 0, "published_day": 0, "exploited_day": None},
            {"advisory_id": "B1", "package": "pkg-b", "ranges": [{"introduced": "1.0.0", "fixed": "1.1.0"}], "severity": 10, "likelihood": 0, "published_day": 0, "exploited_day": None},
            {"advisory_id": "B2", "package": "pkg-b", "ranges": [{"introduced": "1.1.0", "fixed": None}], "severity": 95, "likelihood": 900, "published_day": 0, "exploited_day": 0},
        ]
        exps = [
            {"deployment_id": "d1", "advisory_id": "A0", "package": "pkg-a", "version": "1.0.0", "opened_day": 0, "fix_by": 180, "exploited": False, "overdue": False},
            {"deployment_id": "d2", "advisory_id": "B1", "package": "pkg-b", "version": "1.0.0", "opened_day": 0, "fix_by": 180, "exploited": False, "overdue": False},
        ]
        # With 1 slot: must pick d1 (gain 0) rather than d2 (strongly negative gain)!
        plan1 = planner.choose(0, 1, deps, rels, advs, exps)
        verify_plan_invariants(0, 1, deps, rels, advs, exps, plan1)
        self.assertEqual(plan1, [{"deployment_id": "d1", "package": "pkg-a", "version": "1.1.0"}])

        # With 2 slots: Rule 4 forces both to be upgraded!
        plan2 = planner.choose(0, 2, deps, rels, advs, exps)
        verify_plan_invariants(0, 2, deps, rels, advs, exps, plan2)
        self.assertEqual(len(plan2), 2)

    def test_avoids_regression_version_when_clean_version_exists(self) -> None:
        deps = [{"deployment_id": "d1", "team_id": "t1", "criticality": 4, "windows": [0], "packages": [{"package": "libz", "version": "1.0.0"}], "last_scan_day": 0}]
        rels = [
            {"package": "libz", "version": "1.0.0", "day": 0},
            {"package": "libz", "version": "1.1.0", "day": 0},
            {"package": "libz", "version": "1.2.0", "day": 0},
        ]
        advs = [
            {"advisory_id": "A1", "package": "libz", "ranges": [{"introduced": "1.0.0", "fixed": "1.1.0"}], "severity": 50, "likelihood": 100, "published_day": 0, "exploited_day": None},
            {"advisory_id": "A2", "package": "libz", "ranges": [{"introduced": "1.1.0", "fixed": "1.2.0"}], "severity": 95, "likelihood": 900, "published_day": 0, "exploited_day": 0},
        ]
        exps = [{"deployment_id": "d1", "advisory_id": "A1", "package": "libz", "version": "1.0.0", "opened_day": 0, "fix_by": 90, "exploited": False, "overdue": False}]

        plan = planner.choose(0, 1, deps, rels, advs, exps)
        verify_plan_invariants(0, 1, deps, rels, advs, exps, plan)
        # Starting policy picks 1.1.0 (opens exploited A2); our planner MUST pick 1.2.0!
        self.assertEqual(plan, [{"deployment_id": "d1", "package": "libz", "version": "1.2.0"}])

    def test_bundles_multiple_exposures_in_one_slot(self) -> None:
        deps = [
            {"deployment_id": "d1", "team_id": "t1", "criticality": 2, "windows": [0, 1, 2, 3, 4, 5, 6], "packages": [{"package": "liba", "version": "1.0.0"}], "last_scan_day": 0},
            {"deployment_id": "d2", "team_id": "t1", "criticality": 2, "windows": [0, 1, 2, 3, 4, 5, 6], "packages": [{"package": "libb", "version": "1.0.0"}], "last_scan_day": 0},
        ]
        rels = [
            {"package": "liba", "version": "1.0.0", "day": 0},
            {"package": "liba", "version": "1.1.0", "day": 0},
            {"package": "liba", "version": "1.2.0", "day": 0},
            {"package": "libb", "version": "1.0.0", "day": 0},
            {"package": "libb", "version": "1.1.0", "day": 0},
        ]
        advs = [
            {"advisory_id": "A1", "package": "liba", "ranges": [{"introduced": "1.0.0", "fixed": "1.1.0"}], "severity": 60, "likelihood": 100, "published_day": 0, "exploited_day": None},
            {"advisory_id": "A2", "package": "liba", "ranges": [{"introduced": "1.0.0", "fixed": "1.2.0"}], "severity": 60, "likelihood": 100, "published_day": 0, "exploited_day": None},
            {"advisory_id": "B1", "package": "libb", "ranges": [{"introduced": "1.0.0", "fixed": "1.1.0"}], "severity": 80, "likelihood": 100, "published_day": 0, "exploited_day": None},
        ]
        exps = [
            {"deployment_id": "d1", "advisory_id": "A1", "package": "liba", "version": "1.0.0", "opened_day": 0, "fix_by": 90, "exploited": False, "overdue": False},
            {"deployment_id": "d1", "advisory_id": "A2", "package": "liba", "version": "1.0.0", "opened_day": 0, "fix_by": 90, "exploited": False, "overdue": False},
            {"deployment_id": "d2", "advisory_id": "B1", "package": "libb", "version": "1.0.0", "opened_day": 0, "fix_by": 30, "exploited": False, "overdue": False},
        ]

        plan = planner.choose(0, 1, deps, rels, advs, exps)
        verify_plan_invariants(0, 1, deps, rels, advs, exps, plan)
        # Upgrading d1/liba -> 1.2.0 closes 2*120=240 vs d2/libb closing 160!
        self.assertEqual(plan, [{"deployment_id": "d1", "package": "liba", "version": "1.2.0"}])

    def test_window_cadence_and_backlog_tradeoff(self) -> None:
        rels = [
            {"package": "libz", "version": "1.0.0", "day": 0},
            {"package": "libz", "version": "1.1.0", "day": 0},
        ]
        advs = [
            {"advisory_id": "A1", "package": "libz", "ranges": [{"introduced": "1.0.0", "fixed": "1.1.0"}], "severity": 50, "likelihood": 0, "published_day": 0, "exploited_day": None},
            {"advisory_id": "A2", "package": "libz", "ranges": [{"introduced": "1.0.0", "fixed": "1.1.0"}], "severity": 10, "likelihood": 0, "published_day": 0, "exploited_day": None},
        ]

        # Case A (no backlog): d_daily weight 50 (gap=1), d_weekly weight 10 (gap=7 => 70 > 50)
        deps_a = [
            {"deployment_id": "d_daily", "team_id": "t1", "criticality": 1, "windows": [0, 1, 2, 3, 4, 5, 6], "packages": [{"package": "libz", "version": "1.0.0"}], "last_scan_day": 0},
            {"deployment_id": "d_weekly", "team_id": "t1", "criticality": 1, "windows": [0], "packages": [{"package": "libz", "version": "1.0.0"}], "last_scan_day": 0},
        ]
        exps_a = [
            {"deployment_id": "d_daily", "advisory_id": "A1", "package": "libz", "version": "1.0.0", "opened_day": 0, "fix_by": 90, "exploited": False, "overdue": False},
            {"deployment_id": "d_weekly", "advisory_id": "A2", "package": "libz", "version": "1.0.0", "opened_day": 0, "fix_by": 180, "exploited": False, "overdue": False},
        ]
        plan_a = planner.choose(0, 1, deps_a, rels, advs, exps_a)
        verify_plan_invariants(0, 1, deps_a, rels, advs, exps_a, plan_a)
        self.assertEqual(plan_a[0]["deployment_id"], "d_weekly")

        # Case B (backlog of 2 daily deployments): pushing both daily deployments costs 2*50=100 > 70!
        deps_b = deps_a + [
            {"deployment_id": "d_daily2", "team_id": "t1", "criticality": 1, "windows": [0, 1, 2, 3, 4, 5, 6], "packages": [{"package": "libz", "version": "1.0.0"}], "last_scan_day": 0},
        ]
        exps_b = exps_a + [
            {"deployment_id": "d_daily2", "advisory_id": "A1", "package": "libz", "version": "1.0.0", "opened_day": 0, "fix_by": 90, "exploited": False, "overdue": False},
        ]
        plan_b = planner.choose(0, 1, deps_b, rels, advs, exps_b)
        verify_plan_invariants(0, 1, deps_b, rels, advs, exps_b, plan_b)
        self.assertIn(plan_b[0]["deployment_id"], {"d_daily", "d_daily2"})

    def test_overdue_cliff_awareness(self) -> None:
        # d1 has fix_by=0 (becomes 5x overdue on day 1!), gap=3 -> deferring costs 100 + 500 + 500 = 1100
        # d2 has weight 150, fix_by=90, gap=1 -> deferring costs 150
        deps = [
            {"deployment_id": "d1", "team_id": "t1", "criticality": 2, "windows": [0, 3], "packages": [{"package": "libz", "version": "1.0.0"}], "last_scan_day": 0},
            {"deployment_id": "d2", "team_id": "t1", "criticality": 3, "windows": [0, 1, 2, 3, 4, 5, 6], "packages": [{"package": "libz", "version": "1.0.0"}], "last_scan_day": 0},
        ]
        rels = [{"package": "libz", "version": "1.0.0", "day": 0}, {"package": "libz", "version": "1.1.0", "day": 0}]
        advs = [{"advisory_id": "A1", "package": "libz", "ranges": [{"introduced": "1.0.0", "fixed": "1.1.0"}], "severity": 50, "likelihood": 0, "published_day": 0, "exploited_day": None}]
        exps = [
            {"deployment_id": "d1", "advisory_id": "A1", "package": "libz", "version": "1.0.0", "opened_day": 0, "fix_by": 0, "exploited": False, "overdue": False},
            {"deployment_id": "d2", "advisory_id": "A1", "package": "libz", "version": "1.0.0", "opened_day": 0, "fix_by": 90, "exploited": False, "overdue": False},
        ]
        plan = planner.choose(0, 1, deps, rels, advs, exps)
        verify_plan_invariants(0, 1, deps, rels, advs, exps, plan)
        self.assertEqual(plan[0]["deployment_id"], "d1")

    def test_uses_plan_day_for_overdue_even_if_stored_flag_is_stale(self) -> None:
        # Exposure has overdue=False from day 5, but plan is on day 10 > fix_by=7!
        deps = [
            {"deployment_id": "d1", "team_id": "t1", "criticality": 1, "windows": [3], "packages": [{"package": "libz", "version": "1.0.0"}], "last_scan_day": 0},
            {"deployment_id": "d2", "team_id": "t1", "criticality": 2, "windows": [3], "packages": [{"package": "libz", "version": "1.0.0"}], "last_scan_day": 0},
        ]
        rels = [{"package": "libz", "version": "1.0.0", "day": 0}, {"package": "libz", "version": "1.1.0", "day": 0}]
        advs = [{"advisory_id": "A1", "package": "libz", "ranges": [{"introduced": "1.0.0", "fixed": "1.1.0"}], "severity": 90, "likelihood": 0, "published_day": 0, "exploited_day": None}]
        exps = [
            {"deployment_id": "d1", "advisory_id": "A1", "package": "libz", "version": "1.0.0", "opened_day": 0, "fix_by": 7, "exploited": False, "overdue": False},
            {"deployment_id": "d2", "advisory_id": "A1", "package": "libz", "version": "1.0.0", "opened_day": 5, "fix_by": 30, "exploited": False, "overdue": False},
        ]
        # On day 10 (10 % 7 == 3): d1 is overdue (1*90*5=450/day), d2 is not (2*90*1=180/day)
        plan = planner.choose(10, 1, deps, rels, advs, exps)
        verify_plan_invariants(10, 1, deps, rels, advs, exps, plan)
        self.assertEqual(plan[0]["deployment_id"], "d1")

    def test_beats_starting_policy_across_multiple_quarters(self) -> None:
        for seed in (1, 7, 42, 99):
            base_loss = simulate_quarter(starting_policy_choose, seed=seed, num_days=90, slots_per_day=5)
            our_loss = simulate_quarter(planner.choose, seed=seed, num_days=90, slots_per_day=5)
            self.assertLess(
                our_loss,
                base_loss * 0.90,
                f"seed={seed}: expected >10% lower loss than starting policy ({our_loss} vs {base_loss})",
            )

    def test_max_scale_latency_within_budget(self) -> None:
        """Verify §2 max volume (300 deps, 100 pkgs, 3000 rels, 600 advs) runs well under 1s."""
        rng = random.Random(1234)
        pkgs = [f"pkg-{i:03d}" for i in range(100)]
        rels = []
        for p in pkgs:
            for v in range(30):
                rels.append({"package": p, "version": f"1.{v}.0", "day": 0})
        advs = []
        for i in range(600):
            p = pkgs[i % 100]
            lo = rng.randint(0, 15)
            hi = rng.randint(lo + 1, 29)
            advs.append(
                {
                    "advisory_id": f"A-{i:04d}",
                    "package": p,
                    "ranges": [{"introduced": f"1.{lo}.0", "fixed": f"1.{hi}.0"}],
                    "severity": rng.randint(10, 100),
                    "likelihood": rng.randint(0, 1000),
                    "published_day": 0,
                    "exploited_day": 0 if rng.random() < 0.08 else None,
                }
            )
        deps = []
        exps = []
        advs_by_pkg: dict[str, list[dict[str, Any]]] = defaultdict(list)
        for a in advs:
            advs_by_pkg[a["package"]].append(a)
        for i in range(300):
            chosen_pkgs = sorted(rng.sample(pkgs, 30))
            inv = [{"package": p, "version": f"1.{rng.randint(0, 10)}.0"} for p in chosen_pkgs]
            wins = sorted(rng.sample(range(7), rng.randint(1, 4)))
            dep = {
                "deployment_id": f"dep-{i:03d}",
                "team_id": f"team-{i % 20}",
                "criticality": rng.randint(1, 5),
                "windows": wins,
                "packages": inv,
                "last_scan_day": 0,
            }
            deps.append(dep)
            for item in inv:
                for a in advs_by_pkg[item["package"]]:
                    if ref_in_ranges(item["version"], a["ranges"]):
                        exps.append(
                            {
                                "deployment_id": dep["deployment_id"],
                                "advisory_id": a["advisory_id"],
                                "package": item["package"],
                                "version": item["version"],
                                "opened_day": 0,
                                "fix_by": ref_deadline(a["severity"]),
                                "exploited": a["exploited_day"] is not None,
                                "overdue": False,
                            }
                        )

        t0 = time.perf_counter()
        plan = planner.choose(10, 40, deps, rels, advs, exps)
        elapsed = time.perf_counter() - t0
        verify_plan_invariants(10, 40, deps, rels, advs, exps, plan)
        self.assertLess(elapsed, 0.5, f"max-scale choose() took {elapsed:.3f}s (limit <0.5s)")

    def test_all_windows_300x30_1000_slots_latency(self) -> None:
        """Verify worst-case all-windows 300x30, 1000-slot choose() stays well under 0.3s."""
        rng = random.Random(777)
        pkgs = [f"pkg-{i:03d}" for i in range(100)]
        rels = [{"package": p, "version": f"1.{v}.0", "day": 0} for p in pkgs for v in range(30)]
        advs = []
        for i in range(600):
            p = pkgs[i % 100]
            lo = rng.randint(0, 10)
            hi = rng.randint(lo + 1, 29)
            advs.append(
                {
                    "advisory_id": f"A-{i:04d}",
                    "package": p,
                    "ranges": [{"introduced": f"1.{lo}.0", "fixed": f"1.{hi}.0"}],
                    "severity": rng.randint(10, 100),
                    "likelihood": rng.randint(0, 1000),
                    "published_day": 0,
                    "exploited_day": 0 if rng.random() < 0.1 else None,
                }
            )
        advs_by_pkg: dict[str, list[dict[str, Any]]] = defaultdict(list)
        for a in advs:
            advs_by_pkg[a["package"]].append(a)

        deps = []
        exps = []
        for i in range(300):
            inv = [{"package": p, "version": f"1.{rng.randint(0, 5)}.0"} for p in sorted(rng.sample(pkgs, 30))]
            dep = {
                "deployment_id": f"dep-{i:03d}",
                "team_id": f"team-{i % 20}",
                "criticality": rng.randint(1, 5),
                "windows": [0, 1, 2, 3, 4, 5, 6],
                "packages": inv,
                "last_scan_day": 0,
            }
            deps.append(dep)
            for item in inv:
                for a in advs_by_pkg[item["package"]]:
                    if ref_in_ranges(item["version"], a["ranges"]):
                        exps.append(
                            {
                                "deployment_id": dep["deployment_id"],
                                "advisory_id": a["advisory_id"],
                                "package": item["package"],
                                "version": item["version"],
                                "opened_day": 0,
                                "fix_by": ref_deadline(a["severity"]),
                                "exploited": a["exploited_day"] is not None,
                                "overdue": False,
                            }
                        )

        t0 = time.perf_counter()
        plan = planner.choose(10, 1000, deps, rels, advs, exps)
        elapsed = time.perf_counter() - t0
        verify_plan_invariants(10, 1000, deps, rels, advs, exps, plan)
        self.assertEqual(len(plan), 1000)
        self.assertLess(elapsed, 0.3, f"all-windows 300x30 1000-slot choose() took {elapsed:.3f}s (limit <0.3s)")

    def test_dense_180k_exposures_one_pkg_and_no_clean_release(self) -> None:
        """Regression test for R1 blockers: 1 pkg, 3000 releases, 600 advs x 10 ranges, 180k exposures."""
        rnd = random.Random(3)
        vs = [f"1.{i}.0" for i in range(3000)]
        rels = [{"package": "p0", "version": v, "day": 0} for v in vs]
        advs = []
        for i in range(600):
            ranges = []
            for _ in range(10):
                a = rnd.randrange(0, 2999)
                ranges.append({"introduced": vs[a], "fixed": vs[rnd.randrange(a + 1, min(3000, a + 4))]})
            # Include one unfixed advisory so NO clean release exists above any version!
            ranges[0] = {"introduced": None, "fixed": None if i == 0 else vs[rnd.randrange(1500, 3000)]}
            advs.append(
                {
                    "advisory_id": f"A{i}",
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
            v = vs[d]
            deps.append(
                {
                    "deployment_id": f"d{d}",
                    "team_id": "t",
                    "criticality": rnd.randint(1, 5),
                    "windows": list(range(7)),
                    "packages": [{"package": "p0", "version": v}],
                    "last_scan_day": 0,
                }
            )
            for a in advs:
                exps.append(
                    {
                        "deployment_id": f"d{d}",
                        "advisory_id": a["advisory_id"],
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
        self.assertEqual(len(plan), 12)
        self.assertLess(elapsed, 0.5, f"dense 180k no-clean choose() took {elapsed:.3f}s (limit <0.5s)")


if __name__ == "__main__":
    unittest.main()
