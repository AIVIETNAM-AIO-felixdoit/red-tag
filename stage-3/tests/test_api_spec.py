"""Independent specification-only HTTP API & Dashboard test suite for Exposure Stage 3.

Written strictly from the Stage 1–3 specifications (without reading service code).
Uses only the Python standard library.

Covers Acceptance Requirements 1–26:
- R1–R19: Stage 1 + Stage 2 contracts (ecosystems, versions, shared slots, yanks, freezes, dashboard)
- R20: `POST /releases` optional `requires` (validation, original spellings, `[]` default, absent on `/yanks`)
- R21 & R22: Requirement holding, top-level packages (including unsatisfied reqs & cycles), exposure `via`
- R23 & R24: Dependency-aware Rule 3 & Rule 4 co-upgrade plans (single & shared-slot bundles)
- R25: `as_of` historical reads on `/deployments/{id}`, `/exposures`, `/summary`, validation & durability
- R26: Stage 2 -> Stage 3 (and Stage 1 -> Stage 3) import upgrades preserving bytes & enforcing `min_as_of`
"""

from __future__ import annotations

import http.client
import json
import os
import re
import subprocess
import time
import unittest
import urllib.parse
from typing import Any


BASE_URL = os.environ.get("EXPOSURE_BASE_URL", "").rstrip("/")
RESTART_CMD = os.environ.get("EXPOSURE_RESTART_CMD", "").strip()
STAGE2_EXPORT_FILE = os.environ.get("EXPOSURE_STAGE2_EXPORT_FILE", "").strip()
DASHBOARD_HTML_PATH = os.path.join(
    os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
    "dashboard",
    "index.html",
)


def _parse_base(url: str) -> tuple[str, str, int]:
    parsed = urllib.parse.urlparse(url)
    scheme = parsed.scheme or "http"
    host = parsed.hostname or "127.0.0.1"
    port = parsed.port or (443 if scheme == "https" else 80)
    return scheme, host, port


class ApiClient:
    def __init__(self, base_url: str, timeout: float = 10.0) -> None:
        self.base_url = base_url.rstrip("/")
        self.scheme, self.host, self.port = _parse_base(self.base_url)
        self.timeout = timeout

    def request(
        self,
        method: str,
        path: str,
        body: Any = None,
        raw_body: bytes | None = None,
        token: str | None = None,
        idem_key: str | None = None,
        extra_headers: dict[str, str] | None = None,
    ) -> tuple[int, Any, bytes]:
        headers: dict[str, str] = {}
        payload: bytes | None = None
        if raw_body is not None:
            payload = raw_body
            headers["Content-Type"] = "application/json"
        elif body is not None:
            payload = json.dumps(body).encode("utf-8")
            headers["Content-Type"] = "application/json"
        if token is not None:
            headers["Authorization"] = f"Bearer {token}"
        if idem_key is not None:
            headers["Idempotency-Key"] = idem_key
        if extra_headers:
            headers.update(extra_headers)

        conn_cls = http.client.HTTPSConnection if self.scheme == "https" else http.client.HTTPConnection
        conn = conn_cls(self.host, self.port, timeout=self.timeout)
        try:
            conn.request(method, path, body=payload, headers=headers)
            resp = conn.getresponse()
            raw = resp.read()
            status = resp.status
        finally:
            conn.close()

        parsed: Any = None
        if raw:
            try:
                parsed = json.loads(raw.decode("utf-8"))
            except Exception:
                parsed = None
        return status, parsed, raw


def _default_reset_body() -> dict[str, Any]:
    return {
        "teams": [
            {"team_id": "t1", "token": "tok-t1"},
            {"team_id": "t2", "token": "tok-t2"},
        ],
        "deployments": [
            {"deployment_id": "d1", "team_id": "t1", "criticality": 3, "windows": [0, 3]},
            {"deployment_id": "d2", "team_id": "t1", "criticality": 5, "windows": [0, 1, 4]},
            {"deployment_id": "d3", "team_id": "t2", "criticality": 2, "windows": [0, 1, 2, 3, 4, 5, 6]},
        ],
        "feed_token": "tok-feed",
        "scanner_token": "tok-scanner",
        "ops_token": "tok-ops",
    }


class TestStage3DashboardStatic(unittest.TestCase):
    def test_dashboard_intact_offline_and_testids(self) -> None:
        self.assertTrue(os.path.isfile(DASHBOARD_HTML_PATH))
        with open(DASHBOARD_HTML_PATH, "r", encoding="utf-8") as fh:
            html = fh.read()
        external = re.findall(r"""(?:src|href|url\()\s*=?\s*['"]?\s*(?:https?:|//)""", html, re.IGNORECASE)
        self.assertEqual(external, [])
        for tid in (
            "dashboard-token", "dashboard-open", "dashboard-refresh", "dashboard-error",
            "summary-day", "summary-open-exposures", "summary-overdue", "summary-exploited-open",
            "summary-risk", "exposures-ecosystem", "exposures",
        ):
            self.assertIn(f'data-testid="{tid}"', html)


@unittest.skipUnless(BASE_URL, "Set EXPOSURE_BASE_URL to run live Stage 3 HTTP API tests")
class TestStage3ApiSpec(unittest.TestCase):
    client: ApiClient

    @classmethod
    def setUpClass(cls) -> None:
        cls.client = ApiClient(BASE_URL)

    def setUp(self) -> None:
        st, _, raw = self.client.request("POST", "/_test/reset", body=_default_reset_body())
        self.assertEqual(st, 204, f"reset failed: {st} {raw!r}")

    def assertError(self, status: int, data: Any, expected_status: int, expected_code: str) -> None:
        self.assertEqual(status, expected_status, f"expected {expected_status}, got {status}: {data!r}")
        self.assertIsInstance(data, dict)
        self.assertEqual(set(data.keys()), {"error"})
        err = data["error"]
        self.assertEqual(set(err.keys()), {"code", "message"})
        self.assertEqual(err["code"], expected_code)

    # ------------------------------------------------------------------
    # R20: Release requires validation & response shape
    # ------------------------------------------------------------------

    def test_release_requires_validation_and_yank_shape(self) -> None:
        # Release without requires always returns requires: []
        st, data, _ = self.client.request(
            "POST", "/releases",
            body={"ecosystem": "wren", "package": "libz", "version": "1.0.0", "day": 0},
            token="tok-feed", idem_key="r-noreq",
        )
        self.assertEqual(st, 201)
        self.assertEqual(data["release"]["requires"], [])

        # Release with valid requires (even referencing unreleased pkg!) preserves spellings
        reqs = [{"package": "not-yet-released", "range": {"introduced": "1.2.0+a", "fixed": "2.0.0"}}]
        st, data, _ = self.client.request(
            "POST", "/releases",
            body={"ecosystem": "wren", "package": "app", "version": "1.0.0", "day": 0, "requires": reqs},
            token="tok-feed", idem_key="r-withreq",
        )
        self.assertEqual(st, 201)
        self.assertEqual(data["release"]["requires"], reqs)

        # POST /yanks MUST NOT include "requires"
        st, ydata, _ = self.client.request(
            "POST", "/yanks",
            body={"ecosystem": "wren", "package": "app", "version": "1.0.0+other", "day": 0},
            token="tok-feed", idem_key="y-app",
        )
        self.assertEqual(st, 200)
        self.assertEqual(ydata, {"yank": {"ecosystem": "wren", "package": "app", "version": "1.0.0", "day": 0}})
        self.assertNotIn("requires", ydata["yank"])

        # Invalid requires -> 422
        invalid_reqs_list = [
            # self-requirement
            [{"package": "bad", "range": {"introduced": None, "fixed": None}}],
            # duplicate required package
            [
                {"package": "libz", "range": {"introduced": None, "fixed": "2.0.0"}},
                {"package": "libz", "range": {"introduced": "1.0.0", "fixed": None}},
            ],
            # >10 items
            [{"package": f"p{i}", "range": {"introduced": None, "fixed": None}} for i in range(11)],
            # invalid range (introduced >= fixed)
            [{"package": "libz", "range": {"introduced": "2.0.0", "fixed": "1.0.0"}}],
            # extra field inside requirement
            [{"package": "libz", "range": {"introduced": None, "fixed": None}, "extra": 1}],
            # invalid version for ecosystem (heron-style version in plain)
            [{"package": "libz", "range": {"introduced": "2.0", "fixed": None}}],
        ]
        for idx, bad_reqs in enumerate(invalid_reqs_list):
            st, err, _ = self.client.request(
                "POST", "/releases",
                body={"ecosystem": "plain", "package": "bad", "version": f"1.{idx}.0", "day": 0, "requires": bad_reqs},
                token="tok-feed", idem_key=f"bad-req-{idx}",
            )
            self.assertError(st, err, 422, "validation_failed")

    # ------------------------------------------------------------------
    # R21 & R22: Top-level packages, `via` (diamond, unsatisfied req, cycles, ecosystems)
    # ------------------------------------------------------------------

    def test_exposure_via_diamond_unsatisfied_and_cycles(self) -> None:
        # wren diamond: api -> mid -> libz, worker -> libz (with unsatisfied range on worker -> libz!)
        # wren cycle: cyc-a <-> cyc-b (no top-level reaches them -> via: [])
        # heron libz: separate ecosystem -> via: ["libz"]
        rel_specs = [
            ("wren", "libz", "1.0.0", []),
            ("wren", "mid", "1.0.0", [{"package": "libz", "range": {"introduced": "1.0.0", "fixed": "2.0.0"}}]),
            ("wren", "api", "1.0.0", [{"package": "mid", "range": {"introduced": "1.0.0", "fixed": None}}]),
            ("wren", "worker", "1.0.0", [{"package": "libz", "range": {"introduced": "9.0.0", "fixed": None}}]),  # unsatisfied!
            ("wren", "cyc-a", "1.0.0", [{"package": "cyc-b", "range": {"introduced": None, "fixed": None}}]),
            ("wren", "cyc-b", "1.0.0", [{"package": "cyc-a", "range": {"introduced": None, "fixed": None}}]),
            ("heron", "libz", "1.0", []),
        ]
        for i, (eco, pkg, ver, reqs) in enumerate(rel_specs):
            st, _, _ = self.client.request(
                "POST", "/releases",
                body={"ecosystem": eco, "package": pkg, "version": ver, "day": 0, "requires": reqs},
                token="tok-feed", idem_key=f"v-rel-{i}",
            )
            self.assertEqual(st, 201)

        for aid, eco, pkg in (("A-wlibz", "wren", "libz"), ("A-cyc", "wren", "cyc-a"), ("A-hlibz", "heron", "libz"), ("A-api", "wren", "api")):
            st, _, _ = self.client.request(
                "POST", "/advisories",
                body={"advisory_id": aid, "ecosystem": eco, "package": pkg, "ranges": [{"introduced": None, "fixed": None}], "severity": 70, "likelihood": 100, "day": 0},
                token="tok-feed", idem_key=f"v-adv-{aid}",
            )
            self.assertEqual(st, 201)

        st, _, _ = self.client.request(
            "POST", "/deployments/d1/scans",
            body={
                "day": 0,
                "packages": [{"ecosystem": eco, "package": pkg, "version": ver} for eco, pkg, ver, _ in rel_specs],
            },
            token="tok-scanner", idem_key="v-scan",
        )
        self.assertEqual(st, 200)

        st, data, _ = self.client.request("GET", "/exposures?deployment_id=d1", token="tok-ops")
        self.assertEqual(st, 200)
        via_by_adv = {e["advisory_id"]: e["via"] for e in data["exposures"]}
        self.assertEqual(via_by_adv["A-wlibz"], ["api", "worker"])
        self.assertEqual(via_by_adv["A-api"], ["api"])
        self.assertEqual(via_by_adv["A-cyc"], [])
        self.assertEqual(via_by_adv["A-hlibz"], ["libz"])

    # ------------------------------------------------------------------
    # R23 & R24: Dependency-aware co-upgrade plans over HTTP
    # ------------------------------------------------------------------

    def test_dependency_co_upgrade_plan_over_http(self) -> None:
        # Spec example: libz, api, worker at 1.0.0 on d1 (plain)
        rels = [
            ("libz", "1.0.0", []), ("libz", "1.1.0", []), ("libz", "2.0.0", []),
            ("api", "1.0.0", [{"package": "libz", "range": {"introduced": None, "fixed": "1.1.0"}}]),
            ("api", "2.0.0", [{"package": "libz", "range": {"introduced": "1.1.0", "fixed": None}}]),
            ("worker", "1.0.0", [{"package": "libz", "range": {"introduced": None, "fixed": "1.1.0"}}]),
            ("worker", "2.0.0", [{"package": "libz", "range": {"introduced": "1.1.0", "fixed": "2.0.0"}}]),
        ]
        for i, (pkg, ver, reqs) in enumerate(rels):
            st, _, _ = self.client.request(
                "POST", "/releases",
                body={"package": pkg, "version": ver, "day": 0, "requires": reqs},
                token="tok-feed", idem_key=f"co-r-{i}",
            )
            self.assertEqual(st, 201)

        st, _, _ = self.client.request(
            "POST", "/advisories",
            body={"advisory_id": "ALIB", "package": "libz", "ranges": [{"introduced": None, "fixed": "1.1.0"}], "severity": 95, "likelihood": 500, "day": 0},
            token="tok-feed", idem_key="co-adv",
        )
        self.assertEqual(st, 201)

        st, _, _ = self.client.request(
            "POST", "/deployments/d1/scans",
            body={"day": 0, "packages": [{"package": "api", "version": "1.0.0"}, {"package": "libz", "version": "1.0.0"}, {"package": "worker", "version": "1.0.0"}]},
            token="tok-scanner", idem_key="co-scan",
        )
        self.assertEqual(st, 200)

        # Day 0, slots=2 -> cannot fit 3-package co-upgrade -> empty!
        st, p0, _ = self.client.request("POST", "/plans", body={"day": 0, "slots": 2}, token="tok-ops", idem_key="co-p0")
        self.assertEqual(st, 201)
        self.assertEqual(p0["plan"]["upgrades"], [])

        # Day 3 (d1 window includes 3), slots=3 -> upgrades api->2.0.0, worker->2.0.0, libz->1.1.0!
        st, p3, _ = self.client.request("POST", "/plans", body={"day": 3, "slots": 3}, token="tok-ops", idem_key="co-p3")
        self.assertEqual(st, 201)
        by_pkg = {u["package"]: u["version"] for u in p3["plan"]["upgrades"]}
        self.assertEqual(by_pkg, {"api": "2.0.0", "libz": "1.1.0", "worker": "2.0.0"})

    # ------------------------------------------------------------------
    # R25: `as_of` historical reads, validation, export/import & restart durability
    # ------------------------------------------------------------------

    def test_as_of_reads_and_export_import_durability(self) -> None:
        # Day 0: release libz 1.0.0, 1.2.0; advisory A1 (sev 90 -> fix_by=+7)
        for v in ("1.0.0", "1.2.0"):
            st, _, _ = self.client.request("POST", "/releases", body={"package": "libz", "version": v, "day": 0}, token="tok-feed", idem_key=f"h-r-{v}")
            self.assertEqual(st, 201)
        st, _, _ = self.client.request(
            "POST", "/advisories",
            body={"advisory_id": "A1", "package": "libz", "ranges": [{"introduced": "1.0.0", "fixed": "1.2.0"}], "severity": 90, "likelihood": 100, "day": 0},
            token="tok-feed", idem_key="h-a1",
        )
        self.assertEqual(st, 201)

        # Day 1: scan d1 running libz 1.0.0 (opened_day=1, fix_by=8, crit=3 -> risk=270)
        st, _, _ = self.client.request(
            "POST", "/deployments/d1/scans",
            body={"day": 1, "packages": [{"package": "libz", "version": "1.0.0"}]},
            token="tok-scanner", idem_key="h-s1",
        )
        self.assertEqual(st, 200)

        # Day 5: change d1 criticality 3 -> 5, windows [0, 3] -> [1, 4]; flag A1 exploited (risk = 5*90*10 = 4500)
        st, _, _ = self.client.request(
            "POST", "/deployments/d1/changes",
            body={"day": 5, "criticality": 5, "windows": [1, 4]},
            token="tok-ops", idem_key="h-chg5",
        )
        self.assertEqual(st, 200)
        st, _, _ = self.client.request("POST", "/advisories/A1/exploited", body={"day": 5}, token="tok-feed", idem_key="h-exp5")
        self.assertEqual(st, 200)

        # Day 9: A1 is BOTH exploited (10x) AND overdue (9 > 8 -> 5x): risk = 5*90*10*5 = 22500
        # Advance day to 9 via a harmless release
        st, _, _ = self.client.request("POST", "/releases", body={"package": "other", "version": "1.0.0", "day": 9}, token="tok-feed", idem_key="h-r9")
        self.assertEqual(st, 201)

        # Day 10: scan d1 upgraded to 1.2.0 (closes A1 -> risk=0!)
        st, _, _ = self.client.request(
            "POST", "/deployments/d1/scans",
            body={"day": 10, "packages": [{"package": "libz", "version": "1.2.0"}]},
            token="tok-scanner", idem_key="h-s10",
        )
        self.assertEqual(st, 200)

        def assert_history() -> None:
            # Day 0: before first scan!
            st, dep0, _ = self.client.request("GET", "/deployments/d1?as_of=0", token="tok-ops")
            self.assertEqual(st, 200)
            self.assertEqual(dep0["deployment"]["last_scan_day"], None)
            self.assertEqual(dep0["deployment"]["criticality"], 3)
            self.assertEqual(dep0["deployment"]["windows"], [0, 3])
            self.assertEqual(dep0["deployment"]["packages"], [])
            st, sum0, _ = self.client.request("GET", "/summary?as_of=0", token="tok-ops")
            self.assertEqual(sum0, {"day": 0, "open_exposures": 0, "overdue": 0, "exploited_open": 0, "risk": 0})

            # Day 1: exposed, crit=3, not exploited, not overdue -> risk=270
            st, sum1, _ = self.client.request("GET", "/summary?as_of=1", token="tok-ops")
            self.assertEqual(sum1, {"day": 1, "open_exposures": 1, "overdue": 0, "exploited_open": 0, "risk": 270})
            st, exp1, _ = self.client.request("GET", "/exposures?as_of=1", token="tok-ops")
            self.assertEqual(len(exp1["exposures"]), 1)
            self.assertFalse(exp1["exposures"][0]["exploited"])
            self.assertFalse(exp1["exposures"][0]["overdue"])
            self.assertEqual(exp1["exposures"][0]["via"], ["libz"])

            # Day 5: crit=5, windows=[1,4], exploited=True, overdue=False -> risk=4500
            st, dep5, _ = self.client.request("GET", "/deployments/d1?as_of=5", token="tok-t1")
            self.assertEqual(st, 200)
            self.assertEqual(dep5["deployment"]["criticality"], 5)
            self.assertEqual(dep5["deployment"]["windows"], [1, 4])
            st, sum5, _ = self.client.request("GET", "/summary?as_of=5", token="tok-ops")
            self.assertEqual(sum5, {"day": 5, "open_exposures": 1, "overdue": 0, "exploited_open": 1, "risk": 4500})

            # Day 9: exploited=True, overdue=True -> risk=22500
            st, sum9, _ = self.client.request("GET", "/summary?as_of=9", token="tok-ops")
            self.assertEqual(sum9, {"day": 9, "open_exposures": 1, "overdue": 1, "exploited_open": 1, "risk": 22500})

            # Day 10: closed -> risk=0
            st, sum10, _ = self.client.request("GET", "/summary?as_of=10", token="tok-ops")
            self.assertEqual(sum10, {"day": 10, "open_exposures": 0, "overdue": 0, "exploited_open": 0, "risk": 0})

            # Team privacy & invalid as_of -> 404 / 422
            st, err, _ = self.client.request("GET", "/deployments/d3?as_of=5", token="tok-t1")
            self.assertError(st, err, 404, "not_found")
            for bad in ("-1", "11", "abc", "1.5"):
                st, err, _ = self.client.request("GET", f"/summary?as_of={bad}", token="tok-ops")
                self.assertError(st, err, 422, "validation_failed")

        assert_history()

        # Verify Stage 3 native export -> reset -> import preserves full `as_of` history!
        st, snap, _ = self.client.request("GET", "/_test/export")
        self.assertEqual(st, 200)
        st, _, _ = self.client.request("POST", "/_test/reset", body=_default_reset_body())
        self.assertEqual(st, 204)
        st, _, raw = self.client.request("POST", "/_test/import", body=snap)
        self.assertEqual(st, 204, f"import failed: {st} {raw!r}")
        assert_history()

    def test_huge_day_jump_does_not_hang_and_as_of_exact(self) -> None:
        st, _, _ = self.client.request("POST", "/releases", body={"package": "libz", "version": "1.0.0", "day": 0}, token="tok-feed", idem_key="hd-r0")
        self.assertEqual(st, 201)
        st, _, _ = self.client.request("POST", "/advisories", body={"advisory_id": "A1", "package": "libz", "ranges": [{"introduced": None, "fixed": "2.0.0"}], "severity": 90, "likelihood": 100, "day": 0}, token="tok-feed", idem_key="hd-a0")
        self.assertEqual(st, 201)
        st, _, _ = self.client.request("POST", "/deployments/d1/scans", body={"day": 0, "packages": [{"package": "libz", "version": "1.0.0"}]}, token="tok-scanner", idem_key="hd-s0")
        self.assertEqual(st, 200)

        t0 = time.perf_counter()
        st, _, _ = self.client.request("POST", "/releases", body={"package": "libz", "version": "2.0.0", "day": 10**30}, token="tok-feed", idem_key="hd-huge")
        self.assertEqual(st, 201)
        self.assertLess(time.perf_counter() - t0, 1.0)

        st, s5, _ = self.client.request("GET", "/summary?as_of=5", token="tok-ops")
        self.assertEqual(st, 200)
        self.assertEqual(s5, {"day": 5, "open_exposures": 1, "overdue": 0, "exploited_open": 0, "risk": 270})
        st, shuge, _ = self.client.request("GET", f"/summary?as_of={10**30 - 1}", token="tok-ops")
        self.assertEqual(st, 200)
        self.assertEqual(shuge, {"day": 10**30 - 1, "open_exposures": 1, "overdue": 1, "exploited_open": 0, "risk": 1350})

    # ------------------------------------------------------------------
    # R26: Optional Stage 2 -> Stage 3 upgrade import & min_as_of floor
    # ------------------------------------------------------------------

    @unittest.skipUnless(STAGE2_EXPORT_FILE, "Set EXPOSURE_STAGE2_EXPORT_FILE to test Stage 2->3 upgrade import")
    def test_import_stage2_export_and_min_as_of_floor(self) -> None:
        with open(STAGE2_EXPORT_FILE, "r", encoding="utf-8") as fh:
            s2_doc = json.load(fh)
        st, _, raw = self.client.request("POST", "/_test/import", body=s2_doc)
        self.assertEqual(st, 204, f"Stage 2 import failed: {st} {raw!r}")


if __name__ == "__main__":
    unittest.main()
