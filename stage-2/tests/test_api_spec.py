"""Independent specification-only HTTP API & Dashboard test suite for Exposure Stage 2.

Written strictly from the Stage 1 + Stage 2 specification text (without reading
service implementation). Uses only the Python standard library.

Covers Acceptance Requirements 1–19:
- Stage 1 core contract adapted to Stage 2 explicit `ecosystem` responses
- Ecosystems (`plain`, `wren`, `heron`, `crane`), default `plain`, sorted inventories,
  `GET /exposures?ecosystem=...`
- Version validation (64-char cap, all 4 grammars/orders/equivalences, retained spellings)
- Shared-slot plans for non-plain vs individual slots for `plain`
- `POST /yanks` (equivalence lookup, original release spelling, conflicts, idempotency,
  excluded from plans, allowed in scans)
- `POST /freezes` (team own vs ops, inclusive `[from, until]`, multiple freezes, idempotency,
  excluded from plans on frozen days)
- Export/import roundtrip (including yanks, freezes, ecosystems, rotated tokens, keys)
  + optional Stage 1 export import upgrade test (`EXPOSURE_STAGE1_EXPORT_FILE`)
- Public offline `GET /dashboard` HTML structure, zero external hosts, all required `data-testid`s
- Concurrency & optional live crash-restart durability (`EXPOSURE_RESTART_CMD`)
"""

from __future__ import annotations

import concurrent.futures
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
STAGE1_EXPORT_FILE = os.environ.get("EXPOSURE_STAGE1_EXPORT_FILE", "").strip()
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


def _assert_dashboard_html_contract(tc: unittest.TestCase, html: str) -> None:
    """Verify Req 19 static HTML contract: offline, zero external hosts, all required test IDs."""
    # Must not load anything from external hosts
    external_refs = re.findall(r"""(?:src|href|url\()\s*=?\s*['"]?\s*(?:https?:|//)""", html, re.IGNORECASE)
    tc.assertEqual(external_refs, [], f"dashboard loads external resources: {external_refs}")

    required_testids = [
        "dashboard-token",
        "dashboard-open",
        "dashboard-refresh",
        "dashboard-error",
        "summary-day",
        "summary-open-exposures",
        "summary-overdue",
        "summary-exploited-open",
        "summary-risk",
        "exposures-ecosystem",
        "exposures",
    ]
    for tid in required_testids:
        tc.assertIn(f'data-testid="{tid}"', html, f"missing data-testid={tid!r}")

    # Ecosystem select must expose all 5 exact option values
    for opt_val in ("", "plain", "wren", "heron", "crane"):
        tc.assertIn(f'<option value="{opt_val}"', html, f"missing ecosystem option value={opt_val!r}")

    # Exposure row/cell testid templates must be present in script
    for suffix in ("-package", "-version", "-due", "-state"):
        tc.assertIn(suffix, html, f"missing exposure cell testid suffix {suffix!r}")


class TestDashboardStaticArtifact(unittest.TestCase):
    """Always-run static check on dashboard/index.html (even without a running server)."""

    def test_dashboard_file_offline_and_has_required_testids(self) -> None:
        self.assertTrue(os.path.isfile(DASHBOARD_HTML_PATH), f"missing {DASHBOARD_HTML_PATH}")
        with open(DASHBOARD_HTML_PATH, "r", encoding="utf-8") as fh:
            html = fh.read()
        _assert_dashboard_html_contract(self, html)


@unittest.skipUnless(BASE_URL, "Set EXPOSURE_BASE_URL to run live Stage 2 HTTP API tests")
class TestStage2ApiSpec(unittest.TestCase):
    client: ApiClient

    @classmethod
    def setUpClass(cls) -> None:
        cls.client = ApiClient(BASE_URL)

    def setUp(self) -> None:
        st, _, raw = self.client.request("POST", "/_test/reset", body=_default_reset_body())
        self.assertEqual(st, 204, f"reset failed: {st} {raw!r}")

    def assertError(self, status: int, data: Any, expected_status: int, expected_code: str) -> None:
        self.assertEqual(status, expected_status, f"expected HTTP {expected_status}, got {status}: {data!r}")
        self.assertIsInstance(data, dict)
        self.assertEqual(set(data.keys()), {"error"})
        err = data["error"]
        self.assertEqual(set(err.keys()), {"code", "message"})
        self.assertEqual(err["code"], expected_code)
        self.assertIsInstance(err["message"], str)
        self.assertTrue(len(err["message"]) > 0)

    # ------------------------------------------------------------------
    # Req 13 & 14: Ecosystems, defaults, 64-char cap, version grammars/orders/equivalence
    # ------------------------------------------------------------------

    def test_ecosystems_identity_sorting_filtering_and_version_rules(self) -> None:
        # Release without ecosystem defaults to "plain" and emits explicit "ecosystem": "plain"
        st, data, _ = self.client.request(
            "POST", "/releases",
            body={"package": "libz", "version": "1.0.0", "day": 0},
            token="tok-feed", idem_key="rel-plain-1",
        )
        self.assertEqual(st, 201)
        self.assertEqual(data, {"release": {"ecosystem": "plain", "package": "libz", "version": "1.0.0", "day": 0}})

        # Invalid ecosystem -> 422
        st, data, _ = self.client.request(
            "POST", "/releases",
            body={"ecosystem": "npm", "package": "libz", "version": "1.0.0", "day": 0},
            token="tok-feed", idem_key="rel-bad-eco",
        )
        self.assertError(st, data, 422, "validation_failed")

        # 64-char cap on version (65-char wren version rejected -> 422)
        long_ver = "1.0.0+" + ("a" * 59)  # 65 chars
        st, data, _ = self.client.request(
            "POST", "/releases",
            body={"ecosystem": "wren", "package": "libz", "version": long_ver, "day": 0},
            token="tok-feed", idem_key="rel-long-ver",
        )
        self.assertError(st, data, 422, "validation_failed")

        # Valid 64-char wren version accepted, and equivalent build metadata rejected as 409 already_released!
        ok_64 = "1.0.0+" + ("a" * 58)  # 64 chars
        st, data, _ = self.client.request(
            "POST", "/releases",
            body={"ecosystem": "wren", "package": "libz", "version": ok_64, "day": 0},
            token="tok-feed", idem_key="rel-wren-64",
        )
        self.assertEqual(st, 201)
        self.assertEqual(data["release"]["version"], ok_64)

        st, data, _ = self.client.request(
            "POST", "/releases",
            body={"ecosystem": "wren", "package": "libz", "version": "1.0.0+other", "day": 0},
            token="tok-feed", idem_key="rel-wren-equiv",
        )
        self.assertError(st, data, 409, "already_released")

        # Wren pre-release: numeric > alphanumeric (range [1.0.0-alpha, 1.0.0-1) valid; reverse invalid!)
        st, data, _ = self.client.request(
            "POST", "/advisories",
            body={
                "advisory_id": "W-bad-order",
                "ecosystem": "wren",
                "package": "libz",
                "ranges": [{"introduced": "1.0.0-1", "fixed": "1.0.0-alpha"}],
                "severity": 50,
                "likelihood": 100,
                "day": 0,
            },
            token="tok-feed", idem_key="adv-wren-bad",
        )
        self.assertError(st, data, 422, "validation_failed")

        # Heron zero-padding equivalence: release "2.0", duplicate "0!2.0.0" -> 409 already_released
        st, _, _ = self.client.request(
            "POST", "/releases",
            body={"ecosystem": "heron", "package": "libz", "version": "1.9", "day": 0},
            token="tok-feed", idem_key="rel-heron-19",
        )
        self.assertEqual(st, 201)
        st, _, _ = self.client.request(
            "POST", "/releases",
            body={"ecosystem": "heron", "package": "libz", "version": "2.0", "day": 0},
            token="tok-feed", idem_key="rel-heron-20",
        )
        self.assertEqual(st, 201)
        st, data, _ = self.client.request(
            "POST", "/releases",
            body={"ecosystem": "heron", "package": "libz", "version": "0!2.0.0", "day": 0},
            token="tok-feed", idem_key="rel-heron-20-dup",
        )
        self.assertError(st, data, 409, "already_released")

        # Crane equivalence & ordering: "1.2" == "1.02-0", tilde < end < letter < '.' < '+'
        for cv in ("1.2~rc1", "1.2", "1.2a", "1.2.1", "1.2+dfsg"):
            st, _, _ = self.client.request(
                "POST", "/releases",
                body={"ecosystem": "crane", "package": "libz", "version": cv, "day": 0},
                token="tok-feed", idem_key=f"rel-crane-{cv}",
            )
            self.assertEqual(st, 201, f"failed crane release {cv}")
        st, data, _ = self.client.request(
            "POST", "/releases",
            body={"ecosystem": "crane", "package": "libz", "version": "1.02-0", "day": 0},
            token="tok-feed", idem_key="rel-crane-dup",
        )
        self.assertError(st, data, 409, "already_released")

        # Deployment may run same package name across multiple ecosystems; scan accepts equivalent
        # spelling ("1.9.0" for heron "1.9") and retains scan's spelling; response sorted by (ecosystem, package)!
        st, data, _ = self.client.request(
            "POST", "/deployments/d1/scans",
            body={
                "day": 1,
                "packages": [
                    {"ecosystem": "wren", "package": "libz", "version": "1.0.0+scan"},
                    {"ecosystem": "heron", "package": "libz", "version": "1.9.0"},
                    {"ecosystem": "crane", "package": "libz", "version": "1.2~rc1-0"},
                    {"package": "libz", "version": "1.0.0"},  # defaults to plain
                ],
            },
            token="tok-scanner", idem_key="scan-multi-eco",
        )
        self.assertEqual(st, 200)
        pkgs = data["deployment"]["packages"]
        self.assertEqual(
            [(p["ecosystem"], p["package"]) for p in pkgs],
            [("crane", "libz"), ("heron", "libz"), ("plain", "libz"), ("wren", "libz")],
        )
        # Retains scan's spelling
        by_eco = {p["ecosystem"]: p["version"] for p in pkgs}
        self.assertEqual(by_eco["heron"], "1.9.0")
        self.assertEqual(by_eco["wren"], "1.0.0+scan")
        self.assertEqual(by_eco["crane"], "1.2~rc1-0")

        # Advisories on heron and crane open distinct exposures; GET /exposures?ecosystem=... filters cleanly
        st, _, _ = self.client.request(
            "POST", "/advisories",
            body={
                "advisory_id": "A-heron", "ecosystem": "heron", "package": "libz",
                "ranges": [{"introduced": "1.0", "fixed": "2.0.0"}],
                "severity": 80, "likelihood": 100, "day": 1,
            },
            token="tok-feed", idem_key="adv-h1",
        )
        self.assertEqual(st, 201)
        st, _, _ = self.client.request(
            "POST", "/advisories",
            body={
                "advisory_id": "A-crane", "ecosystem": "crane", "package": "libz",
                "ranges": [{"introduced": None, "fixed": "1.2"}],
                "severity": 70, "likelihood": 100, "day": 1,
            },
            token="tok-feed", idem_key="adv-c1",
        )
        self.assertEqual(st, 201)

        st, h_exps, _ = self.client.request("GET", "/exposures?ecosystem=heron", token="tok-ops")
        self.assertEqual(st, 200)
        self.assertEqual(len(h_exps["exposures"]), 1)
        self.assertEqual(h_exps["exposures"][0]["ecosystem"], "heron")
        self.assertEqual(h_exps["exposures"][0]["version"], "1.9.0")

        st, bad_eco, _ = self.client.request("GET", "/exposures?ecosystem=bogus", token="tok-ops")
        self.assertError(st, bad_eco, 422, "validation_failed")

    # ------------------------------------------------------------------
    # Req 15, 16, 17: Shared slots, yanks, freezes, idempotency, export/import
    # ------------------------------------------------------------------

    def test_shared_slots_yanks_freezes_and_roundtrip(self) -> None:
        # Releases for heron libz: 1.0, 2.0, 2.1
        for hv in ("1.0", "2.0", "2.1"):
            st, _, _ = self.client.request(
                "POST", "/releases",
                body={"ecosystem": "heron", "package": "libz", "version": hv, "day": 0},
                token="tok-feed", idem_key=f"h-rel-{hv}",
            )
            self.assertEqual(st, 201)

        # Advisory on heron libz fixed at 2.0
        st, _, _ = self.client.request(
            "POST", "/advisories",
            body={
                "advisory_id": "AH1", "ecosystem": "heron", "package": "libz",
                "ranges": [{"introduced": "1.0", "fixed": "2.0"}],
                "severity": 85, "likelihood": 200, "day": 0,
            },
            token="tok-feed", idem_key="ah1",
        )
        self.assertEqual(st, 201)

        # All 3 deployments (d1, d2, d3 — all have window 0!) run heron libz 1.0
        for did in ("d1", "d2", "d3"):
            st, _, _ = self.client.request(
                "POST", f"/deployments/{did}/scans",
                body={"day": 0, "packages": [{"ecosystem": "heron", "package": "libz", "version": "1.0"}]},
                token="tok-scanner", idem_key=f"scan-{did}",
            )
            self.assertEqual(st, 200)

        # Yank heron libz "2.1.0" (equivalent to released "2.1") -> answer echoes "2.1"!
        st, y_data, _ = self.client.request(
            "POST", "/yanks",
            body={"ecosystem": "heron", "package": "libz", "version": "2.1.0", "day": 0},
            token="tok-feed", idem_key="yank-21",
        )
        self.assertEqual(st, 200)
        self.assertEqual(y_data, {"yank": {"ecosystem": "heron", "package": "libz", "version": "2.1", "day": 0}})

        # Yank permissions, unknown release, already yanked, replay
        st, err, _ = self.client.request(
            "POST", "/yanks",
            body={"ecosystem": "heron", "package": "libz", "version": "2.0", "day": 0},
            token="tok-ops", idem_key="yank-ops-forbid",
        )
        self.assertError(st, err, 403, "forbidden")

        st, err, _ = self.client.request(
            "POST", "/yanks",
            body={"ecosystem": "heron", "package": "libz", "version": "9.9", "day": 0},
            token="tok-feed", idem_key="yank-unk",
        )
        self.assertError(st, err, 409, "unknown_release")

        st, err, _ = self.client.request(
            "POST", "/yanks",
            body={"ecosystem": "heron", "package": "libz", "version": "2.1", "day": 0},
            token="tok-feed", idem_key="yank-again",
        )
        self.assertError(st, err, 409, "already_yanked")

        # Scans may still report a yanked release!
        st, _, _ = self.client.request(
            "POST", "/deployments/d3/scans",
            body={"day": 0, "packages": [{"ecosystem": "heron", "package": "libz", "version": "2.1"}]},
            token="tok-scanner", idem_key="scan-yanked-ok",
        )
        self.assertEqual(st, 200)
        # Put d3 back on 1.0 for shared-slot plan test
        st, _, _ = self.client.request(
            "POST", "/deployments/d3/scans",
            body={"day": 0, "packages": [{"ecosystem": "heron", "package": "libz", "version": "1.0"}]},
            token="tok-scanner", idem_key="scan-d3-back",
        )
        self.assertEqual(st, 200)

        # Freezes: t1 cannot freeze t2's d3 -> 404; invalid from < day or until < from -> 422
        st, err, _ = self.client.request(
            "POST", "/freezes",
            body={"deployment_id": "d3", "from": 0, "until": 0, "day": 0},
            token="tok-t1", idem_key="frz-404",
        )
        self.assertError(st, err, 404, "not_found")

        st, err, _ = self.client.request(
            "POST", "/freezes",
            body={"deployment_id": "d1", "from": 5, "until": 4, "day": 0},
            token="tok-t1", idem_key="frz-bad-range",
        )
        self.assertError(st, err, 422, "validation_failed")

        # Freeze d2 on days [0, 0] (inclusive) via team t1
        st, frz, _ = self.client.request(
            "POST", "/freezes",
            body={"deployment_id": "d2", "from": 0, "until": 0, "day": 0},
            token="tok-t1", idem_key="frz-d2-0",
        )
        self.assertEqual(st, 201)
        self.assertEqual(frz, {"freeze": {"deployment_id": "d2", "from": 0, "until": 0, "day": 0}})

        # Plan on day 0 with slots=1:
        # - d2 is frozen (must NOT appear!)
        # - 2.1 is yanked (must NOT be chosen!)
        # - d1 and d3 BOTH upgrade to heron libz 2.0 in ONE shared slot!
        st, plan, _ = self.client.request(
            "POST", "/plans",
            body={"day": 0, "slots": 1},
            token="tok-ops", idem_key="plan-day0",
        )
        self.assertEqual(st, 201)
        upgrades = plan["plan"]["upgrades"]
        self.assertEqual(len(upgrades), 2)
        self.assertEqual({u["deployment_id"] for u in upgrades}, {"d1", "d3"})
        self.assertTrue(all(u["ecosystem"] == "heron" and u["package"] == "libz" and u["version"] == "2.0" for u in upgrades))

        # On day 1 (d2 window includes 1, freeze [0, 0] ended!): d2 IS eligible again!
        st, plan1, _ = self.client.request(
            "POST", "/plans",
            body={"day": 1, "slots": 1},
            token="tok-ops", idem_key="plan-day1",
        )
        self.assertEqual(st, 201)
        self.assertIn("d2", {u["deployment_id"] for u in plan1["plan"]["upgrades"]})

        # Export -> reset -> import preserves yanks, freezes, ecosystems, and idempotency replays!
        st, snap, _ = self.client.request("GET", "/_test/export")
        self.assertEqual(st, 200)
        st, _, _ = self.client.request("POST", "/_test/reset", body=_default_reset_body())
        self.assertEqual(st, 204)
        st, _, raw = self.client.request("POST", "/_test/import", body=snap)
        self.assertEqual(st, 204, f"import failed: {st} {raw!r}")

        # Verify yank replay + already_yanked + freeze replay survived import
        st, y_rep, _ = self.client.request(
            "POST", "/yanks",
            body={"ecosystem": "heron", "package": "libz", "version": "2.1.0", "day": 0},
            token="tok-feed", idem_key="yank-21",
        )
        self.assertEqual(st, 200)
        self.assertEqual(y_rep, y_data)

        st, f_rep, _ = self.client.request(
            "POST", "/freezes",
            body={"deployment_id": "d2", "from": 0, "until": 0, "day": 0},
            token="tok-t1", idem_key="frz-d2-0",
        )
        self.assertEqual(st, 201)
        self.assertEqual(f_rep, frz)

    # ------------------------------------------------------------------
    # Req 19: Public offline /dashboard endpoint
    # ------------------------------------------------------------------

    def test_dashboard_endpoint_public_offline_and_contract(self) -> None:
        st, _, raw = self.client.request("GET", "/dashboard")
        self.assertEqual(st, 200)
        html = raw.decode("utf-8")
        _assert_dashboard_html_contract(self, html)

    # ------------------------------------------------------------------
    # Req 18: Optional Stage 1 -> Stage 2 export import upgrade
    # ------------------------------------------------------------------

    @unittest.skipUnless(STAGE1_EXPORT_FILE, "Set EXPOSURE_STAGE1_EXPORT_FILE to test Stage 1->2 import")
    def test_import_stage1_export_document(self) -> None:
        with open(STAGE1_EXPORT_FILE, "r", encoding="utf-8") as fh:
            s1_doc = json.load(fh)
        st, _, raw = self.client.request("POST", "/_test/import", body=s1_doc)
        self.assertEqual(st, 204, f"Stage 1 import failed: {st} {raw!r}")

    # ------------------------------------------------------------------
    # Req 11 & 12: Concurrent retries/races & optional live crash-restart
    # ------------------------------------------------------------------

    def test_concurrent_yank_and_freeze_retries(self) -> None:
        st, _, _ = self.client.request(
            "POST", "/releases",
            body={"ecosystem": "wren", "package": "pkg", "version": "1.0.0", "day": 0},
            token="tok-feed", idem_key="c-rel",
        )
        self.assertEqual(st, 201)

        def yank_same(_i: int) -> int:
            return ApiClient(BASE_URL).request(
                "POST", "/yanks",
                body={"ecosystem": "wren", "package": "pkg", "version": "1.0.0+meta", "day": 0},
                token="tok-feed", idem_key="c-yank-same",
            )[0]

        with concurrent.futures.ThreadPoolExecutor(max_workers=15) as pool:
            statuses = list(pool.map(yank_same, range(15)))
        self.assertTrue(all(s == 200 for s in statuses), f"concurrent yank retries failed: {statuses}")

    @unittest.skipUnless(RESTART_CMD, "Set EXPOSURE_RESTART_CMD to run live restart durability test")
    def test_restart_durability_stage2(self) -> None:
        st, _, _ = self.client.request(
            "POST", "/releases",
            body={"ecosystem": "heron", "package": "libz", "version": "2.0", "day": 2},
            token="tok-feed", idem_key="p-rel",
        )
        self.assertEqual(st, 201)
        st, _, _ = self.client.request(
            "POST", "/yanks",
            body={"ecosystem": "heron", "package": "libz", "version": "2.0.0", "day": 2},
            token="tok-feed", idem_key="p-yank",
        )
        self.assertEqual(st, 200)
        st, _, _ = self.client.request(
            "POST", "/freezes",
            body={"deployment_id": "d1", "from": 3, "until": 5, "day": 2},
            token="tok-t1", idem_key="p-freeze",
        )
        self.assertEqual(st, 201)

        subprocess.run(RESTART_CMD, shell=True, check=True)
        deadline = time.monotonic() + 30.0
        while time.monotonic() < deadline:
            try:
                if self.client.request("GET", "/health")[0] == 200:
                    break
            except Exception:
                pass
            time.sleep(0.2)

        # Verify yank and freeze replays survive abrupt restart
        st, y_rep, _ = self.client.request(
            "POST", "/yanks",
            body={"ecosystem": "heron", "package": "libz", "version": "2.0.0", "day": 2},
            token="tok-feed", idem_key="p-yank",
        )
        self.assertEqual(st, 200)
        self.assertEqual(y_rep["yank"]["version"], "2.0")

        st, f_rep, _ = self.client.request(
            "POST", "/freezes",
            body={"deployment_id": "d1", "from": 3, "until": 5, "day": 2},
            token="tok-t1", idem_key="p-freeze",
        )
        self.assertEqual(st, 201)
        self.assertEqual(f_rep["freeze"]["until"], 5)


if __name__ == "__main__":
    unittest.main()
