"""Independent specification-only HTTP API test suite for Exposure Stage 1.

Written strictly from the Stage 1 specification text (without reading the
service implementation). Uses only the Python standard library.

Usage:
    EXPOSURE_BASE_URL=http://127.0.0.1:8080 python -m unittest tests/test_api_spec.py -v

Optional:
    EXPOSURE_RESTART_CMD="<shell command that restarts the server preserving disk>"
    (if set, runs live process/container crash-restart durability tests too)
"""

from __future__ import annotations

import concurrent.futures
import http.client
import json
import os
import subprocess
import time
import unittest
import urllib.parse
from typing import Any


BASE_URL = os.environ.get("EXPOSURE_BASE_URL", "").rstrip("/")
RESTART_CMD = os.environ.get("EXPOSURE_RESTART_CMD", "").strip()


def _parse_base(url: str) -> tuple[str, str, int]:
    parsed = urllib.parse.urlparse(url)
    scheme = parsed.scheme or "http"
    host = parsed.hostname or "127.0.0.1"
    port = parsed.port or (443 if scheme == "https" else 80)
    return scheme, host, port


class ApiClient:
    """Thin stdlib HTTP client using http.client for exact status/body inspection."""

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
            {"deployment_id": "d2", "team_id": "t1", "criticality": 5, "windows": [1, 4]},
            {"deployment_id": "d3", "team_id": "t2", "criticality": 2, "windows": [0, 1, 2, 3, 4, 5, 6]},
        ],
        "feed_token": "tok-feed",
        "scanner_token": "tok-scanner",
        "ops_token": "tok-ops",
    }


@unittest.skipUnless(BASE_URL, "Set EXPOSURE_BASE_URL to run live Stage 1 HTTP API tests")
class TestStage1ApiSpec(unittest.TestCase):
    client: ApiClient

    @classmethod
    def setUpClass(cls) -> None:
        cls.client = ApiClient(BASE_URL)

    def setUp(self) -> None:
        st, _, raw = self.client.request("POST", "/_test/reset", body=_default_reset_body())
        self.assertEqual(st, 204, f"reset failed: {st} {raw!r}")

    def assertError(self, status: int, data: Any, expected_status: int, expected_code: str) -> None:
        self.assertEqual(status, expected_status, f"expected HTTP {expected_status}, got {status}: {data!r}")
        self.assertIsInstance(data, dict, f"error body must be JSON object: {data!r}")
        self.assertEqual(set(data.keys()), {"error"})
        err = data["error"]
        self.assertIsInstance(err, dict)
        self.assertEqual(set(err.keys()), {"code", "message"})
        self.assertEqual(err["code"], expected_code)
        self.assertIsInstance(err["message"], str)
        self.assertTrue(len(err["message"]) > 0)

    # ------------------------------------------------------------------
    # Req 1 & 3: Health, reset atomicity, strict recursive validation
    # ------------------------------------------------------------------

    def test_health_and_reset_atomicity(self) -> None:
        st, _, _ = self.client.request("GET", "/health")
        self.assertEqual(st, 200)

        # Release something so we can verify invalid reset changes nothing
        st, _, _ = self.client.request(
            "POST", "/releases",
            body={"package": "libz", "version": "1.0.0", "day": 2},
            token="tok-feed", idem_key="rel-1",
        )
        self.assertEqual(st, 201)

        invalid_resets = [
            # duplicate token between team and feed
            {**_default_reset_body(), "feed_token": "tok-t1"},
            # duplicate team_id
            {
                **_default_reset_body(),
                "teams": [{"team_id": "t1", "token": "a"}, {"team_id": "t1", "token": "b"}],
            },
            # duplicate deployment_id
            {
                **_default_reset_body(),
                "deployments": [
                    {"deployment_id": "d1", "team_id": "t1", "criticality": 3, "windows": [0]},
                    {"deployment_id": "d1", "team_id": "t2", "criticality": 2, "windows": [1]},
                ],
            },
            # deployment referencing unknown team
            {
                **_default_reset_body(),
                "deployments": [{"deployment_id": "d1", "team_id": "unknown", "criticality": 3, "windows": [0]}],
            },
            # criticality out of range / bool
            {
                **_default_reset_body(),
                "deployments": [{"deployment_id": "d1", "team_id": "t1", "criticality": 0, "windows": [0]}],
            },
            {
                **_default_reset_body(),
                "deployments": [{"deployment_id": "d1", "team_id": "t1", "criticality": 6, "windows": [0]}],
            },
            {
                **_default_reset_body(),
                "deployments": [{"deployment_id": "d1", "team_id": "t1", "criticality": True, "windows": [0]}],
            },
            # windows empty / duplicate / out of range / bool
            {
                **_default_reset_body(),
                "deployments": [{"deployment_id": "d1", "team_id": "t1", "criticality": 3, "windows": []}],
            },
            {
                **_default_reset_body(),
                "deployments": [{"deployment_id": "d1", "team_id": "t1", "criticality": 3, "windows": [1, 1]}],
            },
            {
                **_default_reset_body(),
                "deployments": [{"deployment_id": "d1", "team_id": "t1", "criticality": 3, "windows": [7]}],
            },
            {
                **_default_reset_body(),
                "deployments": [{"deployment_id": "d1", "team_id": "t1", "criticality": 3, "windows": [False]}],
            },
            # unknown extra top-level and nested fields
            {**_default_reset_body(), "extra": 1},
            {
                **_default_reset_body(),
                "teams": [{"team_id": "t1", "token": "tok-t1", "extra": "x"}, {"team_id": "t2", "token": "tok-t2"}],
            },
            # empty token
            {**_default_reset_body(), "ops_token": ""},
        ]

        for bad in invalid_resets:
            st, data, _ = self.client.request("POST", "/_test/reset", body=bad)
            self.assertError(st, data, 422, "validation_failed")

        # Verify previous state survived all failed resets (highest day is still 2, libz@1.0.0 still released)
        st, data, _ = self.client.request("GET", "/summary", token="tok-ops")
        self.assertEqual(st, 200)
        self.assertEqual(data["day"], 2)

        st, data, _ = self.client.request(
            "POST", "/releases",
            body={"package": "libz", "version": "1.0.0", "day": 2},
            token="tok-feed", idem_key="rel-dup",
        )
        self.assertError(st, data, 409, "already_released")

    def test_malformed_json_and_nested_unknown_fields(self) -> None:
        st, data, _ = self.client.request(
            "POST", "/releases", raw_body=b"{not-json", token="tok-feed", idem_key="k1"
        )
        self.assertError(st, data, 422, "validation_failed")

        # Unknown extra field on release
        st, data, _ = self.client.request(
            "POST", "/releases",
            body={"package": "libz", "version": "1.0.0", "day": 0, "notes": "nope"},
            token="tok-feed", idem_key="k2",
        )
        self.assertError(st, data, 422, "validation_failed")

        # Unknown extra nested field inside advisory range
        st, data, _ = self.client.request(
            "POST", "/advisories",
            body={
                "advisory_id": "A1",
                "package": "libz",
                "ranges": [{"introduced": "1.0.0", "fixed": "1.2.0", "extra": True}],
                "severity": 50,
                "likelihood": 100,
                "day": 0,
            },
            token="tok-feed", idem_key="k3",
        )
        self.assertError(st, data, 422, "validation_failed")

        # Bool / float rejected for integer fields
        for bad_day in (True, False, 1.5, -1, "1"):
            st, data, _ = self.client.request(
                "POST", "/releases",
                body={"package": "libz", "version": "1.0.0", "day": bad_day},
                token="tok-feed", idem_key=f"k-day-{bad_day!r}",
            )
            self.assertError(st, data, 422, "validation_failed")

    # ------------------------------------------------------------------
    # Req 2: Days, versions, ranges, names
    # ------------------------------------------------------------------

    def test_versions_names_ranges_and_monotone_days(self) -> None:
        # Invalid versions
        for bad_v in ("01.0.0", "1.02.0", "1.0.00", "1.2", "1.2.3.4", "1000000000.0.0", "-1.0.0", "1.2.3-rc1", " 1.0.0", ""):
            st, data, _ = self.client.request(
                "POST", "/releases",
                body={"package": "libz", "version": bad_v, "day": 0},
                token="tok-feed", idem_key=f"badv-{bad_v}",
            )
            self.assertError(st, data, 422, "validation_failed")

        # Valid boundary versions
        for ok_v in ("0.0.0", "999999999.0.10", "1.9.0", "1.10.0"):
            st, data, _ = self.client.request(
                "POST", "/releases",
                body={"package": "libz", "version": ok_v, "day": 0},
                token="tok-feed", idem_key=f"okv-{ok_v}",
            )
            self.assertEqual(st, 201, f"version {ok_v} rejected: {data}")

        # Invalid package names
        for bad_pkg in ("Libz", "-libz", "lib_z", "lib.z", "", "a" * 65):
            st, data, _ = self.client.request(
                "POST", "/releases",
                body={"package": bad_pkg, "version": "1.0.0", "day": 0},
                token="tok-feed", idem_key=f"badpkg-{len(bad_pkg)}-{bad_pkg[:5]}",
            )
            self.assertError(st, data, 422, "validation_failed")

        # Invalid advisory ranges: introduced >= fixed, empty ranges, >10 ranges
        for bad_ranges in (
            [],
            [{"introduced": "1.2.0", "fixed": "1.2.0"}],
            [{"introduced": "1.10.0", "fixed": "1.9.0"}],
            [{"introduced": "1.0.0", "fixed": "1.1.0"}] * 11,
        ):
            st, data, _ = self.client.request(
                "POST", "/advisories",
                body={
                    "advisory_id": "A-bad",
                    "package": "libz",
                    "ranges": bad_ranges,
                    "severity": 50,
                    "likelihood": 100,
                    "day": 0,
                },
                token="tok-feed", idem_key=f"badrng-{len(bad_ranges)}-{bad_ranges[:1]}",
            )
            self.assertError(st, data, 422, "validation_failed")

        # Refused request with day=50 must NOT raise highest accepted day!
        st, data, _ = self.client.request(
            "POST", "/releases",
            body={"package": "libz", "version": "0.0.0", "day": 50},
            token="tok-feed", idem_key="dup-high-day",
        )
        self.assertError(st, data, 409, "already_released")

        # Day 5 must still be accepted because highest accepted day is still 0
        st, data, _ = self.client.request(
            "POST", "/releases",
            body={"package": "libz", "version": "2.0.0", "day": 5},
            token="tok-feed", idem_key="rel-day5",
        )
        self.assertEqual(st, 201)

        # Day 4 is now stale_time
        st, data, _ = self.client.request(
            "POST", "/releases",
            body={"package": "libz", "version": "2.1.0", "day": 4},
            token="tok-feed", idem_key="rel-day4",
        )
        self.assertError(st, data, 409, "stale_time")

        # Same day (5) is allowed
        st, data, _ = self.client.request(
            "POST", "/releases",
            body={"package": "libz", "version": "2.1.0", "day": 5},
            token="tok-feed", idem_key="rel-day5b",
        )
        self.assertEqual(st, 201)

    # ------------------------------------------------------------------
    # Req 3: Exact validation precedence (§4)
    # ------------------------------------------------------------------

    def test_check_precedence_order(self) -> None:
        # Advance highest day to 10
        st, _, _ = self.client.request(
            "POST", "/releases",
            body={"package": "libz", "version": "1.0.0", "day": 10},
            token="tok-feed", idem_key="init-10",
        )
        self.assertEqual(st, 201)

        # 1. Token beats role, path, body, idem, stale
        st, data, _ = self.client.request(
            "POST", "/deployments/unknown/scans",
            raw_body=b"{bad", token="wrong-token",
        )
        self.assertError(st, data, 401, "unauthenticated")

        # 2. Role beats unknown path id, bad body, missing idem
        st, data, _ = self.client.request(
            "POST", "/deployments/unknown/scans",
            raw_body=b"{bad", token="tok-feed",
        )
        self.assertError(st, data, 403, "forbidden")

        # 3. Unknown path id beats bad body & missing Idempotency-Key
        st, data, _ = self.client.request(
            "POST", "/deployments/unknown/scans",
            raw_body=b"{bad", token="tok-scanner",
        )
        self.assertError(st, data, 404, "not_found")

        # 4. Body validation beats stale_time & state conflicts
        st, data, _ = self.client.request(
            "POST", "/releases",
            body={"package": "libz", "version": "01.0.0", "day": 1},
            token="tok-feed", idem_key="k-body-before-stale",
        )
        self.assertError(st, data, 422, "validation_failed")

        # 5. Repeated idempotency key (replay AND reuse) beats stale_time!
        #    First create a request on day 10, advance day to 20, then retry day 10.
        st, _, _ = self.client.request(
            "POST", "/releases",
            body={"package": "libz", "version": "1.1.0", "day": 10},
            token="tok-feed", idem_key="k-replay-stale",
        )
        self.assertEqual(st, 201)
        st, _, _ = self.client.request(
            "POST", "/releases",
            body={"package": "libz", "version": "1.2.0", "day": 20},
            token="tok-feed", idem_key="k-adv-20",
        )
        self.assertEqual(st, 201)

        # Replay of day 10 request must succeed with 201, NOT 409 stale_time!
        st, data, _ = self.client.request(
            "POST", "/releases",
            body={"package": "libz", "version": "1.1.0", "day": 10},
            token="tok-feed", idem_key="k-replay-stale",
        )
        self.assertEqual(st, 201)
        self.assertEqual(data["release"]["version"], "1.1.0")

        # Reuse of same key with DIFFERENT body and stale day 10 -> idempotency_key_reuse, NOT stale_time!
        st, data, _ = self.client.request(
            "POST", "/releases",
            body={"package": "libz", "version": "1.3.0", "day": 10},
            token="tok-feed", idem_key="k-replay-stale",
        )
        self.assertError(st, data, 409, "idempotency_key_reuse")

        # 6. stale_time beats state conflict (already_released)
        st, data, _ = self.client.request(
            "POST", "/releases",
            body={"package": "libz", "version": "1.0.0", "day": 15},
            token="tok-feed", idem_key="k-stale-before-state",
        )
        self.assertError(st, data, 409, "stale_time")

    # ------------------------------------------------------------------
    # Req 4: Auth scopes, team privacy, token rotation & historical tokens
    # ------------------------------------------------------------------

    def test_auth_team_privacy_and_token_rotation(self) -> None:
        # Team t1 cannot see t2's deployment -> 404 (not 403!)
        st, data, _ = self.client.request("GET", "/deployments/d3", token="tok-t1")
        self.assertError(st, data, 404, "not_found")

        # Team t1 CAN see its own deployment d1
        st, data, _ = self.client.request("GET", "/deployments/d1", token="tok-t1")
        self.assertEqual(st, 200)
        self.assertEqual(data["deployment"]["last_scan_day"], None)
        self.assertEqual(data["deployment"]["packages"], [])

        # Team t1 cannot read advisories or summary
        st, data, _ = self.client.request("GET", "/summary", token="tok-t1")
        self.assertError(st, data, 403, "forbidden")

        # Token rotation validation errors
        for bad_tok_body in (
            {"day": 1, "token": "new-1"},
            {"day": 1, "token": "new-1", "role": "feed", "team_id": "t1"},
            {"day": 1, "token": "new-1", "role": "ops"},
            {"day": 1, "token": "", "role": "feed"},
        ):
            st, data, _ = self.client.request(
                "POST", "/tokens", body=bad_tok_body, token="tok-ops", idem_key=f"badtok-{bad_tok_body}"
            )
            self.assertError(st, data, 422, "validation_failed")

        # Unknown team -> 404
        st, data, _ = self.client.request(
            "POST", "/tokens",
            body={"team_id": "no-such-team", "token": "new-x", "day": 1},
            token="tok-ops", idem_key="tok-404",
        )
        self.assertError(st, data, 404, "not_found")

        # Feed publishes with key "feed-k1" BEFORE rotation
        st, _, _ = self.client.request(
            "POST", "/releases",
            body={"package": "libz", "version": "1.0.0", "day": 1},
            token="tok-feed", idem_key="feed-k1",
        )
        self.assertEqual(st, 201)

        # Rotate feed token -> 200 without echoing token
        st, data, _ = self.client.request(
            "POST", "/tokens",
            body={"role": "feed", "token": "tok-feed-v2", "day": 2},
            token="tok-ops", idem_key="rot-feed",
        )
        self.assertEqual(st, 200)
        self.assertEqual(data, {"token": {"role": "feed", "day": 2}})
        self.assertNotIn("tok-feed-v2", json.dumps(data))

        # Old feed token is now 401 unauthenticated
        st, data, _ = self.client.request(
            "POST", "/releases",
            body={"package": "libz", "version": "1.1.0", "day": 2},
            token="tok-feed", idem_key="feed-k2",
        )
        self.assertError(st, data, 401, "unauthenticated")

        # New feed token works AND keeps caller-scoped idempotency keys!
        st, data, _ = self.client.request(
            "POST", "/releases",
            body={"package": "libz", "version": "1.0.0", "day": 1},
            token="tok-feed-v2", idem_key="feed-k1",
        )
        self.assertEqual(st, 201)
        self.assertEqual(data["release"]["version"], "1.0.0")

        # Historical token cannot be reused even by another caller -> 409 token_taken
        st, data, _ = self.client.request(
            "POST", "/tokens",
            body={"team_id": "t1", "token": "tok-feed", "day": 3},
            token="tok-ops", idem_key="rot-reuse-old",
        )
        self.assertError(st, data, 409, "token_taken")

        # Currently held token cannot be reused -> 409 token_taken
        st, data, _ = self.client.request(
            "POST", "/tokens",
            body={"team_id": "t1", "token": "tok-ops", "day": 3},
            token="tok-ops", idem_key="rot-reuse-ops",
        )
        self.assertError(st, data, 409, "token_taken")

        # Rotate team t1 token
        st, data, _ = self.client.request(
            "POST", "/tokens",
            body={"team_id": "t1", "token": "tok-t1-v2", "day": 3},
            token="tok-ops", idem_key="rot-t1",
        )
        self.assertEqual(st, 200)
        self.assertEqual(data, {"token": {"team_id": "t1", "day": 3}})

        st, _, _ = self.client.request("GET", "/deployments/d1", token="tok-t1")
        self.assertEqual(st, 401)
        st, _, _ = self.client.request("GET", "/deployments/d1", token="tok-t1-v2")
        self.assertEqual(st, 200)

    # ------------------------------------------------------------------
    # Req 5, 6, 7, 8: Releases, advisories, scans, changes, exposures, pagination
    # ------------------------------------------------------------------

    def test_scans_advisories_exposures_lifecycle_and_pagination(self) -> None:
        # Advisory can be published BEFORE package has any release (§7)
        st, data, _ = self.client.request(
            "POST", "/advisories",
            body={
                "advisory_id": "A-crit",
                "package": "libz",
                "ranges": [{"introduced": "1.0.0", "fixed": "1.2.0"}],
                "severity": 90,  # +7
                "likelihood": 500,
                "day": 1,
            },
            token="tok-feed", idem_key="adv-1",
        )
        self.assertEqual(st, 201)
        self.assertEqual(data["advisory"]["published_day"], 1)
        self.assertIsNone(data["advisory"]["exploited_day"])

        # Release packages
        for v in ("1.0.0", "1.1.0", "1.2.0"):
            st, _, _ = self.client.request(
                "POST", "/releases",
                body={"package": "libz", "version": v, "day": 2},
                token="tok-feed", idem_key=f"rel-libz-{v}",
            )
            self.assertEqual(st, 201)
        st, _, _ = self.client.request(
            "POST", "/releases",
            body={"package": "alpha", "version": "1.0.0", "day": 2},
            token="tok-feed", idem_key="rel-alpha-1",
        )
        self.assertEqual(st, 201)

        # Scan with unreleased version -> 409 unknown_release
        st, data, _ = self.client.request(
            "POST", "/deployments/d1/scans",
            body={"day": 3, "packages": [{"package": "libz", "version": "9.9.9"}]},
            token="tok-scanner", idem_key="scan-unk",
        )
        self.assertError(st, data, 409, "unknown_release")

        # Scan with duplicate package -> 422 validation_failed
        st, data, _ = self.client.request(
            "POST", "/deployments/d1/scans",
            body={
                "day": 3,
                "packages": [
                    {"package": "libz", "version": "1.0.0"},
                    {"package": "libz", "version": "1.1.0"},
                ],
            },
            token="tok-scanner", idem_key="scan-dup",
        )
        self.assertError(st, data, 422, "validation_failed")

        # Scan d1 on day 4 with unsorted packages -> response packages must be sorted!
        st, data, _ = self.client.request(
            "POST", "/deployments/d1/scans",
            body={
                "day": 4,
                "packages": [
                    {"package": "libz", "version": "1.0.0"},
                    {"package": "alpha", "version": "1.0.0"},
                ],
            },
            token="tok-scanner", idem_key="scan-d1-4",
        )
        self.assertEqual(st, 200)
        self.assertEqual([p["package"] for p in data["deployment"]["packages"]], ["alpha", "libz"])
        self.assertEqual(data["deployment"]["last_scan_day"], 4)

        # Exposure opened on day 4 with fix_by = 4 + 7 = 11
        st, data, _ = self.client.request("GET", "/exposures", token="tok-t1")
        self.assertEqual(st, 200)
        self.assertEqual(len(data["exposures"]), 1)
        exp = data["exposures"][0]
        self.assertEqual(exp["opened_day"], 4)
        self.assertEqual(exp["fix_by"], 11)
        self.assertEqual(exp["version"], "1.0.0")
        self.assertFalse(exp["overdue"])

        # Upgrade d1 to 1.1.0 on day 6 (STILL inside [1.0.0, 1.2.0)):
        # version updates to 1.1.0, opened_day=4 & fix_by=11 MUST NOT CHANGE!
        st, _, _ = self.client.request(
            "POST", "/deployments/d1/scans",
            body={"day": 6, "packages": [{"package": "libz", "version": "1.1.0"}]},
            token="tok-scanner", idem_key="scan-d1-6",
        )
        self.assertEqual(st, 200)
        st, data, _ = self.client.request("GET", "/exposures", token="tok-t1")
        self.assertEqual(data["exposures"][0]["version"], "1.1.0")
        self.assertEqual(data["exposures"][0]["opened_day"], 4)
        self.assertEqual(data["exposures"][0]["fix_by"], 11)

        # Partial deployment change on day 7 must NOT change fix_by!
        st, data, _ = self.client.request(
            "POST", "/deployments/d1/changes",
            body={"day": 7, "criticality": 5},
            token="tok-ops", idem_key="chg-d1-7",
        )
        self.assertEqual(st, 200)
        self.assertEqual(data["deployment"]["criticality"], 5)
        self.assertEqual(data["deployment"]["windows"], [0, 3])  # preserved!

        # Change with neither criticality nor windows -> 422
        st, data, _ = self.client.request(
            "POST", "/deployments/d1/changes",
            body={"day": 7},
            token="tok-ops", idem_key="chg-bad",
        )
        self.assertError(st, data, 422, "validation_failed")

        # Advance day to 11 (== fix_by): overdue is STILL False (strict >)!
        st, _, _ = self.client.request(
            "POST", "/releases",
            body={"package": "libz", "version": "1.3.0", "day": 11},
            token="tok-feed", idem_key="rel-11",
        )
        self.assertEqual(st, 201)
        st, data, _ = self.client.request("GET", "/exposures", token="tok-ops")
        self.assertFalse(data["exposures"][0]["overdue"])
        st, summ, _ = self.client.request("GET", "/summary", token="tok-ops")
        self.assertEqual(summ, {"day": 11, "open_exposures": 1, "overdue": 0, "exploited_open": 0, "risk": 5 * 90})

        # Flag exploited on day 12 (> fix_by=11): BOTH exploited (10x) AND overdue (5x) -> 50x!
        st, data, _ = self.client.request(
            "POST", "/advisories/A-crit/exploited",
            body={"day": 12},
            token="tok-feed", idem_key="exp-12",
        )
        self.assertEqual(st, 200)
        self.assertEqual(data["advisory"]["exploited_day"], 12)

        # Second exploit flag -> 409 already_exploited
        st, data, _ = self.client.request(
            "POST", "/advisories/A-crit/exploited",
            body={"day": 12},
            token="tok-feed", idem_key="exp-12-dup",
        )
        self.assertError(st, data, 409, "already_exploited")

        st, summ, _ = self.client.request("GET", "/summary", token="tok-ops")
        self.assertEqual(
            summ,
            {"day": 12, "open_exposures": 1, "overdue": 1, "exploited_open": 1, "risk": 5 * 90 * 10 * 5},
        )

        # Close exposure via scan to 1.2.0 on day 13, then re-open via downgrade to 1.0.0 on day 14!
        st, _, _ = self.client.request(
            "POST", "/deployments/d1/scans",
            body={"day": 13, "packages": [{"package": "libz", "version": "1.2.0"}]},
            token="tok-scanner", idem_key="scan-close-13",
        )
        self.assertEqual(st, 200)
        st, data, _ = self.client.request("GET", "/exposures", token="tok-ops")
        self.assertEqual(data["exposures"], [])

        st, _, _ = self.client.request(
            "POST", "/deployments/d1/scans",
            body={"day": 14, "packages": [{"package": "libz", "version": "1.0.0"}]},
            token="tok-scanner", idem_key="scan-reopen-14",
        )
        self.assertEqual(st, 200)
        st, data, _ = self.client.request("GET", "/exposures", token="tok-ops")
        self.assertEqual(len(data["exposures"]), 1)
        self.assertEqual(data["exposures"][0]["opened_day"], 14)
        self.assertEqual(data["exposures"][0]["fix_by"], 21)
        self.assertFalse(data["exposures"][0]["overdue"])
        self.assertTrue(data["exposures"][0]["exploited"])

        # Add more exposures across d1 and d3 to test sorting, scoping, pagination & cursor validation
        for aid, sev, expected_offset in (("B-high", 70, 30), ("C-med", 40, 90), ("D-low", 39, 180)):
            st, _, _ = self.client.request(
                "POST", "/advisories",
                body={
                    "advisory_id": aid,
                    "package": "libz",
                    "ranges": [{"introduced": None, "fixed": "1.2.0"}],
                    "severity": sev,
                    "likelihood": 10,
                    "day": 14,
                },
                token="tok-feed", idem_key=f"adv-{aid}",
            )
            self.assertEqual(st, 201)

        st, _, _ = self.client.request(
            "POST", "/deployments/d3/scans",
            body={"day": 14, "packages": [{"package": "libz", "version": "1.0.0"}]},
            token="tok-scanner", idem_key="scan-d3-14",
        )
        self.assertEqual(st, 200)

        # Team t1 sees only d1's 4 exposures; filtering by d3 returns 404 for t1
        st, data, _ = self.client.request("GET", "/exposures?deployment_id=d3", token="tok-t1")
        self.assertError(st, data, 404, "not_found")

        # Ops paginates all 8 exposures with limit=3
        collected = []
        after = None
        while True:
            q = "/exposures?limit=3" + (f"&after={urllib.parse.quote(after, safe='/')}" if after else "")
            st, page, _ = self.client.request("GET", q, token="tok-ops")
            self.assertEqual(st, 200)
            collected.extend(page["exposures"])
            if not page["has_more"]:
                break
            last = page["exposures"][-1]
            after = f"{last['deployment_id']}/{last['advisory_id']}"

        self.assertEqual(len(collected), 8)
        pairs = [(e["deployment_id"], e["advisory_id"]) for e in collected]
        self.assertEqual(pairs, sorted(pairs))
        # Check severity deadline boundaries on d1
        fix_by_map = {e["advisory_id"]: e["fix_by"] for e in collected if e["deployment_id"] == "d1"}
        self.assertEqual(fix_by_map["A-crit"], 14 + 7)
        self.assertEqual(fix_by_map["B-high"], 14 + 30)
        self.assertEqual(fix_by_map["C-med"], 14 + 90)
        self.assertEqual(fix_by_map["D-low"], 14 + 180)

        # Exact limit == total -> has_more must be False
        st, page, _ = self.client.request("GET", "/exposures?limit=8", token="tok-ops")
        self.assertEqual(st, 200)
        self.assertFalse(page["has_more"])

        # Invalid limit / invalid after -> 422
        for bad_q in ("/exposures?limit=0", "/exposures?limit=501", "/exposures?limit=abc", "/exposures?after=noslash", "/exposures?after=a/b/c", "/exposures?after=/A1", "/exposures?after=d1/"):
            st, data, _ = self.client.request("GET", bad_q, token="tok-ops")
            self.assertError(st, data, 422, "validation_failed")

    # ------------------------------------------------------------------
    # Req 9, 10, 11, 12: Plans, idempotency replay of refusals, export/import
    # ------------------------------------------------------------------

    def test_plans_idempotency_and_export_import(self) -> None:
        for v in ("1.0.0", "1.1.0", "1.2.0"):
            st, _, _ = self.client.request(
                "POST", "/releases",
                body={"package": "libz", "version": v, "day": 0},
                token="tok-feed", idem_key=f"r-{v}",
            )
            self.assertEqual(st, 201)

        # Publish two advisories: 1.1.0 closes A1 but opens worse A2; 1.2.0 closes both
        st, _, _ = self.client.request(
            "POST", "/advisories",
            body={
                "advisory_id": "A1", "package": "libz",
                "ranges": [{"introduced": "1.0.0", "fixed": "1.1.0"}],
                "severity": 50, "likelihood": 100, "day": 0,
            },
            token="tok-feed", idem_key="a1",
        )
        self.assertEqual(st, 201)
        st, _, _ = self.client.request(
            "POST", "/advisories",
            body={
                "advisory_id": "A2", "package": "libz",
                "ranges": [{"introduced": "1.1.0", "fixed": "1.2.0"}],
                "severity": 95, "likelihood": 900, "day": 0,
            },
            token="tok-feed", idem_key="a2",
        )
        self.assertEqual(st, 201)

        # Scan d1 (windows [0, 3]) and d2 (windows [1, 4]) on day 0
        for did in ("d1", "d2"):
            st, _, _ = self.client.request(
                "POST", f"/deployments/{did}/scans",
                body={"day": 0, "packages": [{"package": "libz", "version": "1.0.0"}]},
                token="tok-scanner", idem_key=f"s-{did}",
            )
            self.assertEqual(st, 200)

        # Ask for plan on day 0 (d1 in window, d2 not in window)
        st, plan_data, _ = self.client.request(
            "POST", "/plans",
            body={"day": 0, "slots": 5},
            token="tok-ops", idem_key="plan-0",
        )
        self.assertEqual(st, 201)
        self.assertEqual(plan_data["plan"]["day"], 0)
        self.assertEqual(plan_data["plan"]["slots"], 5)
        self.assertEqual(
            plan_data["plan"]["upgrades"],
            [{"deployment_id": "d1", "package": "libz", "version": "1.2.0"}],
        )

        # Plan MUST NOT mutate deployment inventory (§1 rule 1)
        st, dep_data, _ = self.client.request("GET", "/deployments/d1", token="tok-ops")
        self.assertEqual(dep_data["deployment"]["packages"], [{"package": "libz", "version": "1.0.0"}])

        # Second plan on day 0 with different key -> 409 already_planned (and replayable!)
        st, ref_data, _ = self.client.request(
            "POST", "/plans",
            body={"day": 0, "slots": 5},
            token="tok-ops", idem_key="plan-0-refusal",
        )
        self.assertError(st, ref_data, 409, "already_planned")

        # Same key on DIFFERENT path -> 409 idempotency_key_reuse
        st, reuse_data, _ = self.client.request(
            "POST", "/deployments/d1/changes",
            body={"day": 0, "criticality": 4},
            token="tok-ops", idem_key="plan-0",
        )
        self.assertError(st, reuse_data, 409, "idempotency_key_reuse")

        # Invalid Idempotency-Key lengths (missing, empty, 201 chars)
        for hdr in (None, "", "x" * 201):
            st, err, _ = self.client.request(
                "POST", "/plans",
                body={"day": 1, "slots": 1},
                token="tok-ops", idem_key=hdr,
            )
            self.assertError(st, err, 422, "validation_failed")

        # Export full state
        st, exported, _ = self.client.request("GET", "/_test/export")
        self.assertEqual(st, 200)
        self.assertIsInstance(exported, dict)

        # Invalid import must return 422 and NOT disturb current state
        st, err, _ = self.client.request("POST", "/_test/import", body={"not": "ours"})
        self.assertError(st, err, 422, "validation_failed")

        # Reset to empty clean state, then import exported snapshot
        st, _, _ = self.client.request("POST", "/_test/reset", body=_default_reset_body())
        self.assertEqual(st, 204)
        st, _, raw = self.client.request("POST", "/_test/import", body=exported)
        self.assertEqual(st, 204, f"import failed: {st} {raw!r}")

        # Verify restored idempotency replay of BOTH success (201) and refusal (409)!
        st, replayed_ok, _ = self.client.request(
            "POST", "/plans",
            body={"day": 0, "slots": 5},
            token="tok-ops", idem_key="plan-0",
        )
        self.assertEqual(st, 201)
        self.assertEqual(replayed_ok, plan_data)

        st, replayed_err, _ = self.client.request(
            "POST", "/plans",
            body={"day": 0, "slots": 5},
            token="tok-ops", idem_key="plan-0-refusal",
        )
        self.assertError(st, replayed_err, 409, "already_planned")

    def test_additional_boundaries_multi_range_and_caller_key_scoping(self) -> None:
        # Missing / non-Bearer auth headers -> 401
        for hdrs in ({}, {"Authorization": "Basic abc"}, {"Authorization": "Bearer "}):
            st, data, _ = self.client.request("GET", "/summary", extra_headers=hdrs)
            self.assertError(st, data, 401, "unauthenticated")

        # Releases for multi-range advisory test
        for v in ("1.0.0", "1.1.0", "1.2.0", "2.0.0", "2.2.0"):
            st, _, _ = self.client.request(
                "POST", "/releases",
                body={"package": "multi-pkg", "version": v, "day": 1},
                token="tok-feed", idem_key=f"mr-rel-{v}",
            )
            self.assertEqual(st, 201)

        # Multi-range advisory
        st, _, _ = self.client.request(
            "POST", "/advisories",
            body={
                "advisory_id": "A-multi",
                "package": "multi-pkg",
                "ranges": [
                    {"introduced": "1.0.0", "fixed": "1.2.0"},
                    {"introduced": "2.0.0", "fixed": "2.2.0"},
                ],
                "severity": 80,  # +30
                "likelihood": 100,
                "day": 2,
            },
            token="tok-feed", idem_key="shared-key",
        )
        self.assertEqual(st, 201)

        # GET /advisories/{id} permissions (ops=200, others=403, unknown=404)
        st, data, _ = self.client.request("GET", "/advisories/A-multi", token="tok-ops")
        self.assertEqual(st, 200)
        self.assertEqual(data["advisory"]["advisory_id"], "A-multi")
        for role_tok in ("tok-feed", "tok-scanner", "tok-t1"):
            st, data, _ = self.client.request("GET", "/advisories/A-multi", token=role_tok)
            self.assertError(st, data, 403, "forbidden")
        st, data, _ = self.client.request("GET", "/advisories/no-such", token="tok-ops")
        self.assertError(st, data, 404, "not_found")

        # Scanner uses the EXACT SAME Idempotency-Key "shared-key" independently (§12)
        st, _, _ = self.client.request(
            "POST", "/deployments/d1/scans",
            body={"day": 3, "packages": [{"package": "multi-pkg", "version": "1.1.0"}]},
            token="tok-scanner", idem_key="shared-key",
        )
        self.assertEqual(st, 200)

        # Moving from 1.1.0 -> 2.0.0 stays inside A-multi's ranges: opened_day=3 & fix_by=33 unchanged!
        st, _, _ = self.client.request(
            "POST", "/deployments/d1/scans",
            body={"day": 5, "packages": [{"package": "multi-pkg", "version": "2.0.0"}]},
            token="tok-scanner", idem_key="mr-scan-5",
        )
        self.assertEqual(st, 200)
        st, data, _ = self.client.request("GET", "/exposures?deployment_id=d1", token="tok-ops")
        self.assertEqual(len(data["exposures"]), 1)
        self.assertEqual(data["exposures"][0]["version"], "2.0.0")
        self.assertEqual(data["exposures"][0]["opened_day"], 3)
        self.assertEqual(data["exposures"][0]["fix_by"], 33)

        # Empty scan clears all packages and closes exposure
        st, data, _ = self.client.request(
            "POST", "/deployments/d1/scans",
            body={"day": 6, "packages": []},
            token="tok-scanner", idem_key="mr-scan-empty",
        )
        self.assertEqual(st, 200)
        self.assertEqual(data["deployment"]["packages"], [])
        st, exps, _ = self.client.request("GET", "/exposures?deployment_id=d1", token="tok-ops")
        self.assertEqual(exps["exposures"], [])

        # Rotate scanner token, export, reset, import -> verify historical token exclusion & key replay
        st, data, _ = self.client.request(
            "POST", "/tokens",
            body={"role": "scanner", "token": "tok-scanner-v2", "day": 6},
            token="tok-ops", idem_key="shared-key",  # ops ALSO uses "shared-key" independently!
        )
        self.assertEqual(st, 200)
        self.assertEqual(data, {"token": {"role": "scanner", "day": 6}})

        # Plan with slots=0 on day 6
        st, p0, _ = self.client.request(
            "POST", "/plans",
            body={"day": 6, "slots": 0},
            token="tok-ops", idem_key="plan-zero",
        )
        self.assertEqual(st, 201)
        self.assertEqual(p0, {"plan": {"day": 6, "slots": 0, "upgrades": []}})

        st, snap, _ = self.client.request("GET", "/_test/export")
        self.assertEqual(st, 200)
        st, _, _ = self.client.request("POST", "/_test/reset", body=_default_reset_body())
        self.assertEqual(st, 204)
        st, _, _ = self.client.request("POST", "/_test/import", body=snap)
        self.assertEqual(st, 204)

        # After import: old scanner token is 401, cannot be reused (409 token_taken), new token replays "shared-key"
        st, err, _ = self.client.request(
            "POST", "/deployments/d1/scans",
            body={"day": 6, "packages": []},
            token="tok-scanner", idem_key="after-imp-old",
        )
        self.assertError(st, err, 401, "unauthenticated")

        st, err, _ = self.client.request(
            "POST", "/tokens",
            body={"team_id": "t2", "token": "tok-scanner", "day": 6},
            token="tok-ops", idem_key="reuse-hist-after-imp",
        )
        self.assertError(st, err, 409, "token_taken")

        st, replayed, _ = self.client.request(
            "POST", "/deployments/d1/scans",
            body={"day": 3, "packages": [{"package": "multi-pkg", "version": "1.1.0"}]},
            token="tok-scanner-v2", idem_key="shared-key",
        )
        self.assertEqual(st, 200)
        self.assertEqual(replayed["deployment"]["last_scan_day"], 3)

    # ------------------------------------------------------------------
    # Req 11 & 12: Concurrent retries, races, and optional live restart
    # ------------------------------------------------------------------

    def test_concurrent_retries_and_conflicting_races(self) -> None:
        # 20 concurrent simultaneous retries with the SAME Idempotency-Key -> all 20 get 201!
        def retry_call(_i: int) -> tuple[int, Any]:
            c = ApiClient(BASE_URL)
            st, data, _ = c.request(
                "POST", "/releases",
                body={"package": "conc-pkg", "version": "1.0.0", "day": 1},
                token="tok-feed", idem_key="same-concurrent-key",
            )
            return st, data

        with concurrent.futures.ThreadPoolExecutor(max_workers=20) as pool:
            results = list(pool.map(retry_call, range(20)))

        for st, data in results:
            self.assertEqual(st, 201, f"concurrent retry failed: {st} {data}")
            self.assertEqual(data["release"]["version"], "1.0.0")

        # 20 concurrent conflicting releases with DIFFERENT keys -> exactly 1x 201 and 19x 409!
        def race_call(i: int) -> tuple[int, Any]:
            c = ApiClient(BASE_URL)
            st, data, _ = c.request(
                "POST", "/releases",
                body={"package": "conc-pkg", "version": "2.0.0", "day": 1},
                token="tok-feed", idem_key=f"race-key-{i}",
            )
            return st, data

        with concurrent.futures.ThreadPoolExecutor(max_workers=20) as pool:
            race_results = list(pool.map(race_call, range(20)))

        statuses = [st for st, _ in race_results]
        self.assertEqual(statuses.count(201), 1, f"expected exactly 1x 201, got {statuses}")
        self.assertEqual(statuses.count(409), 19, f"expected exactly 19x 409, got {statuses}")

    @unittest.skipUnless(RESTART_CMD, "Set EXPOSURE_RESTART_CMD to run live restart durability test")
    def test_restart_durability(self) -> None:
        st, _, _ = self.client.request(
            "POST", "/releases",
            body={"package": "persist-pkg", "version": "1.0.0", "day": 7},
            token="tok-feed", idem_key="persist-key-1",
        )
        self.assertEqual(st, 201)

        subprocess.run(RESTART_CMD, shell=True, check=True)
        # Wait for health up to 30s
        deadline = time.monotonic() + 30.0
        while time.monotonic() < deadline:
            try:
                st, _, _ = self.client.request("GET", "/health")
                if st == 200:
                    break
            except Exception:
                pass
            time.sleep(0.2)

        # Verify state and idempotency key survived restart
        st, data, _ = self.client.request(
            "POST", "/releases",
            body={"package": "persist-pkg", "version": "1.0.0", "day": 7},
            token="tok-feed", idem_key="persist-key-1",
        )
        self.assertEqual(st, 201)
        self.assertEqual(data["release"]["version"], "1.0.0")

        st, summ, _ = self.client.request("GET", "/summary", token="tok-ops")
        self.assertEqual(st, 200)
        self.assertEqual(summ["day"], 7)


if __name__ == "__main__":
    unittest.main()
