"""Exposure HTTP entry point."""
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import os
from pathlib import Path
import re
import sys
from urllib.parse import parse_qs, unquote

from store import Store, decode, encode
from validation import Error, require

sys.set_int_max_str_digits(0)

ROUTES = {
    ("POST", "/freezes"): ("team", "ops"),
    ("POST", "/yanks"): ("feed",),
    ("POST", "/tokens"): ("ops",),
    ("POST", "/releases"): ("feed",),
    ("POST", "/advisories"): ("feed",),
    ("POST", "/advisories/{id}/exploited"): ("feed",),
    ("POST", "/deployments/{id}/scans"): ("scanner",),
    ("POST", "/deployments/{id}/changes"): ("ops",),
    ("POST", "/plans"): ("ops",),
    ("GET", "/deployments/{id}"): ("team", "ops"),
    ("GET", "/advisories/{id}"): ("ops",),
    ("GET", "/exposures"): ("team", "ops"),
    ("GET", "/summary"): ("ops",),
}


def dispatch(store, method, url, headers, raw):
    path, _, query = url.partition("?")
    if (method, path) == ("GET", "/health"):
        return 200, "{}"
    with store.lock:
        if (method, path) == ("POST", "/_test/reset"):
            store.reset(decode(raw))
            return 204, ""
        if (method, path) == ("GET", "/_test/export"):
            return 200, encode(store.export())
        if (method, path) == ("POST", "/_test/import"):
            store.restore(decode(raw))
            return 204, ""

        parts = path.split("/")
        target = None
        if len(parts) >= 3 and parts[1] in ("deployments", "advisories"):
            target = unquote(parts[2])
            parts[2] = "{id}"
        allowed = ROUTES.get((method, "/".join(parts)))
        require(allowed, 404, "not_found")
        fleet = store.fleet
        require(fleet is not None, 401, "unauthenticated")
        caller = fleet.authorize(headers, allowed)
        if method == "POST":
            keys = headers.get_all("Idempotency-Key", [])
            key = keys[0] if len(keys) == 1 else None
            return store.mutate(caller, path, parts[-1], target, key, raw)
        params = parse_qs(query, keep_blank_values=True)
        if parts[1] == "deployments":
            result = {"deployment": fleet.deployment(target, caller, params)}
        elif parts[1] == "advisories":
            result = {"advisory": fleet.advisory(target)}
        elif parts[1] == "exposures":
            result = fleet.exposures(caller, params)
        else:
            result = fleet.summary(params)
        return 200, encode(result)


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    disable_nagle_algorithm = True
    timeout = 30

    def log_request(self, *args):
        pass

    def read_body(self):
        if self.headers.get("Transfer-Encoding", "").lower() == "chunked":
            data = bytearray()
            while True:
                line = self.rfile.readline(8192).partition(b";")[0].strip()
                require(re.fullmatch(b"[0-9a-fA-F]+", line))
                size = int(line, 16)
                if not size:
                    while self.rfile.readline(8192) not in (b"\r\n", b""):
                        pass
                    return bytes(data)
                data.extend(self.rfile.read(size))
                require(self.rfile.read(2) == b"\r\n")
        length = self.headers.get("Content-Length", "0")
        require(re.fullmatch("[0-9]+", length))
        return self.rfile.read(int(length))

    def handle_api(self):
        try:
            raw = self.read_body()
            if self.command == "GET" and self.path.partition("?")[0] == "/dashboard":
                page = Path(__file__).with_name("dashboard").joinpath("index.html").read_bytes()
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(page)))
                self.end_headers()
                self.wfile.write(page)
                return
            status, response = dispatch(self.server.store, self.command, self.path, self.headers, raw)
        except Error as exc:
            status, response = exc.status, encode(exc.body)
        except (OverflowError, ValueError, RecursionError):
            status, response = 422, encode(Error(422, "validation_failed").body)
        payload = response.encode()
        self.send_response(status)
        if status != 204:
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        if payload:
            self.wfile.write(payload)

    do_GET = do_POST = handle_api


class Server(ThreadingHTTPServer):
    request_queue_size = 128


if __name__ == "__main__":
    database = Store(os.environ.get("EXPOSURE_DB", "exposure.sqlite"))
    with Server(("0.0.0.0", int(os.environ.get("PORT", "8080"))), Handler) as server:
        server.store = database
        server.serve_forever()
