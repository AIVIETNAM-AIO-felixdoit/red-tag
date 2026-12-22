"""Serialize access to a durable event stream and its in-memory projection."""
import base64
import hashlib
import json
import sqlite3
import threading
import zlib
from urllib.parse import unquote

from fleet import Fleet
import validation
from validation import Error, require


def encode(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False)


def unique_fields(pairs):
    result = dict(pairs)
    require(len(result) == len(pairs))
    return result


def decode(raw):
    try:
        return json.loads(raw.decode("utf-8"), object_pairs_hook=unique_fields,
                          parse_constant=lambda _: require(False))
    except (ValueError, RecursionError):
        raise Error(422, "validation_failed") from None


def replay(fleet, path, body, status, response, pending_scans=None):
    if status in (200, 201):
        parts = path.split("/")
        action = parts[-1]
        target = unquote(parts[2]) if len(parts) == 4 else None
        if pending_scans is not None and action == "scans":
            require(status == 200 and target in fleet.deployments)
            pending_scans[target] = body
            return
        request = json.loads(body)
        if action == "scans":
            require(status == 200)
            fleet.perform(action, target, request)
            return
        validation.mutation(action, request)
        recorded = json.loads(response)
        actual, result = fleet.perform(action, target, request, recorded)
        # Normalize only this comparison copy for Stage 1 / Stage 2 historical responses,
        # leaving the original saved bytes untouched for byte-identical idempotent retries.
        if action == "releases":
            rec = recorded["release"]
            rec.setdefault("ecosystem", "plain")
            rec.setdefault("requires", [])
        elif action in ("advisories", "exploited"):
            next(iter(recorded.values())).setdefault("ecosystem", "plain")
        elif action == "changes" and pending_scans is not None:
            recorded["deployment"].update(packages=[], last_scan_day=None)
        elif action == "changes":
            for item in recorded["deployment"]["packages"]:
                item.setdefault("ecosystem", "plain")
        require(status == actual and result == recorded)
    else:
        require(status in (404, 409, 422))


class Store:
    def __init__(self, filename):
        self.lock = threading.Lock()
        self.db = sqlite3.connect(filename, check_same_thread=False)
        self.db.execute("PRAGMA journal_mode=WAL")
        self.db.execute("PRAGMA synchronous=FULL")
        self.db.execute("CREATE TABLE IF NOT EXISTS seed (body TEXT NOT NULL)")
        self.db.execute("CREATE TABLE IF NOT EXISTS meta (k TEXT PRIMARY KEY, v TEXT NOT NULL)")
        self.db.execute("""
            CREATE TABLE IF NOT EXISTS events (
                seq INTEGER PRIMARY KEY, caller TEXT NOT NULL, key TEXT NOT NULL,
                path TEXT NOT NULL, body TEXT NOT NULL, status INTEGER NOT NULL,
                response TEXT NOT NULL, UNIQUE(caller, key)
            )
        """)
        self.reload()

    def reload(self):
        self.compressor = None
        row = self.db.execute("SELECT body FROM seed").fetchone()
        if row is None:
            self.fleet = None
            return
        self.fleet = Fleet(json.loads(row[0]))
        meta_row = self.db.execute("SELECT v FROM meta WHERE k='min_as_of'").fetchone()
        min_as_of = int(meta_row[0]) if meta_row is not None else 0
        for event in self.db.execute(
                "SELECT path,body,status,response FROM events WHERE status IN (200,201) ORDER BY seq"):
            replay(self.fleet, *event)
        self.fleet.min_as_of = min_as_of
        self.compress_history()

    def replace(self, seed, fleet, events=()):
        with self.db:
            self.db.execute("DELETE FROM events")
            self.db.execute("DELETE FROM seed")
            self.db.execute("DELETE FROM meta")
            self.db.execute("INSERT INTO seed VALUES (?)", (encode(seed),))
            self.db.executemany("INSERT INTO events VALUES (NULL,?,?,?,?,?,?)", events)
            self.db.execute("INSERT INTO meta VALUES ('min_as_of', ?)", (str(fleet.min_as_of),))
        self.fleet = fleet
        self.compressor = None

    def reset(self, seed):
        validation.reset(seed)
        self.replace(seed, Fleet(seed))

    def compress_history(self):
        """Incrementally compress committed rows. SQLite remains the source of truth."""
        if self.compressor is None:
            self.compressor = zlib.compressobj(1)
            self.through = 0
            seed = self.db.execute("SELECT body FROM seed").fetchone()[0]
            self.compressed = bytearray(self.compressor.compress((seed + "\n").encode()))
        for row in self.db.execute("""
                SELECT seq,caller,key,path,body,status,response
                FROM events WHERE seq > ? ORDER BY seq""", (self.through,)):
            seq, caller, key, path, body, status, response = row
            header = encode((caller, key, path, status))
            self.compressed.extend(self.compressor.compress(f"{header}\t{body}\t{response}\n".encode()))
            self.through = seq

    def export(self):
        require(self.fleet is not None)
        self.compress_history()
        meta = {"min_as_of": self.fleet.min_as_of}
        stream = self.compressor.copy()
        data = self.compressed + stream.compress(encode(meta).encode()) + stream.flush()
        return {"format": 3, "data": base64.b64encode(data).decode(),
                "sha256": hashlib.sha256(data).hexdigest()}

    def restore(self, document):
        validation.fields(document, "format data sha256")
        validation.integer(document["format"], 1, 3)
        validation.string(document["data"])
        try:
            fmt = document["format"]
            data = base64.b64decode(document["data"], validate=True)
            require(hashlib.sha256(data).hexdigest() == document["sha256"])
            history = zlib.decompress(data)
            pending = None
            dates = None
            exported_min_as_of = 0

            if fmt == 2:
                cut = history.rindex(b"\n") + 1
                dates = decode(history[cut:])
                history = history[:cut]
                pending = {}
            elif fmt == 3:
                cut = history.rindex(b"\n") + 1
                meta = decode(history[cut:])
                validation.fields(meta, "min_as_of")
                validation.integer(meta["min_as_of"], 0)
                exported_min_as_of = meta["min_as_of"]
                history = history[:cut]

            lines = iter(history.decode("ascii").splitlines())
            seed = decode(next(lines).encode())
            validation.reset(seed)
            candidate = Fleet(seed)

            def events():
                for line in lines:
                    header, body, response = line.split("\t")
                    caller, key, path, status = json.loads(header)
                    require(caller in candidate.active and type(status) is int)
                    for value in (key, path, body, response):
                        validation.string(value)
                    require(len(key) <= 200)
                    replay(candidate, path, body, status, response, pending)
                    yield caller, key, path, body, status, response
                if pending is not None:
                    require(dates.keys() == candidate.deployments.keys())
                    for did, raw in pending.items():
                        scan = json.loads(raw)
                        validation.mutation("scans", scan)
                        candidate.day = max(candidate.day, scan["day"])
                        candidate.perform("scans", did, dict(scan, day=candidate.day), dates=dates[did])
                        candidate.deployments[did]["last_scan_day"] = scan["day"]
                        if candidate.scan_days[did]:
                            candidate.scan_days[did][-1] = scan["day"]
                    for did, ids in candidate.open_ids.items():
                        require(dates[did].keys() == ids)
                if fmt in (1, 2):
                    candidate.min_as_of = candidate.day
                    candidate.summary_by_day.clear()
                else:
                    require(exported_min_as_of <= candidate.day)
                    candidate.min_as_of = exported_min_as_of

            compressor = zlib.compressobj(1)
            compressed = bytearray(compressor.compress(history))
            self.replace(seed, candidate, events())
            self.compressor, self.compressed = compressor, compressed
            self.through = self.db.execute("SELECT coalesce(max(seq),0) FROM events").fetchone()[0]
        except (Error, ValueError, TypeError, KeyError, IndexError, AttributeError,
                StopIteration, zlib.error, sqlite3.IntegrityError, RecursionError):
            raise Error(422, "validation_failed") from None

    def mutate(self, caller, path, action, target, key, raw):
        valid_key = key is not None and 1 <= len(key) <= 200
        fingerprint = None
        try:
            if action in ("scans", "changes"):
                self.fleet.deployment(target, caller)
            elif action == "exploited":
                self.fleet.advisory(target)
            body = decode(raw)
            validation.mutation(action, body)
            require(valid_key)
            fingerprint = encode(body)
        except Error as exc:
            if valid_key:
                try:
                    fingerprint = encode(decode(raw))
                except (Error, ValueError, RecursionError):
                    fingerprint = "invalid-" + hashlib.sha256(raw).hexdigest()
                with self.db:
                    self.db.execute("INSERT OR IGNORE INTO events VALUES (NULL,?,?,?,?,?,?)",
                                    (caller, key, path, fingerprint, exc.status, encode(exc.body)))
            raise

        previous = self.db.execute(
            "SELECT path,body,status,response FROM events WHERE caller=? AND key=?",
            (caller, key)).fetchone()
        if previous:
            require(previous[:2] == (path, fingerprint), 409, "idempotency_key_reuse")
            return previous[2], previous[3]

        try:
            try:
                status, result = self.fleet.perform(action, target, body, caller=caller)
            except Error as exc:
                status, result = exc.status, exc.body
            response = encode(result)
            with self.db:
                cursor = self.db.execute("INSERT INTO events VALUES (NULL,?,?,?,?,?,?)",
                                         (caller, key, path, fingerprint, status, response))
            if cursor.lastrowid % 128 == 0:
                self.compress_history()
        except Exception:
            self.reload()
            raise
        return status, response
