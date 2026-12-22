"""Serialize access to a durable event stream and its in-memory projection."""
import base64
import hashlib
import json
import sqlite3
import threading
import zlib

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


def replay(fleet, path, body, status, response):
    if status in (200, 201):
        parts = path.split("/")
        action = parts[-1]
        target = parts[2] if len(parts) == 4 else None
        request = json.loads(body)
        # Successful scans can only reference validated releases. Rechecking every
        # version string here dominates replay of long inventory histories.
        if action != "scans":
            validation.mutation(action, request)
        recorded = json.loads(response)
        actual, result = fleet.perform(action, target, request, recorded)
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
        self.db.execute("""
            CREATE TABLE IF NOT EXISTS events (
                seq INTEGER PRIMARY KEY, caller TEXT NOT NULL, key TEXT NOT NULL,
                path TEXT NOT NULL, body TEXT NOT NULL, status INTEGER NOT NULL,
                response TEXT NOT NULL, UNIQUE(caller, key)
            )
        """)
        self.reload()

    def reload(self):
        row = self.db.execute("SELECT body FROM seed").fetchone()
        if row is None:
            self.fleet = None
            return
        self.fleet = Fleet(json.loads(row[0]))
        for event in self.db.execute(
                "SELECT path,body,status,response FROM events WHERE status IN (200,201) ORDER BY seq"):
            replay(self.fleet, *event)

    def replace(self, seed, fleet, events=()):
        with self.db:
            self.db.execute("DELETE FROM events")
            self.db.execute("DELETE FROM seed")
            self.db.execute("INSERT INTO seed VALUES (?)", (encode(seed),))
            self.db.executemany("INSERT INTO events VALUES (NULL,?,?,?,?,?,?)", events)
        self.fleet = fleet

    def reset(self, seed):
        validation.reset(seed)
        self.replace(seed, Fleet(seed))

    def export(self):
        require(self.fleet is not None)
        compressor = zlib.compressobj(1)
        data = bytearray()
        seed = self.db.execute("SELECT body FROM seed").fetchone()[0]
        data.extend(compressor.compress((seed + "\n").encode()))
        for row in self.db.execute(
                "SELECT caller,key,path,body,status,response FROM events ORDER BY seq"):
            # Both JSON payloads are already encoded without literal tabs/newlines.
            caller, key, path, body, status, response = row
            header = encode((caller, key, path, status))
            data.extend(compressor.compress(f"{header}\t{body}\t{response}\n".encode()))
        data.extend(compressor.flush())
        return {"format": 1, "data": base64.b64encode(data).decode(),
                "sha256": hashlib.sha256(data).hexdigest()}

    def restore(self, document):
        validation.fields(document, "format data sha256")
        validation.integer(document["format"], 1, 1)
        validation.string(document["data"])
        try:
            data = base64.b64decode(document["data"], validate=True)
            require(hashlib.sha256(data).hexdigest() == document["sha256"])
            lines = iter(zlib.decompress(data).decode("ascii").splitlines())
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
                    replay(candidate, path, body, status, response)
                    yield caller, key, path, body, status, response

            # Any validation or uniqueness error rolls back the whole replacement.
            self.replace(seed, candidate, events())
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
                # Even a path/body refusal reserves a usable key. Earlier keys win.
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

        # The lock hides the provisional projection until SQLite has committed.
        try:
            try:
                status, result = self.fleet.perform(action, target, body)
            except Error as exc:
                status, result = exc.status, exc.body
            response = encode(result)
            with self.db:
                self.db.execute("INSERT INTO events VALUES (NULL,?,?,?,?,?,?)",
                                (caller, key, path, fingerprint, status, response))
        except Exception:
            self.reload()
            raise
        return status, response
