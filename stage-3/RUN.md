# Run Exposure

From the stage-3 directory, run this command in a POSIX shell with Docker.

```sh
docker build -t exposure-stage3 . && docker run -d --name exposure-stage3 -e PORT=8080 -p 8080:8080 -v exposure-stage3-data:/data exposure-stage3
```

Check readiness with `curl http://localhost:8080/health`. Initialize an empty service with `POST /_test/reset` or restore a previous `GET /_test/export` document with `POST /_test/import`. Stage 1 and Stage 2 exports import with empty release requirements (`requires: []`), retain their saved retry responses byte-for-byte, and enforce `as_of >= imported_day`.

Open [the operations dashboard](http://localhost:8080/dashboard) and enter the ops token to view fleet risk and filter open exposures. Export documents contain credentials and should be kept private.

Python and SQLite are included in the image. Runtime needs no outbound network access. The single process serializes state transitions and persists each keyed response and its input together in SQLite with synchronous WAL commits. Startup rebuilds the fleet and end-of-day history from committed events, including the original plan choices. Use one running container per data volume.
