# Run Exposure

From the stage-1 directory, run this command in a POSIX shell with Docker.

```sh
docker build -t exposure-stage1 . && docker run -d --name exposure-stage1 -e PORT=8080 -p 8080:8080 -v exposure-stage1-data:/data exposure-stage1
```

Check readiness with `curl http://localhost:8080/health`. Initialize an empty service with `POST /_test/reset` or restore a previous `GET /_test/export` document with `POST /_test/import`. Export documents contain credentials and should be kept private.

Python and SQLite are included in the image. Runtime needs no outbound network access. The single process serializes state transitions and persists each keyed response and its input together in SQLite with synchronous WAL commits. Startup rebuilds the fleet from committed events, including the original plan choices. Use one running container per data volume.
