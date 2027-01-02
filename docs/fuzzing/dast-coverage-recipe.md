# DAST coverage recipe: which code does a DAST scan reach?

Documentation only. Nothing here is applied to `/opt/keyorix-dast`, and no
measurement has been taken against the DAST stack. The recipe produces the file
that `scripts/fuzz/sast-coverage-gap.sh --dast-profile` reads, so the gap list
can mark sink rows that the scanners reach over the network.

## Status of the DAST stack (2026-12-19)

The `keyorix` container of the DAST stack in CT 221 restarts in a loop:
exit status 78, because the server refuses a cleartext listener on `0.0.0.0`.
There has been no successful DAST run since 2026-12-03. Any real measurement
waits for all of: the owner's fix of that loop, the owner's explicit yes,
`GATE=ALLOW`, and the DAST window of `gate.sh`. Until then the only validated
path is the synthetic one below: a server built on a laptop, SQLite,
loopback only, a handful of requests.

## What is measured

Go 1.20+ can build a server that writes coverage counters at exit. The
counters are per statement and per binary, and they describe what the process
executed while it served requests, whoever sent them (a scanner, `curl`, a
browser). The recipe says nothing about whether a request was hostile.

## Steps

1. Build with coverage on, and name the packages whose sink rows matter:

   ```sh
   go build -cover -covermode=atomic \
     -coverpkg=github.com/keyorixhq/keyorix/... \
     -o keyorix-server-cover ./server
   ```

   `-covermode=atomic` because the server is concurrent (`set` is cheaper and
   enough when only "reached or not" is wanted). `-coverpkg` must name the packages that hold sink rows
   (`.scratch/sast-cov/sink-pkgs.txt` after a gap run lists them), otherwise
   only `./server` itself is instrumented.

2. Run it with a directory for the counters, on a mounted volume:

   ```sh
   mkdir -p cov && GOCOVERDIR="$PWD/cov" ./keyorix-server-cover
   ```

   In a container the directory is a volume the container user (1001) can
   write; counters are written only when the process exits.

3. Stop it gracefully. The counters are written on a normal return from
   `main` or an `os.Exit`; a `SIGKILL` or an OOM kill writes nothing. The
   server handles `SIGTERM` (`server/main.go`) and `server/entrypoint.sh`
   forwards `TERM` to the server process, so `docker compose stop keyorix`
   (with a grace period longer than the server's own shutdown) is enough.

4. Convert to the text format:

   ```sh
   go tool covdata textfmt -i=cov -o dast.out
   ```

   The script does this itself when `--dast-profile` is a directory.

5. Join:

   ```sh
   scripts/fuzz/sast-coverage-gap.sh --reuse --no-write-docs --dast-profile dast.out
   ```

   The output gains a `dast_reached` column. A sink the profile reached and fuzz
   replay did not run gets +20 and ranks first; if no unit test ran it either,
   its state is `reached-over-the-network`. The profile counts everything the
   process ran, including start-up code, not only code driven by a request.

## Proposed diff for `/opt/keyorix-dast` (not applied)

`server/Dockerfile` builder stage, one line changed in the `go build` call
(a coverage-only build argument keeps the default image unchanged):

```diff
-    GOOS=${TARGETOS} GOARCH=${TARGETARCH} CGO_ENABLED=0 go build -tags "grpcnotrace${BUILD_TAGS:+,${BUILD_TAGS}}" -ldflags "$*" \
+    GOOS=${TARGETOS} GOARCH=${TARGETARCH} CGO_ENABLED=0 go build ${GOFLAGS_EXTRA} -tags "grpcnotrace${BUILD_TAGS:+,${BUILD_TAGS}}" -ldflags "$*" \
     -o bin/keyorix-server ./server
```

with `ARG GOFLAGS_EXTRA=""` declared in the builder stage.

`scripts/dast/docker-compose.yml`, service `keyorix`:

```diff
   keyorix:
     build:
       context: /opt/keyorix-dast/src
       dockerfile: server/Dockerfile
+      args:
+        GOFLAGS_EXTRA: "-cover -covermode=atomic -coverpkg=github.com/keyorixhq/keyorix/..."
+    stop_grace_period: 60s
     environment:
+      GOCOVERDIR: /cover
       KEYORIX_CONFIG_PATH: /app/keyorix-dast.yaml
@@
     volumes:
       - ./keyorix-dast.yaml:/app/keyorix-dast.yaml:ro
       - keyorix_keys:/app/keys
+      - keyorix_cover:/cover
@@
 volumes:
   postgres_data:
   keyorix_keys:
+  keyorix_cover:
```

The scan scripts (`scan-nuclei.sh`, `scan-zap.sh`, `scan-zap-auth.sh`,
`scan-zap-full.sh`) need no change. A wrapper run once per window would do:
`docker compose stop keyorix`, copy `/cover` out, `docker compose up -d`,
then `go tool covdata textfmt`. The volume must be writable by uid 1001
(`chown` once, or an init step); the image's `.dockerignore` and the
read-only `web-dist` mount are unaffected.

## Cost

- The instrumented binary is slower and larger than the shipped one, and
  `atomic` mode adds contention on hot paths. It must never be the image of a
  scan whose timing or resource results matter, and it never ships.
- One extra volume that fills with counter files; each stop writes a new
  pair of files, so clear it between windows.
- The coverage image must be a separate tag from the normal DAST image so a
  scan result is never read as coming from the shipped build.
- Counters from several windows merge: `go tool covdata merge -i=a,b -o=m`.

## What the result does and does not say

- A `dast_reached` row says an HTTP request made the process run that line.
  It does not say the input was interesting, or that the line was checked by
  an oracle.
- A row not reached says only that this scan set did not get there; routes
  behind features that the DAST configuration turns off stay dark.
- Dynamic inputs (connectors, SSO, backup restore) are mostly outside what a
  scanner sends and will remain `neither`.

## Synthetic check used for this recipe

A server built with `go build -cover` on a laptop, SQLite, bound to loopback
only, with a few `curl` requests, stopped with `SIGTERM`, converted with
`go tool covdata textfmt`, and passed to the script. Its purpose is to show
that the plumbing (counters, conversion, join, the extra column, the rank
bonus) works, not to say anything about the DAST stack.
