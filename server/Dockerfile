# Web UI stage (#2752). Builds the dashboard so the Go stage below can embed it into
# the server binary -- `docker build -f server/Dockerfile .` alone now produces an image
# that serves the real dashboard at /, for BOTH build-tag variants.
#
# Before this stage existed, every image this Dockerfile produced -- including the
# published ghcr.io/keyorixhq/keyorix-server and its -airgap variant -- served the
# committed placeholder page ("Web UI not bundled in this build"), because the only
# thing git tracks under server/webui/dist/ is that placeholder and nothing in the
# build ran `pnpm build` first. The release TARBALLS never had this gap: `make release`
# depends on populate-webui-dist. This stage is the Docker equivalent of that
# dependency, and deliberately reproduces `make build-ui`/populate-webui-dist's own
# steps (pnpm install --frozen-lockfile, pnpm build, replace server/webui/dist with
# web/dist) rather than inventing a second way to do it.
#
# --platform=$BUILDPLATFORM: the output is static JS/CSS, identical for every target
# arch, so this never needs to run under QEMU emulation -- same reasoning as the Go
# stage below.
#
# Pinned by digest (a multi-arch manifest-list digest, so it resolves on any builder
# arch), matching every other base image in this file. pnpm comes from corepack, which
# honours web/package.json's own `packageManager` field including its integrity hash --
# so the pnpm version and its checksum are pinned by the repo, not by this file.
FROM --platform=$BUILDPLATFORM node:22-alpine@sha256:83d923b3c7447fd998cbada9d918d67f64efc7375a104f4ce681f0e8cd496400 AS webui
WORKDIR /web
# Manifests first, so a source-only change does not re-resolve dependencies.
COPY web/package.json web/pnpm-lock.yaml web/pnpm-workspace.yaml ./
# --frozen-lockfile: fail rather than silently resolve something the lockfile doesn't
# pin. --ignore-scripts: same supply-chain rationale as .github/workflows/web-ci.yml's
# own install step -- a transitive package's postinstall must not run arbitrary code in
# the image build.
RUN corepack enable && pnpm install --frozen-lockfile --ignore-scripts
COPY web/ ./
RUN pnpm build && test -d dist/assets

# Build stage. Pinned to $BUILDPLATFORM (the runner's own arch, never emulated)
# even when cross-building for a different $TARGETPLATFORM: the Go toolchain
# cross-compiles natively via GOOS/GOARCH below, which is far faster than
# running the whole build stage under QEMU emulation for the target arch.
FROM --platform=$BUILDPLATFORM golang:1.27.5-alpine@sha256:8a75a689dd0c842764e6df05ff6d8a06fd2c2824f3668352f747bef28e6b39fa AS builder
# Build-stage tooling only (not in the final image); an exact pin breaks the build when Alpine drops the revision.
# hadolint ignore=DL3018
RUN apk add --no-cache git make
WORKDIR /app
COPY go.mod go.sum ./
RUN go mod download
COPY . .
# Injected at build time so the image reports its real release version at runtime
# (e.g. /health, /system/info). Defaults keep ad-hoc `docker build` working; the
# docker-publish workflow passes the git tag + sha. Mirrors the Makefile LDFLAGS.
ARG VERSION=dev
ARG GIT_COMMIT=none
# Commit date (RFC 3339 UTC), not wall-clock time, so the image stays reproducible.
ARG BUILD_DATE=unknown
# Set by buildx to the requested target platform, independent of the builder's
# own (BUILDPLATFORM) arch above -- same CGO_ENABLED=0 cross-compile shape the
# release Makefile already uses (modernc.org/sqlite is pure Go, no cgo needed).
ARG TARGETOS
ARG TARGETARCH
# BUILD_TAGS (ADR-109 step 6, B3/S4): empty builds the FULL server (default,
# every existing caller of this Dockerfile is unaffected); the docker-publish
# workflow's air-gapped job passes "noaws,noazure,nogcp" for the AIR-GAPPED
# image variant (<ver>-airgap) -- Vault and Kubernetes stay in that profile
# per ADR-109's open-questions decision. Never "lean" -- that older, narrower
# tag is a separate, smaller exclusion (rotation/awsiam + evidencesink/
# objectstore only) this image has never built with.
# grpcnotrace is always added in front of BUILD_TAGS (Makefile SERVER_TAGS): gRPC
# then leaves out golang.org/x/net/trace, which keeps the linker from dropping
# unused methods; the image works without it but is several MB larger.
ARG BUILD_TAGS=
# Replace the committed placeholder dist/ with the real build before compiling, exactly
# as populate-webui-dist does (rm -rf, then copy web/dist over it) -- server/webui/
# embed.go's `//go:embed all:dist` picks up whatever is there at compile time, so this
# must happen before `go build` and after `COPY . .` (which brings the placeholder in).
# Both BUILD_TAGS variants go through this line: the air-gapped image gets the same real
# dashboard, which is what ADR-109's "one file" air-gap profile claims and what the
# published -airgap image did not deliver.
RUN rm -rf server/webui/dist
COPY --from=webui /web/dist/ ./server/webui/dist/
# The release trust anchors (#4889, ADR-062): this build never goes through `make`, so it
# reads deploy/trust/update.pub and license.pub itself, with the same script as the
# Makefile, and embeds them as pkg/trust.updateKeysB64 / licenseKeysB64. Without them the
# published image trusts no key and refuses every update bundle and license token.
# Only a release tag (VERSION v<digit>..., what docker-publish passes for a v* tag) reads
# the files: it runs the `make release` gate first and FAILS the build when either file is
# missing, empty or malformed or has a line `spec --release` would drop, then embeds the keys. Any other VERSION (the nightly image,
# VERSION=main; a local build) embeds NO key, whatever the files hold: it is a dev build
# that refuses every bundle and license, so a nightly image never carries the anchors.
# deploy/dockerfile_trust_keys_test.go runs this step with a stub `go` for both cases.
RUN upd= && lic= && \
    case "${VERSION}" in \
        v[0-9]*) upd="$(sh scripts/release/trust-keys.sh spec --release deploy/trust/update.pub)" && \
            lic="$(sh scripts/release/trust-keys.sh spec --release deploy/trust/license.pub)" && \
            sh scripts/release/trust-keys.sh check "$upd" deploy/trust/update.pub "$lic" deploy/trust/license.pub ;; \
    esac && \
    set -- \
    "-s -w" \
    "-X github.com/keyorixhq/keyorix/internal/cli.version=${VERSION}" \
    "-X github.com/keyorixhq/keyorix/internal/version.Version=${VERSION}" \
    "-X github.com/keyorixhq/keyorix/internal/version.Commit=${GIT_COMMIT}" \
    "-X github.com/keyorixhq/keyorix/internal/version.BuildDate=${BUILD_DATE}" \
    "-X github.com/keyorixhq/keyorix/pkg/trust.updateKeysB64=$upd" \
    "-X github.com/keyorixhq/keyorix/pkg/trust.licenseKeysB64=$lic" && \
    GOOS=${TARGETOS} GOARCH=${TARGETARCH} CGO_ENABLED=0 go build -tags "grpcnotrace${BUILD_TAGS:+,${BUILD_TAGS}}" -ldflags "$*" \
    -o bin/keyorix-server ./server
# The same out-of-band fingerprint check as `make release` (TRUST-FP-RELEASE-1), on the binary just
# built: the key lists embedded in bin/keyorix-server are read back and compared with the reference
# file, so an image cannot carry a key the key ceremony did not record. Only a release tag (VERSION
# v<digit>...) is checked, as above; any other VERSION embeds no key. The reference is passed as the
# build secret `trust_fingerprints` (`docker build --secret id=trust_fingerprints,src=<file>`), never
# a file in the repository. Without it the step prints an UNVERIFIED banner and goes on, unless the
# build arg TRUST_FINGERPRINTS_REQUIRED=1 is set, which fails the build (same switch as make release).
# Local proof, no Docker: `scripts/release/trust-fingerprints.sh check-binary BINARY REF`.
ARG TRUST_FINGERPRINTS_REQUIRED=
RUN --mount=type=secret,id=trust_fingerprints,required=false \
    case "${VERSION}" in \
        v[0-9]*) ref= && \
            if [ -f /run/secrets/trust_fingerprints ]; then ref=/run/secrets/trust_fingerprints; fi && \
            sh scripts/release/trust-fingerprints.sh check-binary bin/keyorix-server "$ref" ;; \
    esac

# Runtime stage
#
# NOTE on distroless (backlog #242): entrypoint.sh needs a real shell plus `wget`,
# `mktemp`, `trap`, and `seq` for its first-boot admin-bootstrap logic (waiting for
# /health, then POSTing the initial admin via wget --post-file). distroless/static
# and distroless/base have no shell or busybox utilities at all, so a direct swap
# would break that bootstrap flow. Moving the bootstrap into the Go binary itself
# (invoked via a flag) would remove the need for the shell script entirely and let
# this image go fully distroless, but that's a larger refactor than this hardening
# round should attempt — tracked as a follow-up. In the meantime we keep Alpine but
# strip the `apk` package manager (binary + package db) once the packages we need
# are installed, so RCE inside this container can no longer `apk add` extra tooling.
#
# libcrypto3/libssl3 (busybox wget, used by the HEALTHCHECK and entrypoint.sh,
# links them) are floored to the fixed OpenSSL, the same floor as web/Dockerfile.
# The apk database is deleted below, so the nightly trivy gate cannot see OS
# packages in this image: this floor is the only protection, and
# deploy/web_dockerfile_floors_test.go keeps it in place (the floors must stay
# single-quoted, `pkg>=ver-rN`, sorted, on this one line):
#   libcrypto3 >= 3.5.10-r0  CVE-2026-107494/124709 (HIGH)
#   libssl3    >= 3.5.10-r0  CVE-2026-107494/124709 (HIGH)
# Drop a floor once a refreshed base digest ships the fixed version.
FROM alpine:3.25@sha256:deacde40308b959536d03736c06b3d40e090189155a25fe244ec5c606cf9dc2e
# The security-relevant packages carry floors (see above); ca-certificates and tzdata follow the pinned
# base digest, and an exact pin breaks the build when Alpine drops the revision.
# hadolint ignore=DL3018
RUN apk add --no-cache --upgrade 'libcrypto3>=3.5.10-r0' 'libssl3>=3.5.10-r0' ca-certificates tzdata && \
    rm -rf /sbin/apk /etc/apk /lib/apk /usr/share/apk /var/cache/apk && \
    addgroup -g 1001 keyorix && \
    adduser -D -s /bin/sh -u 1001 -G keyorix keyorix
WORKDIR /app
COPY --from=builder /app/bin/keyorix-server .
COPY --from=builder /app/server/entrypoint.sh .
# tls/ (0700: generated certificate, key and metrics token) and tls-public/
# (0755: the certificate copy a proxy container reads) exist in the image so a
# named volume mounted there starts with this ownership and mode
# (docker-compose.yml, SECURE-DEFAULT-1).
RUN chmod +x entrypoint.sh && \
    mkdir -p data keys tls tls-public && chown -R keyorix:keyorix /app && \
    chmod 0700 data keys tls && chmod 755 tls-public
USER 1001:1001
EXPOSE 8080
# KEYORIX_LOCAL_URL / KEYORIX_LOCAL_CA_FILE: see entrypoint.sh (https + the
# server's own certificate when TLS is on; plain http://localhost by default).
HEALTHCHECK --interval=30s --timeout=3s --start-period=10s --retries=3 \
    CMD ["sh", "-c", "if [ -n \"$KEYORIX_LOCAL_CA_FILE\" ]; then SSL_CERT_FILE=\"$KEYORIX_LOCAL_CA_FILE\"; export SSL_CERT_FILE; fi; wget --no-verbose --tries=1 --spider \"${KEYORIX_LOCAL_URL:-http://localhost:8080}/health\" || exit 1"]
# ENTRYPOINT (not CMD) so `docker compose run --rm backend ./keyorix-server
# admin ...` also gets entrypoint.sh's config preparation; with arguments it
# runs them instead of the server. Absolute, not "./entrypoint.sh": a relative
# ENTRYPOINT resolves against the working directory, so `docker run -w
# /app/data ...` (docs/demo/GOLDEN-PATH.md section 7) failed before the command
# started (#3145). Guarded by scripts/demo/golden-path-s7.sh.
ENTRYPOINT ["/app/entrypoint.sh"]
