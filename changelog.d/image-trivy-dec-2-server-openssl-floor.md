### Security

- **Server image: libcrypto3 and libssl3 floored to 3.5.10-r0.** `server/Dockerfile` (the server and server-airgap images) now installs libcrypto3 and libssl3 3.5.10-r0 or newer in its Alpine runtime stage. That stage deletes the apk database, so the nightly Trivy scan cannot see its OS packages and the floor is the only protection. `deploy/web_dockerfile_floors_test.go` now fails if a required floor in `web/Dockerfile` or `server/Dockerfile` is removed or lowered.
