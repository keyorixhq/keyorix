# kubeconform-schemas

Kubernetes JSON schemas for `scripts/ci/kubeconform.sh`, so the chart check does not download
them from raw.githubusercontent.com on every run (the scheduled CI run of 2026-12-25 failed on that
download, 9 of 17 resources).

Source: <https://github.com/yannh/kubernetes-json-schema> (Apache-2.0, generated from the
Kubernetes OpenAPI spec), directory `v1.29.0-standalone-strict`, copied unchanged on 2026-12-30 from
`master` with `curl`. The kinds are the ones `helm template deploy/helm/keyorix` renders in the three
CI invocations (`.github/workflows/ci.yml`, job `helm-chart`). The Kubernetes version is the one those
invocations pass to `-kubernetes-version`.

The SHA-256 of every file is listed once, in `scripts/ci/kubeconform_test.go`
(`TestKubeconformSchemasUnchanged`), so an edit to a vendored schema fails a test.

Adding a kind (the chart renders one that is not here: `scripts/ci/kubeconform_test.go` fails
naming it) or a Kubernetes version:

    curl -fsSL --proto '=https' --output-dir scripts/ci/kubeconform-schemas/v1.29.0-standalone-strict \
      -O https://raw.githubusercontent.com/yannh/kubernetes-json-schema/master/v1.29.0-standalone-strict/<kind>[-<group>]-<version>.json

then add its SHA-256 to the test.
