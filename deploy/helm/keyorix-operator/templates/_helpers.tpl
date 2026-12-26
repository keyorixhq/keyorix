{{/* Base name, overridable, truncated to the 63-char DNS limit. */}}
{{- define "kxop.name" -}}
{{- default .Chart.Name .Values.nameOverride | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{- define "kxop.fullname" -}}
{{- if .Values.fullnameOverride -}}
{{- .Values.fullnameOverride | trunc 63 | trimSuffix "-" -}}
{{- else -}}
{{- printf "%s-%s" .Release.Name (include "kxop.name" .) | trunc 63 | trimSuffix "-" -}}
{{- end -}}
{{- end -}}

{{- define "kxop.labels" -}}
helm.sh/chart: {{ printf "%s-%s" .Chart.Name .Chart.Version | replace "+" "_" }}
app.kubernetes.io/name: {{ include "kxop.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
{{- end -}}

{{- define "kxop.selectorLabels" -}}
app.kubernetes.io/name: {{ include "kxop.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end -}}

{{- define "kxop.serviceAccountName" -}}
{{- if .Values.serviceAccount.create -}}
{{- default (include "kxop.fullname" .) .Values.serviceAccount.name -}}
{{- else -}}
{{- default "default" .Values.serviceAccount.name -}}
{{- end -}}
{{- end -}}

{{- define "kxop.image" -}}
{{- if .Values.image.digest -}}
{{- printf "%s@%s" .Values.image.repository .Values.image.digest -}}
{{- else -}}
{{- printf "%s:%s" .Values.image.repository (default .Chart.AppVersion .Values.image.tag) -}}
{{- end -}}
{{- end -}}

{{/*
kxop.scope resolves the operator's effective namespace scope ONCE, from
rbac.clusterScoped and watchNamespaces (ADR-076) -- rbac.yaml and deployment.yaml both
`include` this and `fromYaml` the result, rather than each independently branching on
the same two values. That independent-branching shape is exactly how #1224 produced a
silent no-RBAC-binding misrender: fixing it here means there is exactly one place that
decides "cluster" vs "namespaces", not two that must be kept in sync by hand.

Returns YAML the caller parses with `fromYaml` into a dict with:
  mode:       "cluster" | "namespaces"
  namespaces: (list, only when mode == "namespaces") -- ALWAYS populated with at least
              one entry when mode is "namespaces": the explicit watchNamespaces list, or
              [.Release.Namespace] when that's empty (ADR-076's own-namespace default).
              Never empty in this mode, so consuming templates need no further
              "namespaces happens to be empty" branch of their own.
  flag:       the exact manager CLI flag to render verbatim in deployment.yaml's args
              (-all-namespaces, or -watch-namespaces=a,b,c).

The fourth, contradictory combination (rbac.clusterScoped=true AND watchNamespaces set)
is a hard `fail` naming both values -- ADR-076 rejects resolving it by precedence, since
precedence-based resolution of exactly this contradiction is what #1224 got wrong.
*/}}
{{- define "kxop.scope" -}}
{{- if and .Values.rbac.clusterScoped .Values.watchNamespaces -}}
{{- fail (printf "keyorix-operator: rbac.clusterScoped=true and watchNamespaces=%s are both set -- these are mutually exclusive (ADR-076). Set exactly one: rbac.clusterScoped=true for a cluster-wide instance, or watchNamespaces for a bounded multi-namespace instance. Leave both unset/false for the namespace-scoped default (this release's own namespace only)." (toJson .Values.watchNamespaces)) -}}
{{- else if .Values.rbac.clusterScoped -}}
mode: cluster
flag: "-all-namespaces"
{{- else -}}
{{- $namespaces := .Values.watchNamespaces | default (list .Release.Namespace) -}}
mode: namespaces
namespaces: {{ toJson $namespaces }}
flag: {{ printf "-watch-namespaces=%s" (join "," $namespaces) | quote }}
{{- end -}}
{{- end -}}

{{/*
kxop.serverNamespaceGuard refuses to bind the operator to a namespace that holds the
Keyorix server (REDTEAM D-5, FABLE-INFOSEC-OPERATOR-1 F1). The operator's Secret grant
has no resourceNames, so in that namespace its ServiceAccount could read, change and
delete the server's own Secrets: master password, database password, bootstrap token
and TLS keys.

For every namespace kxop.scope binds, `lookup` lists the Deployments and fails the render
on one the keyorix server chart made: component label `server` plus either the chart's
`helm.sh/chart` label (keyorix-<version>; nameOverride does not change it) or
`app.kubernetes.io/name: keyorix`. The Secret name cannot be the signal, because the
server chart's auth.existingSecret lets the user pick it.

Limits, stated in NOTES.txt and docs/k8s-operator.md:
  - `lookup` sees a cluster only on `helm install` / `helm upgrade` (and
    `--dry-run=server`). Under `helm template`, Argo CD and Flux it returns nothing and
    this guard passes silently.
  - A server installed after the operator, or not by the keyorix chart, is not seen.
  - rbac.clusterScoped=true is not checked: that mode includes every namespace, the
    server's too, by definition. NOTES.txt and the docs warn instead.
insecureAllowServerNamespace=true skips the check for those who accept the risk.
*/}}
{{- define "kxop.serverNamespaceGuard" -}}
{{- $scope := include "kxop.scope" . | fromYaml -}}
{{- if and (eq $scope.mode "namespaces") (not .Values.insecureAllowServerNamespace) -}}
{{- range $ns := $scope.namespaces -}}
{{- $found := lookup "apps/v1" "Deployment" $ns "" -}}
{{- range $d := (get $found "items" | default list) -}}
{{- $l := $d.metadata.labels | default dict -}}
{{- $isServer := eq (get $l "app.kubernetes.io/component" | toString) "server" -}}
{{- $byChart := regexMatch "^keyorix-v?[0-9]" (get $l "helm.sh/chart" | toString) -}}
{{- $byName := eq (get $l "app.kubernetes.io/name" | toString) "keyorix" -}}
{{- if and $isServer (or $byChart $byName) -}}
{{- fail (printf "keyorix-operator: namespace %q holds the Keyorix server (Deployment %q). An operator bound to that namespace can read, change and delete the server's Secrets (master password, database password, bootstrap token, TLS keys). Install the operator in its own namespace and keep %q out of watchNamespaces. If you accept that risk, set insecureAllowServerNamespace=true (docs/k8s-operator.md, \"Where not to install the operator\")." $ns $d.metadata.name $ns) -}}
{{- end -}}
{{- end -}}
{{- end -}}
{{- end -}}
{{- end -}}

{{/*
kxop.caBundle resolves the caBundle values (FABLE-INFOSEC-OPERATOR-1 F2) into YAML the
caller parses with `fromYaml`:
  source: "" (no bundle) | "inline" | "configMap" | "secret"
  name:   the ConfigMap or Secret that holds the bundle
  key:    the key inside it
Exactly one of caBundle.pem, caBundle.existingConfigMap and caBundle.existingSecret may
be set; more than one fails the render rather than picking one. An inline pem must hold a
PEM certificate and no private key (it ends up in a ConfigMap).
*/}}
{{- define "kxop.caBundle" -}}
{{- $c := .Values.caBundle | default dict -}}
{{- $set := list -}}
{{- if $c.pem }}{{ $set = append $set "caBundle.pem" }}{{ end -}}
{{- if $c.existingConfigMap }}{{ $set = append $set "caBundle.existingConfigMap" }}{{ end -}}
{{- if $c.existingSecret }}{{ $set = append $set "caBundle.existingSecret" }}{{ end -}}
{{- if gt (len $set) 1 -}}
{{- fail (printf "keyorix-operator: %s are all set -- set exactly one source for the CA bundle." (join ", " $set)) -}}
{{- end -}}
{{- if $c.pem -}}
{{- if not (contains "-----BEGIN CERTIFICATE-----" $c.pem) -}}
{{- fail "keyorix-operator: caBundle.pem holds no PEM certificate (expected -----BEGIN CERTIFICATE-----). Paste the CA certificate itself, not a file path." -}}
{{- end -}}
{{- if contains "PRIVATE KEY" $c.pem -}}
{{- fail "keyorix-operator: caBundle.pem contains a private key. The bundle is rendered into a ConfigMap; give only the CA certificate." -}}
{{- end -}}
source: inline
name: {{ printf "%s-ca-bundle" (include "kxop.fullname" .) | trunc 63 | trimSuffix "-" | quote }}
key: ca.crt
{{- else if $c.existingConfigMap -}}
source: configMap
name: {{ $c.existingConfigMap | quote }}
key: {{ $c.key | default "ca.crt" | quote }}
{{- else if $c.existingSecret -}}
source: secret
name: {{ $c.existingSecret | quote }}
key: {{ $c.key | default "ca.crt" | quote }}
{{- else -}}
source: ""
{{- end -}}
{{- end -}}
