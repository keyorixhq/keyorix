{{/*
audit.anchorPublication (ADR-127 Amendment 1, A1.3): the directory the server publishes
audit anchors into, audit.anchor_publication.dir. A1.3 row 3 says an emptyDir or pod-local
path is "nothing durable" and row 1 says the directory must sit on another volume than the
database, so this chart refuses both. Every template that reads the block includes
keyorix.anchor.validate first. Needs keyorix.valuesDefaults to have run (it fills the block
for a --reuse-values upgrade from a release without it).
*/}}

{{- define "keyorix.anchor.enabled" -}}
{{- if .Values.audit.anchorPublication.enabled -}}true{{- end -}}
{{- end -}}

{{/* The claim the server mounts: an existing one, else the chart's own. */}}
{{- define "keyorix.anchor.claimName" -}}
{{- default (printf "%s-anchors" (include "keyorix.server.fullname" .)) .Values.audit.anchorPublication.existingClaim -}}
{{- end -}}

{{/* Renders nothing; fails the render for a shape A1.3 calls undetected or non-durable. */}}
{{- define "keyorix.anchor.validate" -}}
{{- $a := .Values.audit.anchorPublication -}}
{{- if $a.enabled -}}
{{- $mp := toString $a.mountPath -}}
{{- if not (regexMatch "^/[A-Za-z0-9._/-]*$" $mp) -}}
{{- fail (printf "audit.anchorPublication.mountPath: %q must be an absolute path (letters, digits, . _ - /)" $mp) -}}
{{- end -}}
{{- range $seg := splitList "/" (trimPrefix "/" $mp) -}}
{{- if or (eq $seg "") (eq $seg ".") (eq $seg "..") -}}
{{- fail (printf "audit.anchorPublication.mountPath: %q must be a clean absolute path: no \".\" or \"..\" segment and no empty segment (no \"//\", no trailing \"/\"), such as /app/anchors" $mp) -}}
{{- end -}}
{{- end -}}
{{- $p := trimSuffix "/" $mp -}}
{{- range $r := list "/app/keys" "/app/run" "/app/db-ca" "/app/keyorix.yaml" "/run/secrets/keyorix" "/tmp" -}}
{{- if or (hasPrefix (print $r "/") (print $p "/")) (hasPrefix (print $p "/") (print $r "/")) -}}
{{- fail (printf "audit.anchorPublication.mountPath: %q overlaps %s, which the server pod already mounts; use a separate directory such as /app/anchors" $mp $r) -}}
{{- end -}}
{{- end -}}
{{- if not (has (toString $a.accessMode) (list "ReadWriteOnce" "ReadWriteOncePod" "ReadWriteMany")) -}}
{{- fail (printf "audit.anchorPublication.accessMode: %q must be ReadWriteOnce, ReadWriteOncePod or ReadWriteMany (the server writes the anchors)" (toString $a.accessMode)) -}}
{{- end -}}
{{- if and (not $a.existingClaim) (not $a.size) -}}
{{- fail "audit.anchorPublication is enabled with neither existingClaim nor size: the directory would be pod-local and vanish at the next pod restart (ADR-127 A1.3, 'Kubernetes with emptyDir or a pod-local path': total loss). Set existingClaim, or size (and storageClass) for a dedicated PVC." -}}
{{- end -}}
{{- if $a.existingClaim -}}
{{- if and .Values.postgresql.enabled (eq $a.existingClaim (include "keyorix.postgresql.fullname" .)) -}}
{{- fail (printf "audit.anchorPublication.existingClaim: %q is the bundled database's own volume. The anchors must be on another volume than the database, or a restore or snapshot of the database takes them back in time with it (ADR-127 A1.3, row 3). Use a different claim, or leave existingClaim empty for a dedicated PVC." $a.existingClaim) -}}
{{- end -}}
{{- if eq $a.existingClaim (printf "%s-keys" (include "keyorix.server.fullname" .)) -}}
{{- fail (printf "audit.anchorPublication.existingClaim: %q is the encryption-keys volume; keep the anchors on their own volume (ADR-127 A1.3, row 3). Use a different claim, or leave existingClaim empty for a dedicated PVC." $a.existingClaim) -}}
{{- end -}}
{{- end -}}
{{- if and (gt (int (include "keyorix.server.replicas" .)) 1) (not $a.existingClaim) (ne (toString $a.accessMode) "ReadWriteMany") -}}
{{- fail "audit.anchorPublication: server.replicas > 1 shares one dedicated claim between all replicas, which needs accessMode ReadWriteMany (ADR-127 A1.3, one shared directory); set audit.anchorPublication.accessMode=ReadWriteMany or name a shared existingClaim." -}}
{{- end -}}
{{- end -}}
{{- end -}}
