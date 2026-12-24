{{- define "locksmith.name" -}}
{{- default .Chart.Name .Values.nameOverride | trunc 63 | trimSuffix "-" }}
{{- end }}

{{- define "locksmith.fullname" -}}
{{- if .Values.fullnameOverride }}
{{- .Values.fullnameOverride | trunc 63 | trimSuffix "-" }}
{{- else }}
{{- $name := default .Chart.Name .Values.nameOverride }}
{{- if contains $name .Release.Name }}
{{- .Release.Name | trunc 63 | trimSuffix "-" }}
{{- else }}
{{- printf "%s-%s" .Release.Name $name | trunc 63 | trimSuffix "-" }}
{{- end }}
{{- end }}
{{- end }}

{{- define "locksmith.labels" -}}
helm.sh/chart: {{ printf "%s-%s" .Chart.Name .Chart.Version | replace "+" "_" }}
app.kubernetes.io/name: {{ include "locksmith.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
app.kubernetes.io/version: {{ default .Chart.AppVersion .Values.image.tag | quote }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
{{- end }}

{{/* Selector labels of one component: (dict "ctx" $ "component" "server") */}}
{{- define "locksmith.selectorLabels" -}}
app.kubernetes.io/name: {{ include "locksmith.name" .ctx }}
app.kubernetes.io/instance: {{ .ctx.Release.Name }}
app.kubernetes.io/component: {{ .component }}
{{- end }}

{{- define "locksmith.image" -}}
{{- printf "%s:%s" .Values.image.repository (default .Chart.AppVersion .Values.image.tag) }}
{{- end }}

{{- define "locksmith.keycloakImage" -}}
{{- printf "%s:%s" .Values.keycloakImage.repository (default (default .Chart.AppVersion .Values.image.tag) .Values.keycloakImage.tag) }}
{{- end }}

{{- define "locksmith.dbHost" -}}
{{- if .Values.postgresql.bundled }}
{{- printf "%s-postgres" (include "locksmith.fullname" .) }}
{{- else }}
{{- required "postgresql.external.host is required when postgresql.bundled is false" .Values.postgresql.external.host }}
{{- end }}
{{- end }}

{{/* "?sslmode=<mode>" for an external Postgres with postgresql.external.sslMode set, else nothing. */}}
{{- define "locksmith.dbQuery" -}}
{{- if and (not .Values.postgresql.bundled) .Values.postgresql.external.sslMode }}?sslmode={{ .Values.postgresql.external.sslMode }}{{ end }}
{{- end }}

{{- define "locksmith.dbPort" -}}
{{- if .Values.postgresql.bundled }}5432{{ else }}{{ .Values.postgresql.external.port }}{{ end }}
{{- end }}

{{/* The Secret holding the database password, and its key. */}}
{{- define "locksmith.dbSecretName" -}}
{{- if .Values.postgresql.auth.existingSecret }}
{{- .Values.postgresql.auth.existingSecret }}
{{- else }}
{{- printf "%s-db" (include "locksmith.fullname" .) }}
{{- end }}
{{- end }}

{{- define "locksmith.dbSecretKey" -}}
{{- if .Values.postgresql.auth.existingSecret }}{{ .Values.postgresql.auth.existingSecretKey }}{{ else }}password{{ end }}
{{- end }}

{{/* The database password as an env var, for $(LOCKSMITH_DB_PASSWORD) in the URLs that follow it. */}}
{{- define "locksmith.dbPasswordEnv" -}}
- name: LOCKSMITH_DB_PASSWORD
  valueFrom:
    secretKeyRef:
      name: {{ include "locksmith.dbSecretName" . }}
      key: {{ include "locksmith.dbSecretKey" . }}
{{- end }}

{{/* Log and telemetry settings, the same for the API and the gateway (values `logs` and `otlp`). */}}
{{- define "locksmith.logEnv" -}}
{{- $logs := .Values.logs | default dict }}
{{- $otlp := .Values.otlp | default dict }}
{{- with $logs.level }}
- name: LOCKSMITH_LOG
  value: {{ . | quote }}
{{- end }}
{{- with $logs.format }}
- name: LOCKSMITH_LOG_FORMAT
  value: {{ . | quote }}
{{- end }}
{{- with $logs.dir }}
- name: LOCKSMITH_LOG_DIR
  value: {{ . | quote }}
{{- end }}
{{- if ne (toString $logs.ringSize) "" }}
- name: LOCKSMITH_LOG_RING_SIZE
  value: {{ toString $logs.ringSize | quote }}
{{- end }}
{{- if $logs.personalData }}
- name: LOCKSMITH_LOG_PERSONAL_DATA
  value: "1"
{{- end }}
{{- with $logs.redactFields }}
- name: LOCKSMITH_LOG_REDACT_FIELDS
  value: {{ . | quote }}
{{- end }}
{{- with $otlp.endpoint }}
- name: OTEL_EXPORTER_OTLP_ENDPOINT
  value: {{ . | quote }}
{{- end }}
{{- with $otlp.level }}
- name: LOCKSMITH_LOG_OTLP
  value: {{ . | quote }}
{{- end }}
{{- with $otlp.headersSecret }}
- name: OTEL_EXPORTER_OTLP_HEADERS
  valueFrom:
    secretKeyRef:
      name: {{ . }}
      key: {{ $otlp.headersSecretKey | default "headers" }}
{{- end }}
{{- end }}

{{/*
A pod's annotations: podAnnotations, and a checksum of the Secret values the pod reads as environment variables, so an
upgrade that changes only one of them still replaces the pod (Kubernetes never restarts one for a changed Secret).
(dict "ctx" $ "env" <the pod's extra EnvVars> "server" true for the server's pod, which also reads smtp and otlp)

Anyone who may read pods sees the checksum, so it is salted with the release's own random Secret: a password can't be
guessed from it. Without that Secret (the first install, or `helm template`, which can't see the cluster) there is no
checksum; the first upgrade adds it.
*/}}
{{- define "locksmith.podAnnotations" -}}
{{- $ctx := .ctx }}
{{- $ns := $ctx.Release.Namespace }}
{{- $annotations := dict }}
{{- $issuer := lookup "v1" "Secret" $ns (printf "%s-issuer-admin" (include "locksmith.fullname" $ctx)) }}
{{- if $issuer }}
{{- $parts := list (index $issuer.data "client-secret") }}
{{- $refs := list }}
{{- $auth := $ctx.Values.postgresql.auth }}
{{- if $auth.existingSecret }}
{{- $refs = append $refs (dict "name" $auth.existingSecret "key" $auth.existingSecretKey) }}
{{- else }}
{{- $parts = append $parts (toString $auth.password | b64enc) }}
{{- end }}
{{- if .server }}
{{- $smtp := $ctx.Values.smtp }}
{{- if and $smtp.host $smtp.existingSecret }}
{{- $refs = append $refs (dict "name" $smtp.existingSecret "key" $smtp.existingSecretKey) }}
{{- end }}
{{- $otlp := $ctx.Values.otlp | default dict }}
{{- if $otlp.headersSecret }}
{{- $refs = append $refs (dict "name" $otlp.headersSecret "key" ($otlp.headersSecretKey | default "headers")) }}
{{- end }}
{{- end }}
{{- range .env }}
{{- with ((.valueFrom | default dict).secretKeyRef) }}
{{- $refs = append $refs (dict "name" .name "key" .key) }}
{{- end }}
{{- end }}
{{- range $refs }}
{{- $data := (lookup "v1" "Secret" $ns .name).data | default dict }}
{{- $parts = append $parts (printf "%s/%s=%s" .name .key (get $data .key)) }}
{{- end }}
{{- $_ := set $annotations "checksum/secrets" (join "\n" $parts | sha256sum) }}
{{- end }}
{{- $annotations = merge $annotations ($ctx.Values.podAnnotations | default dict) }}
{{- if $annotations }}
{{- toYaml $annotations }}
{{- end }}
{{- end }}
