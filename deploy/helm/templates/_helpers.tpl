{{- define "cilium-knock-controller.fullname" -}}
{{- if contains "." .Release.Name -}}
{{- fail "release name must not contain dots because it forms part of the Service name. Use hyphens instead." -}}
{{- end -}}
{{- $base := default .Chart.Name .Values.nameOverride -}}
{{- if not (regexMatch "^[a-z]([-a-z0-9]{0,61}[a-z0-9])?$" $base) -}}
{{- fail "nameOverride must be a valid Service name of at most 63 characters" -}}
{{- end -}}
{{- if eq .Release.Name $base -}}
{{ $base }}
{{- else -}}
{{- $name := printf "%s-%s" $base .Release.Name -}}
{{- if gt (len $name) 63 -}}
{{ printf "%s-%s" ($name | trunc 54 | trimSuffix "-") ($name | sha256sum | trunc 8) }}
{{- else -}}
{{ $name }}
{{- end -}}
{{- end -}}
{{- end -}}

{{- define "cilium-knock-controller.selectorLabels" -}}
app.kubernetes.io/name: {{ default .Chart.Name .Values.nameOverride | quote }}
app.kubernetes.io/instance: {{ .Release.Name | quote }}
{{- end -}}

{{- define "cilium-knock-controller.labels" -}}
{{ include "cilium-knock-controller.selectorLabels" . }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
app.kubernetes.io/managed-by: {{ .Release.Service | quote }}
helm.sh/chart: {{ printf "%s-%s" .Chart.Name .Chart.Version | replace "+" "_" | quote }}
{{- end -}}

{{- define "cilium-knock-controller.image" -}}
{{- $repo := required "image.repository is required" .Values.image.repository -}}
{{- if contains "@" $repo -}}
{{- if not (regexMatch "^[^@ ]+@sha256:[a-f0-9]{64}$" $repo) -}}
{{- fail "use repository@sha256:<64 lowercase hex digits>" -}}
{{- end -}}
{{ $repo }}
{{- else -}}
{{ printf "%s:%s" $repo (default .Chart.AppVersion .Values.image.tag | toString) }}
{{- end -}}
{{- end -}}
