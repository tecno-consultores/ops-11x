{{- /*
SPDX-License-Identifier: MIT
Copyright (C) 2026 Tecno Consultores
REQ-116: Multi-release naming, namespace, and standard Kubernetes label helpers.
*/ -}}

{{- define "ops11x-app.name" -}}
{{- default .Chart.Name .Values.nameOverride | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{- define "ops11x-app.fullname" -}}
{{- if .Values.fullnameOverride -}}
{{- .Values.fullnameOverride | trunc 63 | trimSuffix "-" -}}
{{- else -}}
{{- $name := include "ops11x-app.name" . -}}
{{- if contains $name .Release.Name -}}
{{- .Release.Name | trunc 63 | trimSuffix "-" -}}
{{- else -}}
{{- printf "%s-%s" .Release.Name $name | trunc 63 | trimSuffix "-" -}}
{{- end -}}
{{- end -}}
{{- end -}}

{{- define "ops11x-app.namespace" -}}
{{- default .Release.Namespace .Values.namespace.name -}}
{{- end -}}

{{- define "ops11x-app.serviceAccountName" -}}
{{- if .Values.serviceAccount.create -}}
{{- default (include "ops11x-app.fullname" .) .Values.serviceAccount.name | trunc 63 | trimSuffix "-" -}}
{{- else -}}
{{- default "default" .Values.serviceAccount.name | trunc 63 | trimSuffix "-" -}}
{{- end -}}
{{- end -}}

{{- define "ops11x-app.middlewareName" -}}
{{- $suffix := "-ops11x-oshp-headers" -}}
{{- $maxBase := sub 63 (len $suffix) | int -}}
{{- $base := include "ops11x-app.fullname" . | trunc $maxBase | trimSuffix "-" -}}
{{- printf "%s%s" $base $suffix -}}
{{- end -}}

{{- define "ops11x-app.networkPolicyName" -}}
{{- $suffix := "-default-deny" -}}
{{- $maxBase := sub 63 (len $suffix) | int -}}
{{- $base := include "ops11x-app.fullname" . | trunc $maxBase | trimSuffix "-" -}}
{{- printf "%s%s" $base $suffix -}}
{{- end -}}

{{- define "ops11x-app.chart" -}}
{{- printf "%s-%s" .Chart.Name .Chart.Version | replace "+" "_" | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{- define "ops11x-app.selectorLabels" -}}
app.kubernetes.io/name: {{ include "ops11x-app.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end -}}

{{- define "ops11x-app.labels" -}}
helm.sh/chart: {{ include "ops11x-app.chart" . }}
{{ include "ops11x-app.selectorLabels" . }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
{{- end -}}
