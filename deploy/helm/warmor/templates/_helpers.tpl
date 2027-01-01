{{/*
Expand the name of the chart.
*/}}
{{- define "warmor.name" -}}
{{- default .Chart.Name .Values.nameOverride | trunc 63 | trimSuffix "-" }}
{{- end }}

{{/*
Create a default fully qualified app name.
*/}}
{{- define "warmor.fullname" -}}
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

{{/*
Create chart name and version as used by the chart label.
*/}}
{{- define "warmor.chart" -}}
{{- printf "%s-%s" .Chart.Name .Chart.Version | replace "+" "_" | trunc 63 | trimSuffix "-" }}
{{- end }}

{{/*
Common labels
*/}}
{{- define "warmor.labels" -}}
helm.sh/chart: {{ include "warmor.chart" . }}
{{ include "warmor.selectorLabels" . }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
{{- end }}

{{/*
Selector labels
*/}}
{{- define "warmor.selectorLabels" -}}
app.kubernetes.io/name: {{ include "warmor.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end }}

{{/*
Create the name of the service account to use
*/}}
{{- define "warmor.serviceAccountName" -}}
{{- if .Values.serviceAccount.create }}
{{- default (include "warmor.fullname" .) .Values.serviceAccount.name }}
{{- else }}
{{- default "default" .Values.serviceAccount.name }}
{{- end }}
{{- end }}

{{/*
Create the name of the priority class to use
*/}}
{{- define "warmor.priorityClassName" -}}
{{- if .Values.priorityClass.name }}
{{- .Values.priorityClass.name }}
{{- else }}
{{- include "warmor.fullname" . }}
{{- end }}
{{- end }}

{{- define "warmor.image" -}}
{{- if .image.digest -}}
{{- printf "%s@%s" .image.repository .image.digest -}}
{{- else -}}
{{- printf "%s:%s" .image.repository (.image.tag | default .version) -}}
{{- end -}}
{{- end -}}

{{/*
Append a resource suffix while keeping the complete DNS label within 63
characters. Truncation happens on the base name, never on the suffix, so
suffixed resources remain distinguishable for long release names.
*/}}
{{- define "warmor.fullnameWithSuffix" -}}
{{- $suffix := default "" .suffix -}}
{{- $max := int (sub 63 (len $suffix)) -}}
{{- $base := .root | trunc $max | trimSuffix "-" -}}
{{- printf "%s%s" $base $suffix -}}
{{- end -}}

{{- define "warmor.metricsServiceName" -}}
{{- include "warmor.fullnameWithSuffix" (dict "root" (include "warmor.fullname" .) "suffix" "-metrics") -}}
{{- end -}}

{{- define "warmor.controllerName" -}}
{{- include "warmor.fullnameWithSuffix" (dict "root" (include "warmor.fullname" .) "suffix" "-controller") -}}
{{- end -}}

{{- define "warmor.serverName" -}}
{{- include "warmor.fullnameWithSuffix" (dict "root" (include "warmor.fullname" .) "suffix" "-server") -}}
{{- end -}}

{{- define "warmor.serverStateName" -}}
{{- include "warmor.fullnameWithSuffix" (dict "root" (include "warmor.fullname" .) "suffix" "-server-state") -}}
{{- end -}}

{{- define "warmor.webhookName" -}}
{{- include "warmor.fullnameWithSuffix" (dict "root" (include "warmor.fullname" .) "suffix" "-webhook") -}}
{{- end -}}

{{- define "warmor.webhookTLSSecretName" -}}
{{- include "warmor.fullnameWithSuffix" (dict "root" (include "warmor.fullname" .) "suffix" "-webhook-tls") -}}
{{- end -}}

{{- define "warmor.webhookConfigName" -}}
{{- include "warmor.fullnameWithSuffix" (dict "root" (include "warmor.fullname" .) "suffix" "-warmorpolicy") -}}
{{- end -}}

{{- define "warmor.nodeReceiptsName" -}}
{{- include "warmor.fullnameWithSuffix" (dict "root" (include "warmor.fullname" .) "suffix" "-node-receipts") -}}
{{- end -}}

{{- define "warmor.receiptsServiceName" -}}
{{- include "warmor.fullnameWithSuffix" (dict "root" (include "warmor.fullname" .) "suffix" "-controller-receipts") -}}
{{- end -}}

{{- define "warmor.grafanaDashboardName" -}}
{{- include "warmor.fullnameWithSuffix" (dict "root" (include "warmor.fullname" .) "suffix" "-grafana-dashboard") -}}
{{- end -}}

{{- define "warmor.effectivePolicyName" -}}
{{- if .Values.controller.signedPublication.enabled -}}
{{- include "warmor.fullnameWithSuffix" (dict "root" (include "warmor.fullname" .) "suffix" "-signed-policy") -}}
{{- else -}}
{{- include "warmor.fullnameWithSuffix" (dict "root" (include "warmor.fullname" .) "suffix" "-effective-policy") -}}
{{- end -}}
{{- end -}}

{{- define "warmor.validate" -}}
{{- if hasKey .Values.policy "yaml" -}}
{{- fail "policy.yaml is ignored by this chart: compile a binary and use policy.existingConfigMap (or make deploy-audit DRY_RUN=true)" -}}
{{- end -}}
{{- if .Values.webhook.enabled -}}
{{- if not .Values.controller.enabled -}}
{{- fail "webhook.enabled requires controller.enabled (the controller serves the admission handler)" -}}
{{- end -}}
{{- if not (or .Values.webhook.certManager.enabled .Values.webhook.existingSecret) -}}
{{- fail "webhook.enabled requires webhook.certManager.enabled or webhook.existingSecret (tls.crt/tls.key)" -}}
{{- end -}}
{{- if and (not .Values.webhook.certManager.enabled) (empty .Values.webhook.caBundle) -}}
{{- fail "webhook.enabled requires webhook.caBundle (base64 PEM CA) when cert-manager is disabled" -}}
{{- end -}}
{{- if and .Values.webhook.certManager.enabled (empty .Values.webhook.certManager.issuerRef) -}}
{{- fail "webhook.certManager.enabled requires webhook.certManager.issuerRef" -}}
{{- end -}}
{{- if and .Values.webhook.certManager.enabled .Values.webhook.existingSecret -}}
{{- fail "webhook.certManager.enabled and webhook.existingSecret are mutually exclusive: cert-manager writes its own Secret" -}}
{{- end -}}
{{- if eq (int .Values.webhook.port) 9091 -}}
{{- fail "webhook.port conflicts with the controller probes/metrics listener on 9091; choose another webhook.port" -}}
{{- end -}}
{{- if and .Values.controller.nodeReceipts.enabled (eq (int .Values.webhook.port) 9443) -}}
{{- fail "webhook.port conflicts with the node receipts listener on 9443; choose another webhook.port" -}}
{{- end -}}
{{- end -}}
{{- if and .Values.daemon.auditMode (or .Values.daemon.lsmEnforce .Values.daemon.defaultDeny) -}}
{{- fail "auditMode cannot be combined with lsmEnforce/defaultDeny; select one posture" -}}
{{- end -}}
{{- if and (not .Values.daemon.auditMode) (not .Values.daemon.confirmNodeWidePolicy) -}}
{{- fail "enforcement requires daemon.confirmNodeWidePolicy=true; auto scope includes Warmor/system pods, not selectors" -}}
{{- end -}}
{{- if and .Values.daemon.lsmEnforce (not .Values.daemon.requireLSM) -}}
{{- fail "lsmEnforce requires requireLSM=true to prevent silent degradation" -}}
{{- end -}}
{{- if and .Values.daemon.defaultDeny (not .Values.daemon.lsmEnforce) -}}
{{- fail "defaultDeny requires lsmEnforce=true" -}}
{{- end -}}
{{- if and .Values.controller.enabled .Values.policy.existingConfigMap -}}
{{- fail "controller.enabled and policy.existingConfigMap are mutually exclusive" -}}
{{- end -}}
{{- if .Values.server.enabled -}}
{{- if .Values.controller.enabled -}}
{{- fail "server.enabled and controller.enabled are mutually exclusive: the daemon has one policy source" -}}
{{- end -}}
{{- if .Values.policy.existingConfigMap -}}
{{- fail "server.enabled and policy.existingConfigMap are mutually exclusive" -}}
{{- end -}}
{{- if or (empty .Values.server.tlsSecretName) (empty .Values.server.jwtSecretName) (empty .Values.server.agentTLSSecretName) -}}
{{- fail "server.enabled requires server.tlsSecretName, server.jwtSecretName and server.agentTLSSecretName" -}}
{{- end -}}
{{- if gt (int .Values.server.metricsPort) 0 -}}
{{- if or (eq (int .Values.server.metricsPort) 8443) (eq (int .Values.server.metricsPort) 9090) -}}
{{- fail "server.metricsPort conflicts with the server API (8443) or health listener (9090)" -}}
{{- end -}}
{{- end -}}
{{- end -}}
{{- with .Values.controller.signedPublication -}}
{{- if and (or .writerIdentity .configMapUID) (not (and .enabled .writerIdentity .configMapUID)) -}}
{{- fail "publication writer fence requires signedPublication enabled, writerIdentity and configMapUID" -}}
{{- end -}}
{{- if .enabled -}}
{{- if or (not $.Values.controller.enabled) (not $.Values.daemon.auditMode) -}}
{{- fail "signedPublication requires controller.enabled and daemon.auditMode" -}}
{{- end -}}
{{- if $.Values.controller.extraArgs -}}
{{- fail "signedPublication does not allow controller.extraArgs to override the publication contract" -}}
{{- end -}}
{{- if or (empty .installationID) (empty .keyID) (empty .signingSecretName) (empty .controllerNode) (empty .controllerHostPath) (empty .daemonHostPath) -}}
{{- fail "signedPublication requires an installation ID, signing Secret/key ID, pinned controller node and independent controller/daemon host paths" -}}
{{- end -}}
{{- range list .controllerHostPath .daemonHostPath -}}
{{- if or (not (hasPrefix "/" .)) (eq . "/") (ne (clean .) .) -}}
{{- fail "signedPublication requires dedicated absolute host paths" -}}
{{- end -}}
{{- end -}}
{{- if or (eq .controllerHostPath .daemonHostPath) (hasPrefix (printf "%s/" .controllerHostPath) .daemonHostPath) (hasPrefix (printf "%s/" .daemonHostPath) .controllerHostPath) -}}
{{- fail "signedPublication controller and daemon host paths must be separate and non-overlapping" -}}
{{- end -}}
{{- if and (hasKey $.Values.nodeSelector "kubernetes.io/hostname") (ne (index $.Values.nodeSelector "kubernetes.io/hostname") .controllerNode) -}}
{{- fail "signedPublication controllerNode conflicts with nodeSelector" -}}
{{- end -}}
{{- end -}}
{{- end -}}
{{- if .Values.controller.nodeReceipts.enabled -}}
{{- if not .Values.controller.enabled -}}{{- fail "nodeReceipts requires controller.enabled" -}}{{- end -}}
{{- if or (empty .Values.controller.nodeReceipts.audience) (empty .Values.controller.nodeReceipts.tlsSecretName) (empty .Values.controller.nodeReceipts.caConfigMapName) (empty .Values.controller.nodeReceipts.requiredNodes) -}}
{{- fail "nodeReceipts requires dedicated audience, provisioned TLS secret, CA ConfigMap and explicit complete requiredNodes roster" -}}
{{- end -}}
{{- end -}}
{{- if or (ne (index .Values.nodeSelector "kubernetes.io/os") "linux") (ne (index .Values.nodeSelector "kubernetes.io/arch") "amd64") -}}
{{- fail "nodeSelector must retain kubernetes.io/os=linux and kubernetes.io/arch=amd64 (current images)" -}}
{{- end -}}
{{- if and .Values.controller.watchAllNamespaces (not .Values.daemon.confirmNodeWidePolicy) -}}
{{- fail "watchAllNamespaces requires daemon.confirmNodeWidePolicy=true (admin-only single-tenant mode)" -}}
{{- end -}}
{{- if gt (int .Values.controller.replicas) 1 -}}
{{- if not .Values.controller.enabled -}}
{{- fail "controller.replicas > 1 requires controller.enabled" -}}
{{- end -}}
{{- if not .Values.controller.leaderElection.enabled -}}
{{- fail "controller.replicas > 1 requires controller.leaderElection.enabled=true" -}}
{{- end -}}
{{- if .Values.controller.nodeReceipts.enabled -}}
{{- fail "controller.replicas > 1 cannot be combined with controller.nodeReceipts.enabled (receipts are collected on a single receiver)" -}}
{{- end -}}
{{- end -}}
{{- if and .Values.controller.leaderElection.enabled .Values.controller.signedPublication.enabled -}}
{{- fail "controller.leaderElection cannot be combined with controller.signedPublication (node-pinned hostPath ledger requires a single writer)" -}}
{{- end -}}
{{- if .Values.controller.clusterPolicies.enabled -}}
{{- if not .Values.controller.enabled -}}
{{- fail "controller.clusterPolicies.enabled requires controller.enabled" -}}
{{- end -}}
{{- if .Values.controller.signedPublication.enabled -}}
{{- fail "controller.clusterPolicies.enabled cannot be combined with controller.signedPublication yet" -}}
{{- end -}}
{{- if .Values.controller.nodeReceipts.enabled -}}
{{- fail "controller.clusterPolicies.enabled cannot be combined with controller.nodeReceipts yet" -}}
{{- end -}}
{{- end -}}
{{- if .Values.controller.podDisruptionBudget.enabled -}}
{{- if not .Values.controller.enabled -}}
{{- fail "controller.podDisruptionBudget.enabled requires controller.enabled" -}}
{{- end -}}
{{- if lt (int .Values.controller.replicas) 2 -}}
{{- fail "controller.podDisruptionBudget.enabled requires controller.replicas >= 2" -}}
{{- end -}}
{{- end -}}
{{- end -}}

{{- define "warmor.leaderLeaseName" -}}
{{- include "warmor.fullnameWithSuffix" (dict "root" (include "warmor.fullname" .) "suffix" "-leader") -}}
{{- end -}}
