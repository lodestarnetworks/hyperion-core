{{- define "hyperion-mme.fullname" -}}{{ .Release.Name }}-hyperion-mme{{- end -}}
{{- define "hyperion-mme.labels" -}}
app.kubernetes.io/name: hyperion-mme
app.kubernetes.io/instance: {{ .Release.Name }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
app.kubernetes.io/component: mme
app.kubernetes.io/part-of: hyperion-epc
{{- end -}}
{{- define "hyperion-mme.selector" -}}
app.kubernetes.io/name: hyperion-mme
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end -}}
