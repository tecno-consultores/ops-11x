<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (C) 2026 Tecno Consultores -->

# `k8s-helm/` — Blueprints Opcionales Cloud-Native Capa 2 (`Pod Security: restricted`)

> 🌐 **Idioma:** [🇬🇧 Read in English (Canonical)](README.md) · **Español (Espejo 1:1)**

`blueprints/k8s-helm/` provee blueprints opcionales de Capa 2 para Kubernetes/Helm y GitOps orientados a clientes que adoptan K3s, kubeadm, EKS o AKS manteniendo íntegras las 5 Leyes Constitucionales de `ops-11x`.

## Controles de Seguridad Exigidos (`OPS-K8S-001`..`OPS-K8S-003`)

1. **Pod Security Admission `restricted` (`OPS-K8S-001`):**
   - `Namespace` opcional (`namespace.create: false` por defecto para compatibilidad con ArgoCD) impone `pod-security.kubernetes.io/enforce: restricted`, `audit: restricted` y `warn: restricted`.
   - `_helpers.tpl` seguro multi-release + CRD `Middleware` OSHP real de Traefik (`templates/middleware.yaml`) + `Deployment` exigiendo `automountServiceAccountToken: false`, `hostNetwork/hostPID/hostIPC: false`, `runAsNonRoot: true`, `readOnlyRootFilesystem: true`, `allowPrivilegeEscalation: false`, `capabilities.drop: ["ALL"]`, `seccompProfile.type: RuntimeDefault`, `imagePullSecrets` y `envFrom`.
   - `NetworkPolicy` default-deny aísla Ingress y Egress multi-puerto de almacén de datos (permitiendo DNS UDP/TCP 53).
2. **Cadena de Suministro Inmutable y Límites de Recursos (`OPS-K8S-002`):**
   - Las imágenes requieren digests inmutables `@sha256:` (`0` etiquetas `:latest`) y requests/limits explícitos de CPU y memoria.
3. **Compuerta Manual de Promoción Humana (`OPS-K8S-003` / `OPS-DEPLOY-GATE-01`):**
   - `gitops/argocd-application.yaml` fija `targetRevision` y omite intencionalmente `syncPolicy.automated` para que el operador dispare el sync productivo tras un `GO` de `evaluate_deploy_gate`.
   - `gitops/flux-helmrelease.yaml` fija un tag Git y define `suspend: true` para promoción humana explícita (`flux resume helmrelease ops11x-app-prod`).

## Comandos de Verificación Offline

```bash
# Renderizar el chart Helm offline y validar contra esquemas JSON de Kubernetes
helm template ops11x-app blueprints/k8s-helm/charts/ops11x-app \
  | kubeconform -strict -ignore-missing-schemas -summary

# Ejecutar pruebas unitarias Helm validando Pod Security restricted y @sha256
helm unittest blueprints/k8s-helm/charts/ops11x-app

# Ejecutar el auditor offline puro Python SARIF de ops-11x (OPS-K8S-001..003)
ops-11x audit --workspace blueprints/k8s-helm --json
```
