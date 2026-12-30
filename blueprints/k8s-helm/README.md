<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (C) 2026 Tecno Consultores -->

# `k8s-helm/` — Optional Layer 2 Cloud-Native Blueprints (`Pod Security: restricted`)

> 🌐 **Language:** **English (Canonical)** · [🇪🇸 Leer en Español](README.es.md)

`blueprints/k8s-helm/` provides optional Layer 2 Kubernetes/Helm and GitOps blueprints for clients adopting K3s, kubeadm, EKS, or AKS while upholding all 5 `ops-11x` Constitutional Laws.

## Security Controls Enforced (`OPS-K8S-001`..`OPS-K8S-003`)

1. **Pod Security Admission `restricted` (`OPS-K8S-001`):**
   - Optional `Namespace` (`namespace.create: false` by default for ArgoCD compatibility) enforces `pod-security.kubernetes.io/enforce: restricted`, `audit: restricted`, and `warn: restricted`.
   - Multi-release safe `_helpers.tpl` + real Traefik OSHP `Middleware` CRD (`templates/middleware.yaml`) + `Deployment` enforcing `automountServiceAccountToken: false`, `hostNetwork/hostPID/hostIPC: false`, `runAsNonRoot: true`, `readOnlyRootFilesystem: true`, `allowPrivilegeEscalation: false`, `capabilities.drop: ["ALL"]`, `seccompProfile.type: RuntimeDefault`, `imagePullSecrets`, and `envFrom`.
   - Default-deny `NetworkPolicy` isolates Ingress and multi-port datastore Egress (plus DNS UDP/TCP 53).
2. **Immutable Supply Chain & Resource Bounds (`OPS-K8S-002`):**
   - Images require immutable `@sha256:` digests (`0` `:latest` tags) and explicit CPU/memory requests & limits.
3. **Manual Human Promotion Gate (`OPS-K8S-003` / `OPS-DEPLOY-GATE-01`):**
   - `gitops/argocd-application.yaml` pins `targetRevision` and intentionally omits `syncPolicy.automated` so operators trigger production sync explicitly after `evaluate_deploy_gate` returns `GO`.
   - `gitops/flux-helmrelease.yaml` pins a Git tag and sets `suspend: true` for explicit human promotion (`flux resume helmrelease ops11x-app-prod`).

## Offline Verification Commands

```bash
# Render Helm chart offline and validate against Kubernetes JSON schemas
helm template ops11x-app blueprints/k8s-helm/charts/ops11x-app \
  | kubeconform -strict -ignore-missing-schemas -summary

# Execute Helm unit tests enforcing Pod Security restricted & @sha256 pinning
helm unittest blueprints/k8s-helm/charts/ops11x-app

# Run ops-11x pure-Python offline SARIF hardening auditor (OPS-K8S-001..003)
ops-11x audit --workspace blueprints/k8s-helm --json
```
