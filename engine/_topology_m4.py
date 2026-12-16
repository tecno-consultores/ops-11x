# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Tecno Consultores
"""REQ-059: Strictly additive v0.4.0/v1.0.0 topology validators (kubernetes & ai_gateway)."""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

_K8S_KEYS = frozenset(
    {"enabled", "distro", "gitops_engine", "pod_security_standard", "ingress_class"}
)
_K8S_DISTROS = frozenset({"k3s", "kubeadm", "eks", "aks"})
_K8S_GITOPS = frozenset({"argocd", "flux", "none"})
_K8S_INGRESS = frozenset({"traefik", "nginx"})

_AI_KEYS = frozenset(
    {
        "enabled",
        "local_runtime",
        "gateway_engine",
        "sops_secrets_encrypted",
        "metrics_enabled",
        "require_budget_caps",
    }
)
_AI_RUNTIMES = frozenset({"ollama", "none"})
_AI_GATEWAYS = frozenset({"bifrost", "none"})


def _is_allowed_str(val: Any, choices: frozenset[str]) -> bool:
    return isinstance(val, str) and val in choices


def _run_checks(
    checks: tuple[tuple[bool, str], ...], err_cls: type[ValueError]
) -> None:
    for failed, msg in checks:
        if failed:
            raise err_cls(msg)


def validate_kubernetes(
    raw_k8s: Any,
    ensure_dict: Callable[[Any, str], dict[str, Any]],
    reject_unknown: Callable[[dict[str, Any], frozenset[str], str], None],
    err_cls: type[ValueError],
) -> None:
    """Validate optional additive Kubernetes/Helm topology block (REQ-059)."""
    k8s = ensure_dict(raw_k8s, "kubernetes")
    reject_unknown(k8s, _K8S_KEYS, "kubernetes")
    checks: tuple[tuple[bool, str], ...] = (
        (
            not isinstance(k8s.get("enabled"), bool),
            "kubernetes.enabled must be a boolean",
        ),
        (
            not _is_allowed_str(k8s.get("distro"), _K8S_DISTROS),
            "kubernetes.distro must be one of k3s|kubeadm|eks|aks",
        ),
        (
            not _is_allowed_str(k8s.get("gitops_engine"), _K8S_GITOPS),
            "kubernetes.gitops_engine must be one of argocd|flux|none",
        ),
        (
            k8s.get("pod_security_standard") != "restricted",
            "kubernetes.pod_security_standard must equal 'restricted'",
        ),
        (
            "ingress_class" in k8s
            and not _is_allowed_str(k8s["ingress_class"], _K8S_INGRESS),
            "kubernetes.ingress_class must be 'traefik' or 'nginx'",
        ),
    )
    _run_checks(checks, err_cls)


def validate_ai_gateway(
    raw_ai: Any,
    ensure_dict: Callable[[Any, str], dict[str, Any]],
    reject_unknown: Callable[[dict[str, Any], frozenset[str], str], None],
    err_cls: type[ValueError],
) -> None:
    """Validate optional additive sovereign AI gateway topology block (REQ-059)."""
    ai = ensure_dict(raw_ai, "ai_gateway")
    reject_unknown(ai, _AI_KEYS, "ai_gateway")
    checks: tuple[tuple[bool, str], ...] = (
        (
            not isinstance(ai.get("enabled"), bool),
            "ai_gateway.enabled must be a boolean",
        ),
        (
            not _is_allowed_str(ai.get("local_runtime"), _AI_RUNTIMES),
            "ai_gateway.local_runtime must be 'ollama' or 'none'",
        ),
        (
            not _is_allowed_str(ai.get("gateway_engine"), _AI_GATEWAYS),
            "ai_gateway.gateway_engine must be 'bifrost' or 'none' (LiteLLM forbidden)",
        ),
        (
            ai.get("sops_secrets_encrypted") is not True,
            "ai_gateway.sops_secrets_encrypted must be boolean true",
        ),
        (
            "metrics_enabled" in ai and not isinstance(ai["metrics_enabled"], bool),
            "ai_gateway.metrics_enabled must be a boolean",
        ),
        (
            ai.get("require_budget_caps") is not True,
            "ai_gateway.require_budget_caps must be boolean true",
        ),
    )
    _run_checks(checks, err_cls)
