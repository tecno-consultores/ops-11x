# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Tecno Consultores
"""REQ-064, REQ-065: Pure Python >=3.12 stdlib Kubernetes/Helm/GitOps auditor (OPS-K8S-001..003)."""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

from engine._k8s_security import (
    as_dict,
    audit_helm_values,
    check_container_security,
    check_pod_level_security,
    is_pinned_k8s_image,
    is_positive_k8s_quantity,
)
from engine._sarif_rules import HardeningFinding
from engine._yaml_lite import YamlParseError, parse_structured_text

_DOC_SEP_RE = re.compile(r"(?m)^---\s*$")
_K8S_PATH_TOKENS = (
    "k8s",
    "helm",
    "gitops",
    "argocd",
    "flux",
    "manifests",
    "clusters",
)
_WORKLOAD_KINDS = frozenset(
    {"Pod", "Deployment", "StatefulSet", "DaemonSet", "ReplicaSet", "Job", "CronJob"}
)
_CONTAINER_LIST_KEYS = ("containers", "initContainers", "ephemeralContainers")
_NON_PROD_ENVS = frozenset({"staging", "dev", "development", "lab"})
_NON_PROD_NAME_RE = re.compile(r"(?:^|-)(staging|dev|development|lab)$")
_PROD_NAME_RE = re.compile(r"(?:^|[-_])(prod|production)(?:$|[-_])")
_PINNED_REV_RE = re.compile(
    r"^(?:v?\d+\.\d+\.\d+(?:[-+][A-Za-z0-9._-]+)?|[0-9a-f]{40})$"
)
_FLUX_COMMIT_RE = re.compile(r"^[0-9a-f]{40}$")
_FLUX_SEMVER_RE = re.compile(r"^v?[0-9]+\.[0-9]+\.[0-9]+$")
_FLUX_FLOATING_TAGS = frozenset(
    {"latest", "main", "master", "head", "develop", "dev", "stable", "edge", "nightly"}
)
_FLUX_TAG_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._+/-]{0,127}$")


def is_k8s_yaml_candidate(path: Path) -> bool:
    """Return True for any YAML file eligible for content-sniffed K8s/GitOps auditing."""
    return path.suffix.lower() in (".yml", ".yaml")


def is_helm_values_file(path: Path) -> bool:
    """Return True when path is a Helm chart values*.yaml file."""
    name = path.name.lower()
    is_val = name in ("values.yaml", "values.yml") or name.startswith("values-")
    return is_val and (
        "charts/" in path.as_posix().lower() or "helm" in path.as_posix().lower()
    )


def _is_helm_template_path(path: Path) -> bool:
    parts = [p.lower() for p in path.parts]
    return "templates" in parts


def _is_k8s_strict_path(path: Path) -> bool:
    lower = path.as_posix().lower()
    return any(tok in lower for tok in _K8S_PATH_TOKENS)


def _has_yaml_content(doc_text: str) -> bool:
    return any(
        line.strip() and not line.strip().startswith("#")
        for line in doc_text.splitlines()
    )


def _has_api_version_marker(text: str) -> bool:
    return bool(re.search(r"(?m)^\s*apiVersion\s*:", text))


def _extract_pod_spec(kind: str, doc: dict[str, Any]) -> dict[str, Any]:
    spec = as_dict(doc.get("spec"))
    if kind == "Pod":
        return spec
    if kind == "CronJob":
        spec = as_dict(as_dict(spec.get("jobTemplate")).get("spec"))
    return as_dict(as_dict(spec.get("template")).get("spec"))


def _iter_containers(pod_spec: dict[str, Any]) -> list[dict[str, Any]]:
    containers: list[dict[str, Any]] = []
    for key in _CONTAINER_LIST_KEYS:
        raw = pod_spec.get(key)
        if isinstance(raw, list):
            containers.extend(item for item in raw if isinstance(item, dict))
    return containers


def _has_positive_limits(container: dict[str, Any]) -> bool:
    limits = as_dict(as_dict(container.get("resources")).get("limits"))
    return is_positive_k8s_quantity(
        limits.get("cpu"), "cpu"
    ) and is_positive_k8s_quantity(limits.get("memory"), "memory")


def _check_container_supply_and_limits(
    uri: str, lineno: int, container: dict[str, Any]
) -> list[HardeningFinding]:
    name = str(container.get("name") or "container")
    image = str(container.get("image") or "")
    hits: list[HardeningFinding] = []
    if not is_pinned_k8s_image(image):
        hits.append(
            HardeningFinding(
                "OPS-K8S-002",
                "HIGH",
                uri,
                lineno,
                f"Container '{name}' image must be pinned by immutable 64-hex @sha256 digest.",
            )
        )
    if not _has_positive_limits(container):
        hits.append(
            HardeningFinding(
                "OPS-K8S-002",
                "MEDIUM",
                uri,
                lineno,
                f"Container '{name}' must declare positive resources.limits (cpu and memory).",
            )
        )
    return hits


_NS_PSA_LABELS = (
    ("pod-security.kubernetes.io/enforce", ""),
    ("pod-security.kubernetes.io/audit", ""),
    ("pod-security.kubernetes.io/warn", ""),
)


def _ns_psa_is_restricted(labels: dict[str, Any]) -> bool:
    return all(
        str(labels.get(key) or default).strip().lower() == "restricted"
        for key, default in _NS_PSA_LABELS
    )


def _audit_namespace_doc(
    uri: str, lineno: int, doc: dict[str, Any]
) -> list[HardeningFinding]:
    labels = as_dict(as_dict(doc.get("metadata")).get("labels"))
    if _ns_psa_is_restricted(labels):
        return []
    return [
        HardeningFinding(
            "OPS-K8S-001",
            "HIGH",
            uri,
            lineno,
            "Kubernetes Namespace must enforce pod-security.kubernetes.io/{enforce,audit,warn}: restricted.",
        )
    ]


def _audit_workload_doc(
    uri: str, lineno: int, kind: str, doc: dict[str, Any]
) -> list[HardeningFinding]:
    pod_spec = _extract_pod_spec(kind, doc)
    pod_sec = as_dict(pod_spec.get("securityContext"))
    findings = check_pod_level_security(uri, lineno, kind, pod_spec)
    for container in _iter_containers(pod_spec):
        findings.extend(check_container_security(uri, lineno, container, pod_sec))
        findings.extend(_check_container_supply_and_limits(uri, lineno, container))
    return findings


def _extract_env_label(labels: dict[str, Any]) -> str:
    raw = labels.get("ops-11x.tecno-consultores.com/environment") or labels.get(
        "environment"
    )
    return str(raw or "").strip().lower()


def _matches_prod_identity(name: str, namespace: str) -> bool:
    return bool(_PROD_NAME_RE.search(name) or _PROD_NAME_RE.search(namespace))


def _is_non_prod_gitops(doc: dict[str, Any]) -> bool:
    meta = as_dict(doc.get("metadata"))
    name = str(meta.get("name") or "").strip().lower()
    namespace = str(meta.get("namespace") or "").strip().lower()
    if _matches_prod_identity(name, namespace):
        return False
    env_label = _extract_env_label(as_dict(meta.get("labels")))
    return (
        env_label in _NON_PROD_ENVS
        if env_label
        else bool(_NON_PROD_NAME_RE.search(name))
    )


def _check_single_argocd_source(
    uri: str, lineno: int, src: dict[str, Any]
) -> list[HardeningFinding]:
    rev = str(src.get("targetRevision") or "").strip()
    if src and not _PINNED_REV_RE.fullmatch(rev):
        return [
            HardeningFinding(
                "OPS-K8S-003",
                "HIGH",
                uri,
                lineno,
                "ArgoCD production Application requires a pinned tag or commit SHA targetRevision.",
            )
        ]
    return []


def _check_argocd_source(
    uri: str, lineno: int, spec: dict[str, Any]
) -> list[HardeningFinding]:
    hits = _check_single_argocd_source(uri, lineno, as_dict(spec.get("source")))
    sources = spec.get("sources")
    if isinstance(sources, list):
        for entry in sources:
            if isinstance(entry, dict):
                hits.extend(_check_single_argocd_source(uri, lineno, entry))
    return hits


def _check_argocd_spec(
    uri: str, lineno: int, spec: dict[str, Any]
) -> list[HardeningFinding]:
    hits: list[HardeningFinding] = []
    sync = as_dict(spec.get("syncPolicy"))
    if "automated" in sync and sync["automated"] is not False:
        hits.append(
            HardeningFinding(
                "OPS-K8S-003",
                "HIGH",
                uri,
                lineno,
                "ArgoCD production Application forbids unattended syncPolicy.automated (OPS-DEPLOY-GATE-01).",
            )
        )
    hits.extend(_check_argocd_source(uri, lineno, spec))
    return hits


def _is_valid_flux_commit(raw: Any) -> bool:
    return isinstance(raw, str) and bool(_FLUX_COMMIT_RE.fullmatch(raw.strip()))


def _is_valid_flux_semver(raw: Any) -> bool:
    return isinstance(raw, str) and bool(_FLUX_SEMVER_RE.fullmatch(raw.strip()))


def _is_valid_flux_tag(raw: Any) -> bool:
    if not isinstance(raw, str):
        return False
    val = raw.strip()
    return bool(_FLUX_TAG_RE.fullmatch(val)) and val.lower() not in _FLUX_FLOATING_TAGS


def _has_pinned_flux_ref(ref: dict[str, Any]) -> bool:
    if ref.get("commit") is not None:
        return _is_valid_flux_commit(ref["commit"])
    if ref.get("semver") is not None:
        return _is_valid_flux_semver(ref["semver"])
    if ref.get("tag") is not None:
        return _is_valid_flux_tag(ref["tag"])
    return False


def _check_flux_git_repo(
    uri: str, lineno: int, spec: dict[str, Any]
) -> list[HardeningFinding]:
    ref = as_dict(spec.get("ref"))
    if _has_pinned_flux_ref(ref):
        return []
    return [
        HardeningFinding(
            "OPS-K8S-003",
            "HIGH",
            uri,
            lineno,
            "Flux GitRepository must pin an immutable tag, commit SHA, or semver ref.",
        )
    ]


def _check_flux_suspend(
    uri: str, lineno: int, kind: str, spec: dict[str, Any]
) -> list[HardeningFinding]:
    if spec.get("suspend") is True:
        return []
    return [
        HardeningFinding(
            "OPS-K8S-003",
            "HIGH",
            uri,
            lineno,
            f"Flux production {kind} requires suspend: true manual promotion gate (OPS-DEPLOY-GATE-01).",
        )
    ]


def _audit_argocd_kind(
    uri: str, lineno: int, kind: str, spec: dict[str, Any]
) -> list[HardeningFinding]:
    target = (
        as_dict(as_dict(spec.get("template")).get("spec"))
        if kind == "ApplicationSet"
        else spec
    )
    return _check_argocd_spec(uri, lineno, target)


def _audit_gitops_doc(
    uri: str, lineno: int, kind: str, doc: dict[str, Any]
) -> list[HardeningFinding]:
    if _is_non_prod_gitops(doc):
        return []
    spec = as_dict(doc.get("spec"))
    if kind in ("Application", "ApplicationSet"):
        return _audit_argocd_kind(uri, lineno, kind, spec)
    if kind == "GitRepository":
        return _check_flux_git_repo(uri, lineno, spec)
    return _check_flux_suspend(uri, lineno, kind, spec)


def _parse_k8s_doc(doc_text: str) -> tuple[bool, Any]:
    try:
        return True, parse_structured_text(doc_text)
    except YamlParseError:
        return False, None


_GITOPS_KINDS = frozenset(
    {"Application", "ApplicationSet", "HelmRelease", "Kustomization", "GitRepository"}
)


def _is_flux_kustomization(doc: dict[str, Any]) -> bool:
    api = str(doc.get("apiVersion") or "").lower()
    return api.startswith("kustomize.toolkit.fluxcd.io/")


def _audit_non_workload_kind(
    uri: str, lineno: int, kind: str, doc: dict[str, Any]
) -> list[HardeningFinding]:
    if kind == "Namespace":
        return _audit_namespace_doc(uri, lineno, doc)
    if kind == "List":
        return _audit_k8s_list(uri, lineno, doc)
    return []


def _dispatch_k8s_kind(
    uri: str, lineno: int, kind: str, doc: dict[str, Any]
) -> list[HardeningFinding]:
    if kind in _WORKLOAD_KINDS:
        return _audit_workload_doc(uri, lineno, kind, doc)
    if kind in _GITOPS_KINDS:
        if kind == "Kustomization" and not _is_flux_kustomization(doc):
            return []
        return _audit_gitops_doc(uri, lineno, kind, doc)
    return _audit_non_workload_kind(uri, lineno, kind, doc)


def _audit_k8s_list(
    uri: str, lineno: int, doc: dict[str, Any]
) -> list[HardeningFinding]:
    items = doc.get("items")
    if not isinstance(items, list):
        return []
    findings: list[HardeningFinding] = []
    for item in items:
        if isinstance(item, dict) and "apiVersion" in item:
            findings.extend(
                _dispatch_k8s_kind(uri, lineno, str(item.get("kind", "")), item)
            )
    return findings


def _fail_closed_k8s_parse(
    uri: str, lineno: int, strict_fail: bool
) -> list[HardeningFinding]:
    if not strict_fail:
        return []
    return [
        HardeningFinding(
            "OPS-K8S-001",
            "HIGH",
            uri,
            lineno,
            "Kubernetes/GitOps YAML could not be parsed safely; fail-closed check triggered.",
        )
    ]


def _audit_k8s_doc(
    uri: str, doc_text: str, lineno: int, strict_fail: bool
) -> list[HardeningFinding]:
    if not _has_yaml_content(doc_text):
        return []
    ok, parsed = _parse_k8s_doc(doc_text)
    if not ok:
        return _fail_closed_k8s_parse(uri, lineno, strict_fail)
    if not isinstance(parsed, dict) or "apiVersion" not in parsed:
        return []
    return _dispatch_k8s_kind(uri, lineno, str(parsed.get("kind", "")), parsed)


def _audit_helm_values_file(uri: str, text: str) -> list[HardeningFinding]:
    ok, parsed = _parse_k8s_doc(text)
    if not ok or not isinstance(parsed, dict):
        return [
            HardeningFinding(
                "OPS-K8S-001",
                "HIGH",
                uri,
                1,
                "Helm values.yaml could not be parsed safely; fail-closed check triggered.",
            )
        ]
    return audit_helm_values(uri, parsed)


def _audit_k8s_documents(
    uri: str, text: str, strict_fail: bool
) -> list[HardeningFinding]:
    findings: list[HardeningFinding] = []
    line_cursor = 1
    for doc in _DOC_SEP_RE.split(text):
        findings.extend(_audit_k8s_doc(uri, doc, line_cursor, strict_fail))
        line_cursor += doc.count("\n") + 1
    return findings


def _is_raw_helm_template(path: Path, text: str) -> bool:
    return _is_helm_template_path(path) and "{{" in text


def audit_k8s_manifest(path: Path, uri: str, text: str) -> list[HardeningFinding]:
    """Audit rendered Kubernetes/GitOps manifests and Helm values for OPS-K8S-001..003."""
    if _is_raw_helm_template(path, text):
        return []
    if is_helm_values_file(path):
        return _audit_helm_values_file(uri, text)
    if not (_is_k8s_strict_path(path) or _has_api_version_marker(text)):
        return []
    return _audit_k8s_documents(uri, text, True)
