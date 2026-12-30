# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Tecno Consultores
"""REQ-064, REQ-065: Pod Security restricted & K8s supply-chain/limits helpers."""

from __future__ import annotations

import math
import re
from typing import Any

from engine._sarif_rules import HardeningFinding, is_synthetic_sha256_hex

_ALLOWED_ADD_CAPS = frozenset({"NET_BIND_SERVICE"})
_ALLOWED_SECCOMP = frozenset({"RuntimeDefault", "Localhost"})
_SHA256_IMG_RE = re.compile(r"@sha256:([a-f0-9]{64})$")
_HEX64_RE = re.compile(r"^[a-f0-9]{64}$")
_SIGNED_ASCII_INT_RE = re.compile(r"-?[0-9]+")
_K8S_QTY_RE = re.compile(r"^\s*([0-9]+(?:\.[0-9]+)?)\s*([a-zA-Z]*)\s*$")
_VALID_QTY_UNITS = frozenset(
    {"", "m", "k", "K", "Ki", "M", "Mi", "G", "Gi", "T", "Ti", "P", "Pi", "E", "Ei"}
)
_CPU_UNITS = frozenset({"", "m"})
_MEM_UNITS = frozenset(
    {"", "k", "K", "Ki", "M", "Mi", "G", "Gi", "T", "Ti", "P", "Pi", "E", "Ei"}
)


def as_dict(val: Any) -> dict[str, Any]:
    """Return val when it is a dict, otherwise an empty dict."""
    return val if isinstance(val, dict) else {}


def _is_positive_str_qty(raw: str, allowed_units: frozenset[str]) -> bool:
    match = _K8S_QTY_RE.match(raw)
    if not match or match.group(2) not in allowed_units:
        return False
    val = float(match.group(1))
    return math.isfinite(val) and val > 0


_QTY_UNIT_MAP: dict[str, frozenset[str]] = {
    "cpu": _CPU_UNITS,
    "memory": _MEM_UNITS,
}


def is_positive_k8s_quantity(raw: Any, kind: str = "any") -> bool:
    """Return True when raw is a finite strictly positive Kubernetes CPU/memory quantity."""
    if isinstance(raw, bool):
        return False
    if isinstance(raw, (int, float)):
        return math.isfinite(float(raw)) and raw > 0
    units = _QTY_UNIT_MAP.get(kind, _VALID_QTY_UNITS)
    return isinstance(raw, str) and _is_positive_str_qty(raw, units)


def is_pinned_k8s_image(image: str) -> bool:
    """Return True when image has a valid lowercase 64-hex @sha256 digest and zero :latest tag."""
    if not image or ":latest" in image.lower():
        return False
    match = _SHA256_IMG_RE.search(image)
    return match is not None and not is_synthetic_sha256_hex(match.group(1))


def _is_non_positive_id(val: Any) -> bool:
    if isinstance(val, bool):
        return True
    if isinstance(val, int):
        return val <= 0
    if isinstance(val, str) and _SIGNED_ASCII_INT_RE.fullmatch(val.strip()):
        return int(val.strip()) <= 0
    return val is not None


def _has_root_ugid(sec: dict[str, Any], pod_sec: dict[str, Any]) -> bool:
    for key in ("runAsUser", "runAsGroup"):
        eff = sec[key] if key in sec else pod_sec.get(key)
        if _is_non_positive_id(eff):
            return True
    return _has_root_pod_groups(pod_sec)


def _has_root_pod_groups(pod_sec: dict[str, Any]) -> bool:
    if _is_non_positive_id(pod_sec.get("fsGroup")):
        return True
    sup = pod_sec.get("supplementalGroups")
    return isinstance(sup, list) and any(_is_non_positive_id(g) for g in sup)


def _is_non_root_effective(sec: dict[str, Any], pod_sec: dict[str, Any]) -> bool:
    eff = sec["runAsNonRoot"] if "runAsNonRoot" in sec else pod_sec.get("runAsNonRoot")
    return eff is True and not _has_root_ugid(sec, pod_sec)


def _drops_all_caps(caps: dict[str, Any]) -> bool:
    drop = caps.get("drop")
    return isinstance(drop, list) and any(str(c).upper() == "ALL" for c in drop)


def _has_disallowed_add_caps(caps: dict[str, Any]) -> bool:
    add = caps.get("add")
    return isinstance(add, list) and any(
        str(c).upper() not in _ALLOWED_ADD_CAPS for c in add
    )


def _has_valid_capabilities(sec: dict[str, Any]) -> bool:
    caps = as_dict(sec.get("capabilities"))
    return _drops_all_caps(caps) and not _has_disallowed_add_caps(caps)


def _has_valid_seccomp(sec: dict[str, Any], pod_sec: dict[str, Any]) -> bool:
    c_prof = as_dict(sec.get("seccompProfile"))
    p_prof = as_dict(pod_sec.get("seccompProfile"))
    eff_type = c_prof["type"] if "type" in c_prof else p_prof.get("type")
    return isinstance(eff_type, str) and eff_type in _ALLOWED_SECCOMP


def _has_host_port(container: dict[str, Any]) -> bool:
    ports = container.get("ports")
    if not isinstance(ports, list):
        return False
    return any(isinstance(p, dict) and bool(p.get("hostPort")) for p in ports)


def check_container_security(
    uri: str,
    lineno: int,
    container: dict[str, Any],
    pod_sec: dict[str, Any],
) -> list[HardeningFinding]:
    """Audit a single K8s container against Pod Security Admission restricted rules."""
    name = str(container.get("name") or "container")
    sec = as_dict(container.get("securityContext"))
    checks: tuple[tuple[bool, str, str], ...] = (
        (
            sec.get("privileged") is True,
            "CRITICAL",
            f"Container '{name}' enables privileged: true (violates Pod Security restricted).",
        ),
        (
            str(sec.get("procMount") or "") == "Unmasked",
            "CRITICAL",
            f"Container '{name}' enables procMount: Unmasked (violates Pod Security restricted).",
        ),
        (
            _has_host_port(container),
            "CRITICAL",
            f"Container '{name}' declares forbidden hostPort binding.",
        ),
        (
            not _is_non_root_effective(sec, pod_sec),
            "HIGH",
            f"Container '{name}' must enforce runAsNonRoot: true and non-zero UID/GID.",
        ),
        (
            sec.get("allowPrivilegeEscalation") is not False,
            "HIGH",
            f"Container '{name}' must set allowPrivilegeEscalation: false.",
        ),
        (
            sec.get("readOnlyRootFilesystem") is not True,
            "HIGH",
            f"Container '{name}' must set readOnlyRootFilesystem: true.",
        ),
        (
            not _has_valid_capabilities(sec),
            "HIGH",
            f"Container '{name}' must drop ALL capabilities and forbid privileged additions.",
        ),
        (
            not _has_valid_seccomp(sec, pod_sec),
            "HIGH",
            f"Container '{name}' requires seccompProfile.type RuntimeDefault or Localhost.",
        ),
    )
    return [
        HardeningFinding("OPS-K8S-001", sev, uri, lineno, msg)
        for failed, sev, msg in checks
        if failed
    ]


def _has_host_path_volume(pod_spec: dict[str, Any]) -> bool:
    volumes = pod_spec.get("volumes")
    return isinstance(volumes, list) and any(
        isinstance(v, dict) and "hostPath" in v for v in volumes
    )


def check_pod_level_security(
    uri: str, lineno: int, kind: str, pod_spec: dict[str, Any]
) -> list[HardeningFinding]:
    """Audit pod-level host namespaces, hostPath volumes, and automountServiceAccountToken."""
    hits: list[HardeningFinding] = [
        HardeningFinding(
            "OPS-K8S-001",
            "CRITICAL",
            uri,
            lineno,
            f"Kubernetes {kind} forbids {key}: true (violates Pod Security restricted).",
        )
        for key in ("hostNetwork", "hostPID", "hostIPC")
        if pod_spec.get(key) is True
    ]
    if _has_host_path_volume(pod_spec):
        hits.append(
            HardeningFinding(
                "OPS-K8S-001",
                "CRITICAL",
                uri,
                lineno,
                f"Kubernetes {kind} forbids hostPath volumes (violates Pod Security restricted).",
            )
        )
    if pod_spec.get("automountServiceAccountToken") is not False:
        hits.append(
            HardeningFinding(
                "OPS-K8S-001",
                "HIGH",
                uri,
                lineno,
                f"Kubernetes {kind} must set automountServiceAccountToken: false.",
            )
        )
    return hits


def _is_non_synthetic_hex64(value: str) -> bool:
    return bool(_HEX64_RE.fullmatch(value)) and not is_synthetic_sha256_hex(value)


def _is_valid_digest_field(raw_digest: Any) -> bool:
    match = _SHA256_IMG_RE.search(f"x@{raw_digest or ''}")
    return match is not None and not is_synthetic_sha256_hex(match.group(1))


def _is_valid_helm_img_digest(img: dict[str, Any]) -> bool:
    if str(img.get("tag") or "").strip().lower() == "latest":
        return False
    return _is_non_synthetic_hex64(
        str(img.get("digestSha256") or "")
    ) or _is_valid_digest_field(img.get("digest"))


def audit_helm_values(uri: str, parsed: dict[str, Any]) -> list[HardeningFinding]:
    """Audit Helm values.yaml defaults for digest pinning, securityContext, and limits."""
    findings: list[HardeningFinding] = []
    img = as_dict(parsed.get("image"))
    if img and not _is_valid_helm_img_digest(img):
        findings.append(
            HardeningFinding(
                "OPS-K8S-002",
                "HIGH",
                uri,
                1,
                "Helm values.yaml image must pin a 64-hex sha256 digest.",
            )
        )
    findings.extend(_audit_helm_values_sec(uri, parsed))
    return findings


def _check_helm_sec_context(uri: str, parsed: dict[str, Any]) -> list[HardeningFinding]:
    sec = as_dict(parsed.get("securityContext"))
    pod_sec = as_dict(parsed.get("podSecurityContext"))
    if not sec:
        return []
    if sec.get("privileged") is True or not _is_non_root_effective(sec, pod_sec):
        return [
            HardeningFinding(
                "OPS-K8S-001",
                "HIGH",
                uri,
                1,
                "Helm values.yaml securityContext violates Pod Security restricted defaults.",
            )
        ]
    return []


def _check_helm_limits(uri: str, parsed: dict[str, Any]) -> list[HardeningFinding]:
    if "resources" not in parsed:
        return []
    limits = as_dict(as_dict(parsed.get("resources")).get("limits"))
    if is_positive_k8s_quantity(limits.get("cpu"), "cpu") and is_positive_k8s_quantity(
        limits.get("memory"), "memory"
    ):
        return []
    return [
        HardeningFinding(
            "OPS-K8S-002",
            "MEDIUM",
            uri,
            1,
            "Helm values.yaml resources.limits must declare positive cpu and memory.",
        )
    ]


def _audit_helm_values_sec(uri: str, parsed: dict[str, Any]) -> list[HardeningFinding]:
    return _check_helm_sec_context(uri, parsed) + _check_helm_limits(uri, parsed)
