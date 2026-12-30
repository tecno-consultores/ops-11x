# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Tecno Consultores
"""Milestone 4 (v0.4.0 -> v1.0.0 Freeze) unit & contract tests covering REQ-059 through REQ-070."""

from __future__ import annotations

import copy
import hashlib
import json
from pathlib import Path
from typing import Any

import pytest

import engine
from engine._ai_rules import (
    audit_ai_compose,
    audit_ai_config,
    is_ai_compose_path,
    is_ai_config_file,
    scan_litellm_lines,
)
from engine._k8s_rules import (
    audit_k8s_manifest,
    is_helm_values_file,
    is_k8s_yaml_candidate,
)
from engine._k8s_security import (
    audit_helm_values,
    check_container_security,
    check_pod_level_security,
    is_positive_k8s_quantity,
)
from engine._obs_ports import is_unsafe_ai_host, is_wildcard_host
from engine._sarif_rules import scan_file_lines
from engine._topology_schema import TopologyValidationError, validate_topology_dict
from engine.audit_hardening import audit_workspace
from engine.audit_hardening import main as audit_main
from engine.inspect_topology import inspect_workspace_topology


def _find_repo_root() -> Path:
    for parent in Path(__file__).resolve().parents:
        if (parent / "schemas" / "client-topology.schema.json").is_file() and (
            parent / "blueprints"
        ).is_dir():
            return parent
    return Path(__file__).resolve().parents[2]


REPO_ROOT = _find_repo_root()
DIGEST_1 = "sha256:" + "a" * 64


def _base_m4_topology() -> dict[str, Any]:
    return {
        "schema_version": "1.0",
        "client": "acme-v100",
        "environment": "production",
        "provider": "ssh_existing",
        "deploy_trigger": {"mode": "semaphore_api", "require_manual_gate": True},
        "artifact_delivery": {
            "profile": "gitlab_registry",
            "require_qa11x_verdict": True,
        },
        "proxy": {
            "engine": "traefik",
            "tls_mode": "corporate_ca",
            "oshp_headers": True,
        },
        "backup": {
            "engine": "restic",
            "target": "sftp://backup.internal/acme",
            "verify_restore_cron": "0 4 * * 0",
            "logical_dump": "pg_dump",
        },
        "kubernetes": {
            "enabled": True,
            "distro": "k3s",
            "gitops_engine": "argocd",
            "pod_security_standard": "restricted",
            "ingress_class": "traefik",
        },
        "ai_gateway": {
            "enabled": True,
            "local_runtime": "ollama",
            "gateway_engine": "bifrost",
            "sops_secrets_encrypted": True,
            "metrics_enabled": True,
            "require_budget_caps": True,
        },
        "nodes": [
            {
                "name": "k8s-ctrl-01",
                "address": "10.30.0.10",
                "roles": ["k8s_control", "k8s_worker"],
            },
            {"name": "ai-gw-01", "address": "10.30.0.20", "roles": ["ai_gateway"]},
        ],
    }


def test_req059_additive_kubernetes_and_ai_gateway_schema(tmp_path: Path) -> None:
    """REQ-059: Additive kubernetes & ai_gateway blocks + node roles validate and inspect cleanly."""
    topo = _base_m4_topology()
    validate_topology_dict(topo)

    # Backward compatibility: v0.1.0..v0.3.0 topologies without M4 blocks remain valid
    legacy = copy.deepcopy(topo)
    legacy.pop("kubernetes")
    legacy.pop("ai_gateway")
    validate_topology_dict(legacy)

    topo_path = tmp_path / "client-topology.json"
    topo_path.write_text(json.dumps(topo), encoding="utf-8")
    summary = inspect_workspace_topology(tmp_path)
    assert summary["kubernetes"]["pod_security_standard"] == "restricted"
    assert summary["ai_gateway"]["gateway_engine"] == "bifrost"
    assert summary["ai_gateway"]["local_runtime"] == "ollama"

    schema = json.loads(
        (REPO_ROOT / "schemas/client-topology.schema.json").read_text(encoding="utf-8")
    )
    assert "kubernetes" in schema["properties"]
    assert "ai_gateway" in schema["properties"]
    node_roles = schema["properties"]["nodes"]["items"]["properties"]["roles"]["items"][
        "enum"
    ]
    assert "k8s_control" in node_roles
    assert "k8s_worker" in node_roles
    assert "ai_gateway" in node_roles


@pytest.mark.parametrize(
    ("mutator", "expected_msg"),
    [
        (lambda t: t.__setitem__("kubernetes", None), "kubernetes must be"),
        (lambda t: t.__setitem__("kubernetes", "bad"), "kubernetes must be"),
        (
            lambda t: t["kubernetes"].__setitem__("extra", 1),
            "Unknown fields in kubernetes",
        ),
        (
            lambda t: t["kubernetes"].__setitem__("enabled", "yes"),
            "kubernetes.enabled must be a boolean",
        ),
        (
            lambda t: t["kubernetes"].__setitem__("distro", "rancher"),
            "kubernetes.distro must be one of",
        ),
        (
            lambda t: t["kubernetes"].__setitem__("distro", ["k3s"]),
            "kubernetes.distro must be one of",
        ),
        (
            lambda t: t["kubernetes"].__setitem__("gitops_engine", "jenkins"),
            "kubernetes.gitops_engine must be one of",
        ),
        (
            lambda t: t["kubernetes"].__setitem__("pod_security_standard", "baseline"),
            "kubernetes.pod_security_standard must equal 'restricted'",
        ),
        (
            lambda t: t["kubernetes"].__setitem__("ingress_class", "haproxy"),
            "kubernetes.ingress_class must be 'traefik' or 'nginx'",
        ),
        (lambda t: t.__setitem__("ai_gateway", None), "ai_gateway must be"),
        (lambda t: t.__setitem__("ai_gateway", "bad"), "ai_gateway must be"),
        (
            lambda t: t["ai_gateway"].__setitem__("extra", 1),
            "Unknown fields in ai_gateway",
        ),
        (
            lambda t: t["ai_gateway"].__setitem__("enabled", "yes"),
            "ai_gateway.enabled must be a boolean",
        ),
        (
            lambda t: t["ai_gateway"].__setitem__("local_runtime", "vllm"),
            "ai_gateway.local_runtime must be 'ollama' or 'none'",
        ),
        (
            lambda t: t["ai_gateway"].__setitem__("gateway_engine", "litellm"),
            "ai_gateway.gateway_engine must be 'bifrost' or 'none'",
        ),
        (
            lambda t: t["ai_gateway"].__setitem__("gateway_engine", ["bifrost"]),
            "ai_gateway.gateway_engine must be 'bifrost' or 'none'",
        ),
        (
            lambda t: t["ai_gateway"].__setitem__("sops_secrets_encrypted", False),
            "ai_gateway.sops_secrets_encrypted must be boolean true",
        ),
        (
            lambda t: t["ai_gateway"].__setitem__("metrics_enabled", "yes"),
            "ai_gateway.metrics_enabled must be a boolean",
        ),
        (
            lambda t: t["ai_gateway"].__setitem__("require_budget_caps", False),
            "ai_gateway.require_budget_caps must be boolean true",
        ),
    ],
)
def test_req059_rejects_invalid_kubernetes_or_ai_gateway(
    mutator: Any, expected_msg: str
) -> None:
    """REQ-059: Fail-closed validation rejects LiteLLM, relaxed PSA, null, and unhashable fields."""
    topo = _base_m4_topology()
    mutator(topo)
    with pytest.raises(TopologyValidationError, match=expected_msg):
        validate_topology_dict(topo)


def test_req060_req061_k8s_helm_and_gitops_blueprints() -> None:
    """REQ-060, REQ-061: Hardened Helm chart (Pod Security restricted) & manual GitOps templates."""
    k8s_dir = REPO_ROOT / "blueprints/k8s-helm"
    sarif = audit_workspace(k8s_dir)
    assert sarif["runs"][0]["results"] == []

    chart_dir = k8s_dir / "charts/ops11x-app"
    assert (chart_dir / "Chart.yaml").is_file()
    values = (chart_dir / "values.yaml").read_text(encoding="utf-8")
    ns = (chart_dir / "templates/namespace.yaml").read_text(encoding="utf-8")
    sa = (chart_dir / "templates/serviceaccount.yaml").read_text(encoding="utf-8")
    deploy = (chart_dir / "templates/deployment.yaml").read_text(encoding="utf-8")
    pdb = (chart_dir / "templates/pdb.yaml").read_text(encoding="utf-8")
    netpol = (chart_dir / "templates/networkpolicy.yaml").read_text(encoding="utf-8")
    ingress = (chart_dir / "templates/ingress.yaml").read_text(encoding="utf-8")
    utest = (chart_dir / "tests/hardening_test.yaml").read_text(encoding="utf-8")

    assert "digestSha256:" in values
    assert ":latest" not in values
    assert "pod-security.kubernetes.io/enforce: restricted" in ns
    assert "automountServiceAccountToken:" in sa
    assert "serviceAccountName:" in deploy
    assert "automountServiceAccountToken: false" in deploy
    assert "@sha256:{{.Values.image.digestSha256}}" in deploy
    assert "readOnlyRootFilesystem: true" in deploy
    assert "allowPrivilegeEscalation: false" in deploy
    assert "RuntimeDefault" in deploy
    assert "gt (int .Values.replicaCount) 1" in pdb
    assert "Ingress" in netpol
    assert "Egress" in netpol
    assert "protocol: TCP" in netpol
    assert "ops11x-oshp-headers" in ingress
    assert "nginx.ingress.kubernetes.io/hsts:" in ingress
    assert "helm unittest" in (k8s_dir / "README.md").read_text(encoding="utf-8")
    assert "kubeconform" in (k8s_dir / "README.md").read_text(encoding="utf-8")
    assert "ops11x-app hardening contract" in utest

    argo = (k8s_dir / "gitops/argocd-application.yaml").read_text(encoding="utf-8")
    flux = (k8s_dir / "gitops/flux-helmrelease.yaml").read_text(encoding="utf-8")
    assert "automated:" not in argo
    assert "selfHeal" not in argo
    assert "suspend: true" in flux


def test_req062_req063_ai_gateway_blueprints_and_role() -> None:
    """REQ-062, REQ-063: Sovereign Ollama + Bifrost stack (0 LiteLLM, 0 0.0.0.0) & Ansible role."""
    ai_dir = REPO_ROOT / "blueprints/ai-gateway"
    sarif = audit_workspace(ai_dir)
    assert sarif["runs"][0]["results"] == []

    compose = (ai_dir / "docker-compose.ai.yml").read_text(encoding="utf-8")
    cfg = json.loads((ai_dir / "bifrost-config.json").read_text(encoding="utf-8"))
    route = (ai_dir / "traefik-ai-route.yml").read_text(encoding="utf-8")
    readme = (ai_dir / "README.md").read_text(encoding="utf-8")

    assert (
        "ollama/ollama:0.6.5@sha256:96b7667cb536ab69bfd5cc0c2bd1e29602218e076fe6d34f402b786f17b4fde0"
        in compose
    )
    assert (
        "maximhq/bifrost:v2.9.2@sha256:1d0a243bf1d1c3e52c4673e0b8a0fca937774c3172e46023d1b5865cde76352e"
        in compose
    )
    assert "4f1d2e3a" not in compose
    assert "OLLAMA_MODELS:" in compose
    assert "127.0.0.1:11434:11434" in compose
    assert "127.0.0.1:8085:8085" in compose
    assert "litellm" not in compose.lower()
    assert cfg["$schema"] == "https://www.getbifrost.ai/schema"
    assert cfg["client"]["allow_direct_keys"] is False
    assert cfg["governance"]["budgets"][0]["max_limit"] > 0
    assert cfg["governance"]["virtual_keys"][0]["is_active"] is True
    assert "rateLimit:" in route
    assert "ipAllowList:" in route
    assert "http://bifrost:8085" in route
    assert "permissionsPolicy:" in route
    assert "OLLAMA_BASE_URL" in readme
    assert "BIFROST_BASE_URL" in readme
    assert not (REPO_ROOT / "blueprints/ansible-semaphore").exists()


def test_req064_req065_ops_k8s_auditor_and_edge_cases(tmp_path: Path) -> None:
    """REQ-064, REQ-065: OPS-K8S-001..003 enforce Pod Security restricted, @sha256/limits & manual GitOps."""
    assert is_k8s_yaml_candidate(Path("k8s/deployment.yaml"))
    assert is_k8s_yaml_candidate(Path("manifests/app.yml"))
    assert not is_k8s_yaml_candidate(Path("k8s/README.md"))
    assert is_helm_values_file(Path("charts/app/values.yaml"))
    assert is_helm_values_file(Path("helm/values-prod.yaml"))
    assert not is_helm_values_file(Path("notes/values.yaml"))

    # Raw Helm Go-templates inside templates/ skipped; non-template Go-braces NOT skipped
    assert (
        audit_k8s_manifest(
            Path("charts/app/templates/deploy.yaml"),
            "charts/app/templates/deploy.yaml",
            "kind: Deployment\nname: {{ .Chart.Name }}\n",
        )
        == []
    )
    assert (
        audit_k8s_manifest(
            Path("k8s/v.yaml"), "k8s/v.yaml", "# comment only\n---\nfoo: bar\n"
        )
        == []
    )
    assert (
        audit_k8s_manifest(Path("notes/plain.yaml"), "notes/plain.yaml", "foo: bar\n")
        == []
    )
    assert (
        audit_k8s_manifest(
            Path("k8s/s.yaml"),
            "k8s/s.yaml",
            "apiVersion: v1\nkind: Service\nmetadata:\n  name: s\n",
        )
        == []
    )

    # Fail-closed on unparseable K8s YAML & unparseable Helm values.yaml
    bad_yaml_hits = audit_k8s_manifest(
        Path("k8s/bad.yaml"), "k8s/bad.yaml", "apiVersion: v1\n\tkind: Pod\n"
    )
    assert len(bad_yaml_hits) == 1
    assert bad_yaml_hits[0].rule_id == "OPS-K8S-001"
    bad_vals_parse = audit_k8s_manifest(
        Path("charts/app/values.yaml"),
        "charts/app/values.yaml",
        "image:\n\tbad: true\n",
    )
    assert bad_vals_parse[0].rule_id == "OPS-K8S-001"

    # Clean Pod, CronJob, List, staging ArgoCD/Flux (non-prod exempt from OPS-K8S-003)
    clean_real_digest = (
        "sha256:9aa9aff39303b33268917378585f1706cfec079a02aaabc6bf29c8df2cd5059d"
    )
    clean_k8s = (
        "apiVersion: v1\n"
        "kind: Namespace\n"
        "metadata:\n"
        "  name: prod\n"
        "  labels:\n"
        "    pod-security.kubernetes.io/enforce: restricted\n"
        "    pod-security.kubernetes.io/audit: restricted\n"
        "    pod-security.kubernetes.io/warn: restricted\n"
        "---\n"
        "apiVersion: v1\n"
        "kind: Pod\n"
        "metadata:\n"
        "  name: safe-pod\n"
        "spec:\n"
        "  automountServiceAccountToken: false\n"
        "  securityContext:\n"
        "    runAsNonRoot: true\n"
        "    runAsUser: 10001\n"
        "    runAsGroup: 10001\n"
        "    fsGroup: 10001\n"
        "    supplementalGroups: [10001]\n"
        "    seccompProfile:\n"
        "      type: RuntimeDefault\n"
        "  containers:\n"
        "    - name: app\n"
        f'      image: "registry.internal/app@{clean_real_digest}"\n'
        "      securityContext:\n"
        "        allowPrivilegeEscalation: false\n"
        "        readOnlyRootFilesystem: true\n"
        "        capabilities:\n"
        '          drop: ["ALL"]\n'
        '          add: ["NET_BIND_SERVICE"]\n'
        "      resources:\n"
        "        limits:\n"
        '          cpu: "200m"\n'
        '          memory: "256Mi"\n'
        "---\n"
        "apiVersion: batch/v1\n"
        "kind: CronJob\n"
        "metadata:\n"
        "  name: nightly\n"
        "spec:\n"
        "  jobTemplate:\n"
        "    spec:\n"
        "      template:\n"
        "        spec:\n"
        "          automountServiceAccountToken: false\n"
        "          initContainers:\n"
        "            - name: init\n"
        f'              image: "registry.internal/init@{clean_real_digest}"\n'
        "              securityContext:\n"
        "                runAsNonRoot: true\n"
        "                runAsUser: 10001\n"
        "                allowPrivilegeEscalation: false\n"
        "                readOnlyRootFilesystem: true\n"
        "                seccompProfile:\n"
        "                  type: Localhost\n"
        "                capabilities:\n"
        '                  drop: ["ALL"]\n'
        "              resources:\n"
        "                limits:\n"
        '                  cpu: "100m"\n'
        '                  memory: "128Mi"\n'
        "---\n"
        "apiVersion: argoproj.io/v1alpha1\n"
        "kind: Application\n"
        "metadata:\n"
        "  name: app-staging\n"
        "spec:\n"
        "  syncPolicy:\n"
        "    automated:\n"
        "      selfHeal: true\n"
        "---\n"
        "apiVersion: helm.toolkit.fluxcd.io/v2\n"
        "kind: HelmRelease\n"
        "metadata:\n"
        "  name: app-dev\n"
        "  labels:\n"
        "    environment: development\n"
        "spec:\n"
        "  suspend: false\n"
        "---\n"
        "apiVersion: source.toolkit.fluxcd.io/v1\n"
        "kind: GitRepository\n"
        "metadata:\n"
        "  name: ops-prod\n"
        "spec:\n"
        "  ref:\n"
        '    tag: "v1.0.0"\n'
    )
    assert audit_k8s_manifest(Path("k8s/clean.yaml"), "k8s/clean.yaml", clean_k8s) == []

    # Bad K8s: relaxed audit/warn, comment with {{ }}, container override runAsNonRoot: false,
    # hostPath, hostPort, procMount: Unmasked, SYS_ADMIN, Unconfined seccomp, zero limits,
    # truncated digest, ArgoCD automated:{} + unpinned targetRevision + ApplicationSet + Flux Kustomization/GitRepo + List
    dirty_k8s = (
        "# {{ bypass attempt must not skip non-template manifests }}\n"
        "apiVersion: v1\n"
        "kind: Namespace\n"
        "metadata:\n"
        "  name: bad-ns\n"
        "  labels:\n"
        "    pod-security.kubernetes.io/enforce: restricted\n"
        "    pod-security.kubernetes.io/audit: baseline\n"
        "---\n"
        "apiVersion: apps/v1\n"
        "kind: Deployment\n"
        "metadata:\n"
        "  name: bad-deploy\n"
        "spec:\n"
        "  template:\n"
        "    spec:\n"
        "      hostNetwork: true\n"
        "      hostPID: true\n"
        "      volumes:\n"
        "        - name: hostvol\n"
        "          hostPath:\n"
        "            path: /etc\n"
        "      securityContext:\n"
        "        runAsNonRoot: true\n"
        "        fsGroup: 0\n"
        "        supplementalGroups: [0]\n"
        "      containers:\n"
        "        - name: app\n"
        '          image: "registry.internal/app@sha256:short"\n'
        "          ports:\n"
        "            - hostPort: 8080\n"
        "          securityContext:\n"
        "            privileged: true\n"
        "            procMount: Unmasked\n"
        "            runAsNonRoot: false\n"
        "            runAsUser: 0\n"
        "            seccompProfile:\n"
        "              type: Unconfined\n"
        "            capabilities:\n"
        '              drop: ["ALL"]\n'
        '              add: ["SYS_ADMIN"]\n'
        "          resources:\n"
        "            limits:\n"
        '              cpu: "0m"\n'
        '              memory: "0Mi"\n'
        "---\n"
        "apiVersion: argoproj.io/v1alpha1\n"
        "kind: Application\n"
        "metadata:\n"
        "  name: ops11x-device-prod\n"
        "spec:\n"
        "  source:\n"
        "    targetRevision: main\n"
        "  syncPolicy:\n"
        "    automated: {}\n"
        "---\n"
        "apiVersion: argoproj.io/v1alpha1\n"
        "kind: ApplicationSet\n"
        "metadata:\n"
        "  name: app-staging-prod\n"
        "spec:\n"
        "  template:\n"
        "    spec:\n"
        "      syncPolicy:\n"
        "        automated:\n"
        "          prune: true\n"
        "---\n"
        "apiVersion: kustomize.toolkit.fluxcd.io/v1\n"
        "kind: Kustomization\n"
        "metadata:\n"
        "  name: app-prod\n"
        "spec:\n"
        "  suspend: false\n"
        "---\n"
        "apiVersion: source.toolkit.fluxcd.io/v1\n"
        "kind: GitRepository\n"
        "metadata:\n"
        "  name: app-repo-prod\n"
        "spec:\n"
        "  ref:\n"
        "    branch: main\n"
        "---\n"
        "apiVersion: v1\n"
        "kind: List\n"
        "items:\n"
        "  - apiVersion: helm.toolkit.fluxcd.io/v2\n"
        "    kind: HelmRelease\n"
        "    metadata:\n"
        "      name: list-prod\n"
        "    spec:\n"
        "      suspend: false\n"
    )
    hits = audit_k8s_manifest(
        Path("manifests/dirty.yaml"), "manifests/dirty.yaml", dirty_k8s
    )
    rule_ids = {h.rule_id for h in hits}
    assert rule_ids == {"OPS-K8S-001", "OPS-K8S-002", "OPS-K8S-003"}
    assert len([h for h in hits if h.rule_id == "OPS-K8S-003"]) == 6

    # Bad Helm values.yaml caught directly
    bad_values = (
        "image:\n"
        '  repository: "nginx"\n'
        '  digestSha256: "short"\n'
        "securityContext:\n"
        "  privileged: true\n"
        "resources:\n"
        "  limits:\n"
        '    cpu: "0"\n'
        '    memory: "badunit"\n'
    )
    val_hits = audit_k8s_manifest(
        Path("charts/app/values.yaml"), "charts/app/values.yaml", bad_values
    )
    assert {h.rule_id for h in val_hits} == {"OPS-K8S-001", "OPS-K8S-002"}

    # Quantity parser edge cases
    assert is_positive_k8s_quantity(2)
    assert is_positive_k8s_quantity("500m")
    assert not is_positive_k8s_quantity(True)
    assert not is_positive_k8s_quantity(0)
    assert not is_positive_k8s_quantity(None)
    assert not is_positive_k8s_quantity("0Mi")
    assert not is_positive_k8s_quantity("100BAD")

    # Content-sniffed arbitrary K8s path audited end-to-end via CLI
    (tmp_path / "app-manifest.yaml").write_text(dirty_k8s, encoding="utf-8")
    rc = audit_main(
        ["--workspace", str(tmp_path), "--output", str(tmp_path / "k.sarif")]
    )
    assert rc == 1


def test_req064_req066_ops_ai_auditor_and_sec06(tmp_path: Path) -> None:
    """REQ-064, REQ-066: OPS-AI-001..003 ban LiteLLM, block 0.0.0.0/public/host AI ports & cleartext keys/0 budget."""
    assert is_ai_config_file(Path("bifrost-config.json"))
    assert is_ai_config_file(Path("bifrost-config.yaml"))
    assert is_ai_config_file(Path("ai-gateway/settings.json"))
    assert not is_ai_config_file(Path("ai-gateway/docker-compose.ai.yml"))
    assert is_ai_compose_path(Path("docker-compose.ai.yml"))
    assert is_ai_compose_path(Path("ai-gateway/compose.yaml"))
    assert not is_ai_compose_path(Path("ai-gateway/README.md"))

    # IPv4/IPv6/env wildcard & public IP host exposure helpers
    assert is_wildcard_host("")
    assert is_wildcard_host("[::ffff:0.0.0.0]")
    assert is_wildcard_host("${BIND_IP}")
    assert not is_wildcard_host("${BIND_IP:-127.0.0.1}")
    assert is_unsafe_ai_host("203.0.113.10")
    assert is_unsafe_ai_host("${BIND_IP:-203.0.113.10}")
    assert not is_unsafe_ai_host("127.0.0.1")
    assert not is_unsafe_ai_host("10.0.0.5")

    # LiteLLM comment & Ansible assert guards ignored; live LiteLLM variants caught
    assert scan_litellm_lines("a.yml", "# never use litellm\n") == []
    assert (
        scan_litellm_lines("tasks/main.yml", "  - \"'litellm' not in (img | lower)\"\n")
        == []
    )
    assert (
        scan_litellm_lines("a.yml", "LITELLM_MASTER_KEY=x\n")[0].rule_id == "OPS-AI-001"
    )
    assert (
        scan_litellm_lines("a.yml", "image: custom/litellmproxy@sha256:abc\n")[
            0
        ].rule_id
        == "OPS-AI-001"
    )

    # Bad Compose: renamed service exposing public IP + dict host_ip + host network
    bad_ai_compose = (
        "services:\n"
        "  llm_renamed:\n"
        f'    image: "custom/model@{DIGEST_1}"\n'
        "    ports:\n"
        '      - "203.0.113.10:11434:11434"\n'
        "  ollama:\n"
        f'    image: "ollama/ollama@{DIGEST_1}"\n'
        "    network_mode: host\n"
        "  gw_dict:\n"
        f'    image: "maximhq/bifrost@{DIGEST_1}"\n'
        "    ports:\n"
        "      - target: 8085\n"
        "        published: 8085\n"
        '        host_ip: "203.0.113.20"\n'
        "  scalar_bad: 1\n"
    )
    ai_hits = audit_ai_compose(
        Path("docker-compose.yml"), "docker-compose.yml", bad_ai_compose
    )
    assert {h.rule_id for h in ai_hits} == {"OPS-AI-002"}
    assert len(ai_hits) == 3

    assert (
        audit_ai_compose(
            Path("docker-compose.ai.yml"), "docker-compose.ai.yml", "services:\n\t- bad"
        )[0].rule_id
        == "OPS-AI-002"
    )
    assert (
        audit_ai_compose(
            Path("docker-compose.web.yml"),
            "docker-compose.web.yml",
            "services:\n\t- bad",
        )
        == []
    )
    assert (
        audit_ai_compose(
            Path("docker-compose.web.yml"), "docker-compose.web.yml", "version: '3'\n"
        )
        == []
    )

    # Bifrost config: clean vs malformed JSON vs Infinity vs non-dict vs YAML vs cleartext/listen_addr/vkey budget
    clean_cfg = json.dumps(
        {
            "gateway": "bifrost",
            "listen_addr": "127.0.0.1:8085",
            "budget_usd_monthly": 150,
            "providers": {
                "a": {"api_key": "${BIFROST_KEY}", "enabled": True},
                "b": {"secret": "ENC[AES256_GCM,data:abc]"},
            },
            "virtual_keys": [
                {
                    "key_ref": "${TEAM_KEY}",
                    "budget_usd_monthly": 50,
                    "token": False,
                }
            ],
        }
    )
    assert (
        audit_ai_config(Path("bifrost-config.json"), "bifrost-config.json", clean_cfg)
        == []
    )

    assert (
        audit_ai_config(Path("bifrost-config.json"), "bifrost-config.json", "{bad")[
            0
        ].rule_id
        == "OPS-AI-003"
    )
    assert (
        audit_ai_config(
            Path("bifrost-config.json"),
            "bifrost-config.json",
            '{"budget_usd_monthly": Infinity}',
        )[0].rule_id
        == "OPS-AI-003"
    )
    assert (
        audit_ai_config(Path("bifrost-config.json"), "bifrost-config.json", "[]")[
            0
        ].rule_id
        == "OPS-AI-003"
    )

    dirty_cfg = json.dumps(
        {
            "gateway": "litellm",
            "listen_addr": "0.0.0.0:8085",
            "budget_usd_monthly": True,
            "providers": {
                "a": {"api_key": ["fake-list-key-11111"]},
                "b": {"x-api-key": ""},
                "c": {"master_key": 123456},
                "d": {
                    "base_url": "https://user:fake-pass@api.internal/v1",
                    "headers": {"Authorization": "Bearer fake-bearer-token-999"},
                },
            },
            "virtual_keys": [
                {"key_ref": "fake-team-key-88888", "budget_usd_monthly": 0}
            ],
        },
        indent=2,
    )
    cfg_hits = audit_ai_config(
        Path("bifrost-config.json"), "bifrost-config.json", dirty_cfg
    )
    assert {h.rule_id for h in cfg_hits} == {"OPS-AI-002", "OPS-AI-003"}
    blob = " ".join(h.message for h in cfg_hits)
    assert "fake-list-key-11111" not in blob
    assert "fake-team-key-88888" not in blob
    assert "fake-bearer-token-999" not in blob
    assert "123456" not in blob

    # YAML Bifrost config also audited end-to-end
    yaml_cfg = (
        "gateway: bifrost\n"
        'listen_addr: "0.0.0.0:8085"\n'
        "budget_usd_monthly: 0\n"
        "providers:\n"
        "  cloud:\n"
        '    api_key: "fake-yaml-secret-999"\n'  # qa-secret-fixture-ok
    )
    (tmp_path / "bifrost-config.yaml").write_text(yaml_cfg, encoding="utf-8")
    (tmp_path / "bifrost-config.json").write_text(dirty_cfg, encoding="utf-8")
    sarif = audit_workspace(tmp_path)
    sarif_raw = json.dumps(sarif)
    assert "OPS-AI-001" in sarif_raw
    assert "OPS-AI-002" in sarif_raw
    assert "OPS-AI-003" in sarif_raw
    assert "fake-yaml-secret-999" not in sarif_raw
    assert "fake-list-key-11111" not in sarif_raw
    assert "fake-team-key-88888" not in sarif_raw


def test_req067_req068_req069_req070_fleet_freeze_guides_calm_and_lab() -> None:
    """REQ-067..REQ-070: Fleet entry, v1.0.0 SHA-256 freeze, bilingual guides, CALM 16 nodes & lab."""
    # REQ-067: fleet-manifest-entry.json conforms to qa-11x-fleet-sync v1.0 schema
    entry_path = REPO_ROOT / "docker/base-ops-11x/fleet-manifest-entry.json"
    entry = json.loads(entry_path.read_text(encoding="utf-8"))
    assert entry["schema_version"] == "1.0"
    assert entry["id"] == "base-ops-11x"
    assert entry["repo"] == "sinfallas/base-ops-11x"
    assert entry["required_platforms"] == ["linux/amd64", "linux/arm64"]
    assert entry["require_non_root"] is True
    assert entry["trivy_gate"] == {"max_high": 0, "max_critical": 0}
    probes_blob = "\n".join(entry["runtime_probes"])
    for binary in (
        "tofu",
        "tflint",
        "sops",
        "age",
        "conftest",
        "trivy",
        "restic",
        "zstd",
        "cosign",
        "squawk",
        "gitleaks",
        "greenmask",
        "ops-11x",
    ):
        assert binary in probes_blob
    assert "ansible-playbook" not in probes_blob
    assert "ansible-lint" not in probes_blob

    # REQ-068 / REQ-091 / REQ-103: Historical v1.0.0 freeze preserved + live v2.1.1 engine
    assert engine.__version__ == "2.1.1"
    trunc_hits = scan_file_lines("c.yml", 'image: "nginx@sha256:short"\n')
    assert any(h.rule_id == "OPS-IMG-001" for h in trunc_hits)
    bad_roles_topo = _base_m4_topology()
    bad_roles_topo["nodes"][0]["roles"] = [["unhashable"]]
    with pytest.raises(
        TopologyValidationError, match="must contain unique valid ops-11x roles"
    ):
        validate_topology_dict(bad_roles_topo)

    freeze_v1 = json.loads(
        (REPO_ROOT / "contracts/v1.0.0-freeze.json").read_text(encoding="utf-8")
    )
    assert freeze_v1["release"] == "v1.0.0"
    assert freeze_v1["mcp_tools_ceiling"] == 8
    assert len(freeze_v1["mcp_tools"]) == 8
    assert "architecture/ops-11x.calm.json" in freeze_v1["artifacts_sha256"]
    expected_v1_cat = hashlib.sha256(
        json.dumps(sorted(freeze_v1["mcp_tools"]), separators=(",", ":")).encode(
            "utf-8"
        )
    ).hexdigest()
    assert freeze_v1["mcp_tools_catalog_sha256"] == expected_v1_cat

    freeze = json.loads(
        (REPO_ROOT / "contracts/v2.1.0-freeze.json").read_text(encoding="utf-8")
    )
    assert freeze["release"] == "v2.1.0"
    assert freeze["mcp_tools_ceiling"] == 9
    assert len(freeze["mcp_tools"]) == 9
    expected_catalog_sha = hashlib.sha256(
        json.dumps(sorted(freeze["mcp_tools"]), separators=(",", ":")).encode("utf-8")
    ).hexdigest()
    assert freeze["mcp_tools_catalog_sha256"] == expected_catalog_sha
    for rel_path, expected_sha in freeze["artifacts_sha256"].items():
        actual_sha = hashlib.sha256((REPO_ROOT / rel_path).read_bytes()).hexdigest()
        assert actual_sha == expected_sha, f"Frozen contract hash drift: {rel_path}"

    assert (REPO_ROOT / "CONTRACTS.md").is_file()
    assert (REPO_ROOT / "CONTRACTS.es.md").is_file()

    # REQ-069: Bilingual integration guides in EN/ES
    en_guide = (REPO_ROOT / "docs/guides/integration-guide.md").read_text(
        encoding="utf-8"
    )
    es_guide = (REPO_ROOT / "docs/guides/integration-guide.es.md").read_text(
        encoding="utf-8"
    )
    assert "pr_verdict_attestation.json" in en_guide
    assert "pr_verdict_attestation.json" in es_guide
    assert "fleet-manifest-entry.json" in en_guide
    assert "fleet-manifest-entry.json" in es_guide

    # REQ-070: M4 lab, CALM 16 nodes, SKILL & Makefile
    m4_lab = REPO_ROOT / "tests/lab/nominal-k8s-ai-gateway"
    info = inspect_workspace_topology(m4_lab)
    assert info["kubernetes"]["pod_security_standard"] == "restricted"
    assert info["ai_gateway"]["gateway_engine"] == "bifrost"
    assert audit_workspace(m4_lab)["runs"][0]["results"] == []

    calm = json.loads(
        (REPO_ROOT / "architecture/ops-11x.calm.json").read_text(encoding="utf-8")
    )
    node_ids = {n["unique-id"] for n in calm["nodes"]}
    assert "k8s-helm-gitops" in node_ids
    assert "sovereign-ai-gateway" in node_ids

    skill = (REPO_ROOT / "skills/ops-11x-architect/SKILL.md").read_text(
        encoding="utf-8"
    )
    assert "k8s-helm" in skill
    assert "Bifrost" in skill
    assert "OPS-K8S-" in skill
    assert "OPS-AI-" in skill

    makefile = (REPO_ROOT / "Makefile").read_text(encoding="utf-8")
    assert "docs/specs/features/*.spec.md" in makefile
    assert (
        REPO_ROOT
        / "docs/specs/features/v040-k8s-helm-ai-gateway-and-v100-freeze.spec.md"
    ).is_file()


def test_calm_controls_use_offline_bundled_requirement_schema_and_ci_digest_parity() -> (
    None
):
    """Regression: CALM control requirements must use bundled FINOS 1.2 schema (no remote allowlist errors)."""
    expected_url = "https://calm.finos.org/release/1.2/meta/control-requirement.json"
    calm = json.loads(
        (REPO_ROOT / "architecture/ops-11x.calm.json").read_text(encoding="utf-8")
    )
    req_urls = [
        req.get("requirement-url")
        for ctrl in calm["controls"].values()
        for req in ctrl["requirements"]
    ]
    assert len(req_urls) == 5
    assert all(url == expected_url for url in req_urls), req_urls

    compose_txt = (REPO_ROOT / "docker-compose.qa.yml").read_text(encoding="utf-8")
    ci_txt = (REPO_ROOT / ".github/workflows/qa-11x-pr.yml").read_text(encoding="utf-8")
    py_line = next(
        line.strip()
        for line in compose_txt.splitlines()
        if "sinfallas/base-python-uv:3.15@sha256:" in line
    )
    py_image = py_line.split("image:", 1)[1].strip()
    assert py_image in ci_txt, f"CI workflow must pre-pull {py_image}"


def _clean_container_and_pod() -> tuple[dict[str, Any], dict[str, Any]]:
    pod_sec: dict[str, Any] = {
        "runAsNonRoot": True,
        "runAsUser": 10001,
        "runAsGroup": 10001,
        "fsGroup": 10001,
        "supplementalGroups": [10001],
        "seccompProfile": {"type": "RuntimeDefault"},
    }
    container: dict[str, Any] = {
        "name": "api",
        "image": f"registry.internal/api@{DIGEST_1}",
        "ports": [{"containerPort": 8080}],
        "securityContext": {
            "allowPrivilegeEscalation": False,
            "readOnlyRootFilesystem": True,
            "capabilities": {"drop": ["ALL"], "add": ["NET_BIND_SERVICE"]},
        },
        "resources": {"limits": {"cpu": "250m", "memory": "256Mi"}},
    }
    return container, pod_sec


@pytest.mark.parametrize(
    ("mutator", "expected_sev", "expected_substr"),
    [
        (
            lambda c, _p: c["securityContext"].__setitem__("privileged", True),
            "CRITICAL",
            "privileged",
        ),
        (
            lambda c, _p: c["securityContext"].__setitem__("procMount", "Unmasked"),
            "CRITICAL",
            "procMount",
        ),
        (
            lambda c, _p: c.__setitem__("ports", [{"hostPort": 8080}]),
            "CRITICAL",
            "hostPort",
        ),
        (
            lambda c, _p: c["securityContext"].__setitem__("runAsNonRoot", False),
            "HIGH",
            "runAsNonRoot",
        ),
        (
            lambda c, _p: c["securityContext"].__setitem__("runAsUser", 0),
            "HIGH",
            "UID/GID",
        ),
        (
            lambda c, _p: c["securityContext"].__setitem__("runAsUser", "0"),
            "HIGH",
            "UID/GID",
        ),
        (
            lambda c, _p: c["securityContext"].__setitem__("runAsUser", True),
            "HIGH",
            "UID/GID",
        ),
        (
            lambda c, _p: c["securityContext"].__setitem__("runAsGroup", 0),
            "HIGH",
            "UID/GID",
        ),
        (lambda _c, p: p.__setitem__("fsGroup", 0), "HIGH", "UID/GID"),
        (
            lambda _c, p: p.__setitem__("supplementalGroups", [10001, 0]),
            "HIGH",
            "UID/GID",
        ),
        (
            lambda c, _p: c["securityContext"].__setitem__(
                "allowPrivilegeEscalation", True
            ),
            "HIGH",
            "allowPrivilegeEscalation",
        ),
        (
            lambda c, _p: c["securityContext"].__setitem__(
                "readOnlyRootFilesystem", False
            ),
            "HIGH",
            "readOnlyRootFilesystem",
        ),
        (
            lambda c, _p: c["securityContext"].__setitem__(
                "capabilities", {"drop": ["NET_RAW"]}
            ),
            "HIGH",
            "capabilities",
        ),
        (
            lambda c, _p: c["securityContext"]["capabilities"].__setitem__(
                "add", ["SYS_ADMIN"]
            ),
            "HIGH",
            "capabilities",
        ),
        (
            lambda c, _p: c["securityContext"].__setitem__(
                "seccompProfile", {"type": "Unconfined"}
            ),
            "HIGH",
            "seccompProfile",
        ),
        (lambda _c, p: p.pop("seccompProfile"), "HIGH", "seccompProfile"),
    ],
)
def test_req065_isolated_container_security_checks(
    mutator: Any, expected_sev: str, expected_substr: str
) -> None:
    """REQ-065: Each Pod Security restricted container guard fires independently with exact severity/location."""
    clean_c, clean_p = _clean_container_and_pod()
    assert check_container_security("pod.yaml", 12, clean_c, clean_p) == []

    mutator(clean_c, clean_p)
    hits = check_container_security("pod.yaml", 12, clean_c, clean_p)
    assert len(hits) == 1
    assert hits[0].rule_id == "OPS-K8S-001"
    assert hits[0].severity == expected_sev
    assert hits[0].uri == "pod.yaml"
    assert hits[0].start_line == 12
    assert expected_substr in hits[0].message


@pytest.mark.parametrize(
    ("mutator", "expected_sev", "expected_substr"),
    [
        (lambda s: s.__setitem__("hostNetwork", True), "CRITICAL", "hostNetwork"),
        (lambda s: s.__setitem__("hostPID", True), "CRITICAL", "hostPID"),
        (lambda s: s.__setitem__("hostIPC", True), "CRITICAL", "hostIPC"),
        (
            lambda s: s.__setitem__(
                "volumes", [{"name": "h", "hostPath": {"path": "/etc"}}]
            ),
            "CRITICAL",
            "hostPath",
        ),
        (
            lambda s: s.__setitem__("automountServiceAccountToken", True),
            "HIGH",
            "automountServiceAccountToken",
        ),
        (
            lambda s: s.pop("automountServiceAccountToken"),
            "HIGH",
            "automountServiceAccountToken",
        ),
    ],
)
def test_req065_isolated_pod_level_security_checks(
    mutator: Any, expected_sev: str, expected_substr: str
) -> None:
    """REQ-065: Each pod-level host namespace, hostPath, and token automount guard fires independently."""
    base_spec: dict[str, Any] = {
        "automountServiceAccountToken": False,
        "volumes": [{"name": "tmp", "emptyDir": {}}],
    }
    assert check_pod_level_security("deploy.yaml", 7, "Deployment", base_spec) == []

    mutator(base_spec)
    hits = check_pod_level_security("deploy.yaml", 7, "Deployment", base_spec)
    assert len(hits) == 1
    assert hits[0].rule_id == "OPS-K8S-001"
    assert hits[0].severity == expected_sev
    assert hits[0].uri == "deploy.yaml"
    assert hits[0].start_line == 7
    assert "Deployment" in hits[0].message
    assert expected_substr in hits[0].message


def test_req065_isolated_helm_values_and_gitops_guards() -> None:
    """REQ-065: Isolated Helm values.yaml, Flux GitRepository, and env-label assertions."""
    clean_vals: dict[str, Any] = {
        "image": {
            "digest": "sha256:9aa9aff39303b33268917378585f1706cfec079a02aaabc6bf29c8df2cd5059d"
        },
        "podSecurityContext": {"runAsNonRoot": True, "runAsUser": 10001},
        "securityContext": {"runAsNonRoot": True, "runAsUser": 10001},
        "resources": {"limits": {"cpu": "200m", "memory": "256Mi"}},
    }
    assert audit_helm_values("values.yaml", clean_vals) == []
    assert audit_helm_values("values.yaml", {}) == []
    synth_vals = copy.deepcopy(clean_vals)
    synth_vals["image"] = {"digest": f"sha256:{'b' * 64}"}
    assert any(
        h.rule_id == "OPS-K8S-002" for h in audit_helm_values("values.yaml", synth_vals)
    )

    bad_img = copy.deepcopy(clean_vals)
    bad_img["image"] = {"digestSha256": "abc"}
    img_hits = audit_helm_values("values.yaml", bad_img)
    assert len(img_hits) == 1
    assert img_hits[0].rule_id == "OPS-K8S-002"
    assert img_hits[0].severity == "HIGH"
    assert img_hits[0].start_line == 1

    bad_sec = copy.deepcopy(clean_vals)
    bad_sec["securityContext"] = {"runAsNonRoot": False}
    sec_hits = audit_helm_values("values.yaml", bad_sec)
    assert len(sec_hits) == 1
    assert sec_hits[0].rule_id == "OPS-K8S-001"
    assert sec_hits[0].severity == "HIGH"

    bad_lim = copy.deepcopy(clean_vals)
    bad_lim["resources"] = {"limits": {"cpu": "200m", "memory": "0Mi"}}
    lim_hits = audit_helm_values("values.yaml", bad_lim)
    assert len(lim_hits) == 1
    assert lim_hits[0].rule_id == "OPS-K8S-002"
    assert lim_hits[0].severity == "MEDIUM"

    # Flux GitRepository pinned by commit / semver vs unpinned branch + custom env label
    flux_ok = (
        "apiVersion: source.toolkit.fluxcd.io/v1\n"
        "kind: GitRepository\n"
        "metadata:\n"
        "  name: r1\n"
        "spec:\n"
        "  ref:\n"
        '    commit: "a1b2c3d4e5f60718293a4b5c6d7e8f9a0b1c2d3e"\n'
        "---\n"
        "apiVersion: source.toolkit.fluxcd.io/v1\n"
        "kind: GitRepository\n"
        "metadata:\n"
        "  name: r2\n"
        "spec:\n"
        "  ref:\n"
        '    semver: "v1.2.3"\n'
        "---\n"
        "apiVersion: helm.toolkit.fluxcd.io/v2\n"
        "kind: HelmRelease\n"
        "metadata:\n"
        "  name: app-staging\n"
        "  labels:\n"
        "    ops-11x.tecno-consultores.com/environment: staging\n"
        "spec:\n"
        "  suspend: false\n"
    )
    assert (
        audit_k8s_manifest(Path("gitops/flux.yaml"), "gitops/flux.yaml", flux_ok) == []
    )
    flux_prod_name_spoof = flux_ok.replace("name: app-staging", "name: app-prod")
    assert any(
        f.rule_id == "OPS-K8S-003"
        for f in audit_k8s_manifest(
            Path("gitops/flux.yaml"), "gitops/flux.yaml", flux_prod_name_spoof
        )
    )

    flux_prod_label = (
        "apiVersion: helm.toolkit.fluxcd.io/v2\n"
        "kind: HelmRelease\n"
        "metadata:\n"
        "  name: app-staging\n"
        "  labels:\n"
        "    ops-11x.tecno-consultores.com/environment: production\n"
        "spec:\n"
        "  suspend: false\n"
    )
    p_hits = audit_k8s_manifest(
        Path("gitops/flux.yaml"), "gitops/flux.yaml", flux_prod_label
    )
    assert len(p_hits) == 1
    assert p_hits[0].rule_id == "OPS-K8S-003"
    assert p_hits[0].severity == "HIGH"


def test_req066_isolated_ai_rules_guards() -> None:
    """REQ-066: Isolated OPS-AI-001..003 port, listen-addr, virtual-key budget, and line assertions."""
    # Dict ports: published vs target vs loopback vs non-AI port
    compose_dict = (
        "services:\n"
        "  safe_loop:\n"
        f'    image: "ollama/ollama@{DIGEST_1}"\n'
        "    ports:\n"
        "      - target: 11434\n"
        "        published: 11434\n"
        '        host_ip: "127.0.0.1"\n'
        "  safe_non_ai:\n"
        f'    image: "nginx@{DIGEST_1}"\n'
        "    network_mode: host\n"
        "    ports:\n"
        "      - target: 9999\n"
        "        published: 9999\n"
        '        host_ip: "203.0.113.10"\n'
        "  bad_pub:\n"
        f'    image: "custom/x@{DIGEST_1}"\n'
        "    ports:\n"
        "      - target: 80\n"
        "        published: 11434\n"
        '        host_ip: "203.0.113.10"\n'
        "  bad_tgt:\n"
        f'    image: "custom/y@{DIGEST_1}"\n'
        "    ports:\n"
        "      - target: 8085\n"
        "        published: 9999\n"
        '        host_ip: "203.0.113.10"\n'
        "  bad_ipv6:\n"
        f'    image: "custom/z@{DIGEST_1}"\n'
        "    ports:\n"
        '      - "[2001:4860:4860::8888]:4000:4000"\n'
    )
    d_hits = audit_ai_compose(
        Path("docker-compose.yml"), "docker-compose.yml", compose_dict
    )
    assert len(d_hits) == 3
    assert all(h.rule_id == "OPS-AI-002" for h in d_hits)
    assert all(h.severity == "HIGH" for h in d_hits)
    assert len({h.start_line for h in d_hits}) == 3

    # Isolated AI config checks: listen_addr IPv6 wildcard, budget == 0, vkey budget <= 0, raw secret line
    listen_cfg = '{\n  "budget_usd_monthly": 100,\n  "listen_addr": "[::]:8085"\n}\n'
    l_hits = audit_ai_config(Path("bifrost.json"), "bifrost.json", listen_cfg)
    assert len(l_hits) == 1
    assert l_hits[0].rule_id == "OPS-AI-002"
    assert l_hits[0].severity == "HIGH"
    assert l_hits[0].start_line == 3

    zero_budget = '{"budget_usd_monthly": 0}'
    b_hits = audit_ai_config(Path("bifrost.json"), "bifrost.json", zero_budget)
    assert len(b_hits) == 1
    assert b_hits[0].rule_id == "OPS-AI-003"
    assert b_hits[0].severity == "HIGH"
    assert "budget_usd_monthly" in b_hits[0].message

    vk_bad = json.dumps(
        {
            "budget_usd_monthly": 100,
            "virtual_keys": [{"key_ref": "${K}", "budget_usd_monthly": -1}],
        }
    )
    vk_hits = audit_ai_config(Path("bifrost.json"), "bifrost.json", vk_bad)
    assert len(vk_hits) == 1
    assert vk_hits[0].rule_id == "OPS-AI-003"
    assert vk_hits[0].severity == "HIGH"
    assert "virtual_keys" in vk_hits[0].message

    sec_cfg = '{\n  "budget_usd_monthly": 100,\n  "api_key": "fake-secret-line-3"\n}\n'  # qa-secret-fixture-ok
    s_hits = audit_ai_config(Path("bifrost.json"), "bifrost.json", sec_cfg)
    assert len(s_hits) == 1
    assert s_hits[0].rule_id == "OPS-AI-003"
    assert s_hits[0].severity == "CRITICAL"
    assert s_hits[0].start_line == 3

    ll_hits = scan_litellm_lines("x.yml", "line1: ok\nproxy: litellm\n")
    assert len(ll_hits) == 1
    assert ll_hits[0].rule_id == "OPS-AI-001"
    assert ll_hits[0].severity == "CRITICAL"
    assert ll_hits[0].start_line == 2
    assert "Bifrost" in ll_hits[0].message
