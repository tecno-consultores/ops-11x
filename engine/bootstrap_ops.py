# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Tecno Consultores
"""REQ-033, REQ-035, REQ-100: Local workspace ops-11x blueprint hydrator (dry_run default, 0 prod overwrites)."""

from __future__ import annotations

import argparse
import hashlib
import re
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from engine._cli_ux import (
    EXIT_CODES_HELP,
    CliOutcome,
    add_dual_ux_flags,
    build_envelope,
    emit_dual_output,
)
from engine._fs_safe import write_regular_nofollow_text

_SLUG_RE = re.compile(r"^[a-z0-9][a-z0-9-]{1,62}$")
_PROVIDERS = frozenset({"ssh_existing", "proxmox", "aws", "azure"})
_PROFILES = frozenset({"gitlab_registry", "ghcr", "zot", "zero_registry_zstd"})
_FORGES = frozenset({"gitlab_ci", "github_actions"})
_CI_MODES = frozenset({"standalone", "include"})
_CLOUD_PROVIDERS = frozenset({"aws", "azure"})
_CHECKOUT_SHA = "actions/checkout@fbc6f3992d24b796d5a048ff273f7fcc4a7b6c09 # v5.1.0"
_BUILDX_SHA = (
    "docker/setup-buildx-action@8d2750c68a42422c14e847fe6c8ac0403b4cbd6f # v3.12.0"
)
_UPLOAD_ART_SHA = (
    "actions/upload-artifact@ea165f8d65b6e75b540449e92b4886f43607fa02 # v4.6.2"
)
_DOWNLOAD_ART_SHA = (
    "actions/download-artifact@d3f86a106a0bac45b974a628896c90dbdf5c8093 # v4.3.0"
)
_OPS_TEMPLATES_WF = "tecno-consultores/ops-11x-templates/.github/workflows"
_OPS_TEMPLATES_SHA = "8bd019f000000000000000000000000000000000 # v2.1.0"
_BASH_IMG = "sinfallas/base-ops-11x:2.1.1@sha256:8b5751ca67ca731d7453166fa0b7cbff49d5494f235ea322b2f652d86962d849"
_BUILDKIT_IMG = "moby/buildkit@sha256:806a47f64ca083ba5729962932a9a5221cce2caf09948e20e671161835091f0c"

_GITLAB_INCLUDE_MAP: dict[str, tuple[str, str]] = {
    "gitlab_registry": (
        "profile-a-gitlab-registry.yml",
        ".ops11x_build_profile_a_registry",
    ),
    "ghcr": ("profile-a-gitlab-registry.yml", ".ops11x_build_profile_a_registry"),
    "zot": ("profile-b-zot-registry.yml", ".ops11x_build_profile_b_zot"),
    "zero_registry_zstd": (
        "profile-c-zero-registry-zstd.yml",
        ".ops11x_build_profile_c_zstd",
    ),
}
_GITLAB_TARGET_IMAGES: dict[str, str] = {
    "gitlab_registry": "${CI_REGISTRY_IMAGE}:${CI_COMMIT_SHORT_SHA}",
    "ghcr": "${OPS11X_IMAGE_NAME}:${CI_COMMIT_SHORT_SHA}",
    "zot": "${OPS11X_ZOT_REGISTRY}/${OPS11X_APP_SLUG}:${CI_COMMIT_SHORT_SHA}",
}
_GITHUB_INCLUDE_MAP: dict[str, str] = {
    "gitlab_registry": "profile-a-ghcr.yml",
    "ghcr": "profile-a-ghcr.yml",
    "zot": "profile-b-zot.yml",
    "zero_registry_zstd": "profile-c-zero-registry-zstd.yml",
}


class BootstrapError(ValueError):
    """Raised fail-closed when bootstrap parameters or target paths violate security guards."""


@dataclass(frozen=True)
class BootstrapOptions:
    """Bounded parameter object for workspace bootstrap hydration."""

    client: str
    provider: str = "ssh_existing"
    profile: str = "gitlab_registry"
    forge: str = "gitlab_ci"
    ci_mode: str = "standalone"
    dry_run: bool = True
    write_examples_on_conflict: bool = False


def _sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _provisioner_for(provider: str) -> str:
    if provider == "proxmox":
        return "mcp-proxmox-rest"
    if provider in _CLOUD_PROVIDERS:
        return "opentofu"
    return "ssh_existing"


def _validate_choice(value: str, allowed: frozenset[str], label: str) -> None:
    if value not in allowed:
        raise BootstrapError(f"Unsupported {label}: {value!r}")


def _validate_inputs(opts: BootstrapOptions) -> None:
    if not _SLUG_RE.fullmatch(opts.client):
        raise BootstrapError("client must be a lowercase slug (2..63 chars)")
    for value, allowed, label in (
        (opts.provider, _PROVIDERS, "provider"),
        (opts.profile, _PROFILES, "profile"),
        (opts.forge, _FORGES, "forge"),
        (opts.ci_mode, _CI_MODES, "ci_mode"),
    ):
        _validate_choice(value, allowed, label)


def _render_topology(client: str, provider: str, profile: str) -> str:
    registry_line = (
        f'  registry_host: "registry.{client}.internal"\n' if profile == "zot" else ""
    )
    spec_block = (
        "    spec:\n      cpu: 4\n      ram_mb: 8192\n      disk_gb: 80\n      vlan: 30\n"
        if provider != "ssh_existing"
        else ""
    )
    prov_comment = (
        "# Provisioner: @sinfallas/mcp-proxmox-rest v2.2.0 (zero OpenTofu Proxmox files)\n"
        if provider == "proxmox"
        else ""
    )
    return (
        f"{prov_comment}"
        'schema_version: "2.0"\n'
        f'client: "{client}"\n'
        'environment: "production"\n'
        f'provider: "{provider}"\n'
        'topology_mode: "separated"\n'
        "deploy_trigger:\n"
        '  mode: "ssh_forced_command"\n'
        '  protected_branch: "main"\n'
        "  require_manual_gate: true\n"
        "artifact_delivery:\n"
        f'  profile: "{profile}"\n'
        f"{registry_line}"
        "  require_qa11x_verdict: false\n"
        "proxy:\n"
        '  engine: "traefik"\n'
        '  tls_mode: "internal"\n'
        '  traefik_provider_mode: "file_provider"\n'
        "  oshp_headers: true\n"
        "backup:\n"
        '  engine: "restic"\n'
        f'  target: "sftp://backup.internal/backups/{client}"\n'
        '  verify_restore_cron: "0 4 * * 0"\n'
        '  logical_dump: "pg_dump"\n'
        "  sops_encrypted: true\n"
        "nodes:\n"
        '  - name: "app-prod-01"\n'
        '    address: "10.30.0.10"\n'
        '    ssh_user: "ops-deploy"\n'
        "    ssh_port: 22\n"
        "    stateful: true\n"
        '    roles: ["target_host", "traefik", "postgres17"]\n'
        f"{spec_block}"
    )


def _render_gitlab_ci_include(client: str, profile: str) -> str:
    comp, build_tpl = _GITLAB_INCLUDE_MAP[profile]
    return (
        "stages:\n"
        "  - build\n"
        "  - deploy\n"
        "include:\n"
        '  - project: "ops-11x-templates/gitlab-cd-components"\n'
        '    ref: "v2.1.0"\n'
        "    file:\n"
        f'      - "{comp}"\n'
        '      - "deploy-ssh-forced-command.yml"\n'
        "variables:\n"
        f'  OPS11X_APP_SLUG: "{client}"\n'
        '  REQUIRE_QA11X_VERDICT: "false"\n'
        "build_immutable:\n"
        f"  extends: {build_tpl}\n"
        "deploy_production:\n"
        "  extends: .ops11x_deploy_ssh_forced_command\n"
        "  needs:\n"
        "    - job: build_immutable\n"
        "      artifacts: true\n"
    )


def _gitlab_build_lines(profile: str) -> tuple[str, str]:
    if profile == "zero_registry_zstd":
        build = (
            '      buildctl-daemonless.sh build --frontend dockerfile.v0 --local context=. --local dockerfile=. --output "type=oci,dest=image.oci.tar" --metadata-file build-metadata.json\n'
            '      digest="$(sed -nE \'s/.*"containerimage\\.digest"[[:space:]]*:[[:space:]]*"(sha256:[a-f0-9]{64})".*/\\1/p\' build-metadata.json | head -n 1)"\n'
            '      test -n "${digest}"\n'
            "      zstd -T0 -3 -f image.oci.tar -o image.oci.tar.zst\n"
            "      arch_sha=\"$(sha256sum image.oci.tar.zst | awk '{print $1}')\"\n"
            '      printf \'OPS11X_IMAGE_DIGEST=%s\\nOPS11X_ARCHIVE_SHA256=sha256:%s\\n\' "${digest}" "${arch_sha}" > ops11x-artifact.env\n'
        )
        deploy = (
            '      [[ "${OPS11X_ARCHIVE_SHA256}" =~ ^sha256:[a-f0-9]{64}$ ]]\n'
            '      ssh -i "${OPS11X_DEPLOY_SSH_KEY_FILE}" -o IdentitiesOnly=yes -o StrictHostKeyChecking=yes -o UserKnownHostsFile="${OPS11X_KNOWN_HOSTS_FILE}" -p "${OPS11X_SSH_PORT:-22}" "ops-deploy@${OPS11X_TARGET_HOST}" "deploy-zstd ${OPS11X_APP_SLUG} ${OPS11X_IMAGE_DIGEST} ${OPS11X_ARCHIVE_SHA256}" < image.oci.tar.zst\n'
        )
        return build, deploy
    target_img = _GITLAB_TARGET_IMAGES[profile]
    build = (
        f'      buildctl-daemonless.sh build --frontend dockerfile.v0 --local context=. --local dockerfile=. --output "type=image,name={target_img},push=true" --metadata-file build-metadata.json\n'
        '      digest="$(sed -nE \'s/.*"containerimage\\.digest"[[:space:]]*:[[:space:]]*"(sha256:[a-f0-9]{64})".*/\\1/p\' build-metadata.json | head -n 1)"\n'
        '      test -n "${digest}"\n'
        "      printf 'OPS11X_IMAGE_DIGEST=%s\\n' \"${digest}\" > ops11x-artifact.env\n"
    )
    deploy = '      ssh -i "${OPS11X_DEPLOY_SSH_KEY_FILE}" -o IdentitiesOnly=yes -o StrictHostKeyChecking=yes -o UserKnownHostsFile="${OPS11X_KNOWN_HOSTS_FILE}" -p "${OPS11X_SSH_PORT:-22}" "ops-deploy@${OPS11X_TARGET_HOST}" "deploy ${OPS11X_APP_SLUG} ${OPS11X_IMAGE_DIGEST}"\n'
    return build, deploy


def _render_gitlab_ci_standalone(client: str, profile: str) -> str:
    build_lines, deploy_lines = _gitlab_build_lines(profile)
    extra_art = (
        "    paths:\n      - image.oci.tar.zst\n"
        if profile == "zero_registry_zstd"
        else ""
    )
    return (
        "# Self-contained ops-11x v2.1.0 GitLab CI pipeline (REQ-100 standalone mode)\n"
        "stages:\n"
        "  - build\n"
        "  - deploy\n"
        "variables:\n"
        f'  OPS11X_APP_SLUG: "{client}"\n'
        f'  OPS11X_ARTIFACT_PROFILE: "{profile}"\n'
        '  DOCKER_BUILDKIT: "1"\n'
        "build_immutable:\n"
        "  stage: build\n"
        "  image:\n"
        f'    name: "{_BUILDKIT_IMG}"\n'
        '    entrypoint: [""]\n'
        "  script:\n"
        "    - |\n"
        "      set -euo pipefail\n"
        f"{build_lines}"
        "  artifacts:\n"
        f"{extra_art}"
        "    reports:\n"
        "      dotenv: ops11x-artifact.env\n"
        "    expire_in: 7 days\n"
        "deploy_production:\n"
        "  stage: deploy\n"
        f'  image: "{_BASH_IMG}"\n'
        "  needs:\n"
        "    - job: build_immutable\n"
        "      artifacts: true\n"
        "  rules:\n"
        "    - if: '$CI_COMMIT_REF_PROTECTED == \"true\"'\n"
        "      when: manual\n"
        "      allow_failure: false\n"
        "  script:\n"
        "    - |\n"
        "      set -euo pipefail\n"
        '      [[ "${OPS11X_IMAGE_DIGEST}" =~ ^sha256:[a-f0-9]{64}$ ]]\n'
        f"{deploy_lines}"
    )


def _github_include_build_job(client: str, profile: str) -> str:
    wf_file = _GITHUB_INCLUDE_MAP[profile]
    uses_ref = f"{_OPS_TEMPLATES_WF}/{wf_file}@{_OPS_TEMPLATES_SHA}"
    if profile == "zot":
        return (
            "  build:\n"
            f"    uses: {uses_ref}\n"
            "    with:\n"
            f'      zot_registry_host: "registry.{client}.internal"\n'
            f'      image_repo: "{client}"\n'
            "    secrets:\n"
            "      ZOT_USERNAME: ${{ secrets.ZOT_USERNAME }}\n"
            "      ZOT_PASSWORD: ${{ secrets.ZOT_PASSWORD }}\n"
        )
    if profile == "zero_registry_zstd":
        return (
            f'  build:\n    uses: {uses_ref}\n    with:\n      app_slug: "{client}"\n'
        )
    return (
        "  build:\n"
        "    permissions:\n"
        "      contents: read\n"
        "      packages: write\n"
        f"    uses: {uses_ref}\n"
        "    with:\n"
        f'      image_name: "ghcr.io/example-org/{client}"\n'
    )


def _github_include_deploy_job(opts: BootstrapOptions) -> str:
    if opts.profile == "zero_registry_zstd":
        action = "deploy-zstd"
        zstd_inputs = (
            "      archive_sha256: ${{ needs.build.outputs.archive_sha256 }}\n"
            "      artifact_name: ${{ needs.build.outputs.artifact_name }}\n"
        )
    else:
        action = "deploy"
        zstd_inputs = ""
    if opts.provider == "proxmox":
        runs_on_mode = "lan_self_hosted"
        lan_input = f'      lan_runner_label: "{opts.client}-lan"\n'
    else:
        runs_on_mode = "cloud_hosted"
        lan_input = ""
    deploy_ref = (
        f"{_OPS_TEMPLATES_WF}/deploy-ssh-forced-command.yml@{_OPS_TEMPLATES_SHA}"
    )
    return (
        "  deploy_production:\n"
        "    needs: [build]\n"
        f"    uses: {deploy_ref}\n"
        "    with:\n"
        f'      action: "{action}"\n'
        f'      app_slug: "{opts.client}"\n'
        "      image_digest: ${{ needs.build.outputs.image_digest }}\n"
        f"{zstd_inputs}"
        "      target_host: ${{ vars.OPS11X_TARGET_HOST }}\n"
        '      ssh_port: "22"\n'
        f'      runs_on_mode: "{runs_on_mode}"\n'
        f"{lan_input}"
        "    secrets:\n"
        "      OPS11X_DEPLOY_SSH_KEY: ${{ secrets.OPS11X_DEPLOY_SSH_KEY }}\n"
        "      OPS11X_KNOWN_HOSTS: ${{ secrets.OPS11X_KNOWN_HOSTS }}\n"
    )


def _render_github_include(opts: BootstrapOptions) -> str:
    return (
        "# Reusable ops-11x v2.1.0 GitHub Actions caller workflow (REQ-099 / REQ-100)\n"
        "name: ops-11x-deploy\n"
        "on:\n"
        "  push:\n"
        "    branches: [main]\n"
        "  workflow_dispatch: {}\n"
        "permissions:\n"
        "  contents: read\n"
        "jobs:\n"
        f"{_github_include_build_job(opts.client, opts.profile)}"
        f"{_github_include_deploy_job(opts)}"
    )


def _github_build_step(profile: str) -> tuple[str, str]:
    if profile == "zero_registry_zstd":
        build_cmd = (
            '          docker buildx build --output "type=oci,dest=image.oci.tar" --metadata-file build-metadata.json -- .\n'
            '          digest="$(sed -nE \'s/.*"containerimage\\.digest"[[:space:]]*:[[:space:]]*"(sha256:[a-f0-9]{64})".*/\\1/p\' build-metadata.json | head -n 1)"\n'
            '          [[ "${digest}" =~ ^sha256:[a-f0-9]{64}$ ]]\n'
            "          zstd -T0 -3 -f image.oci.tar -o image.oci.tar.zst\n"
            "          arch_sha=\"$(sha256sum image.oci.tar.zst | awk '{print $1}')\"\n"
            '          printf \'image_digest=%s\\narchive_sha256=sha256:%s\\n\' "${digest}" "${arch_sha}" >> "${GITHUB_OUTPUT}"\n'
            f"      - uses: {_UPLOAD_ART_SHA}\n"
            "        with:\n"
            "          name: ops11x-oci-zstd\n"
            "          path: image.oci.tar.zst\n"
            "          retention-days: 7\n"
        )
        deploy_steps = (
            f"      - uses: {_DOWNLOAD_ART_SHA}\n"
            "        with:\n"
            "          name: ops11x-oci-zstd\n"
            "      - run: |\n"
            "          set -euo pipefail\n"
            '          [[ "${OPS11X_IMAGE_DIGEST}" =~ ^sha256:[a-f0-9]{64}$ ]]\n'
            '          [[ "${OPS11X_ARCHIVE_SHA256}" =~ ^sha256:[a-f0-9]{64}$ ]]\n'
            '          tmp_ssh="$(mktemp -d)"\n'
            "          trap 'rm -rf \"${tmp_ssh}\"' EXIT INT TERM\n"
            '          chmod 0700 "${tmp_ssh}" && umask 0077\n'
            '          printf \'%s\\n\' "${OPS11X_DEPLOY_SSH_KEY}" > "${tmp_ssh}/id_deploy"\n'
            '          printf \'%s\\n\' "${OPS11X_KNOWN_HOSTS}" > "${tmp_ssh}/known_hosts"\n'
            '          ssh -i "${tmp_ssh}/id_deploy" -o IdentitiesOnly=yes -o StrictHostKeyChecking=yes -o UserKnownHostsFile="${tmp_ssh}/known_hosts" -p "${OPS11X_SSH_PORT}" "ops-deploy@${OPS11X_TARGET_HOST}" "deploy-zstd ${OPS11X_APP_SLUG} ${OPS11X_IMAGE_DIGEST} ${OPS11X_ARCHIVE_SHA256}" < image.oci.tar.zst\n'
        )
        return build_cmd, deploy_steps
    build_cmd = (
        '          printf \'%s\' "${REGISTRY_TOKEN}" | docker login "${REGISTRY_HOST}" -u "${REGISTRY_USER}" --password-stdin\n'
        '          docker buildx build --tag "${IMAGE_NAME}:${COMMIT_SHA::12}" --metadata-file build-metadata.json --push -- .\n'
        '          digest="$(sed -nE \'s/.*"containerimage\\.digest"[[:space:]]*:[[:space:]]*"(sha256:[a-f0-9]{64})".*/\\1/p\' build-metadata.json | head -n 1)"\n'
        '          [[ "${digest}" =~ ^sha256:[a-f0-9]{64}$ ]]\n'
        '          printf \'image_digest=%s\\n\' "${digest}" >> "${GITHUB_OUTPUT}"\n'
    )
    deploy_steps = (
        "      - run: |\n"
        "          set -euo pipefail\n"
        '          [[ "${OPS11X_IMAGE_DIGEST}" =~ ^sha256:[a-f0-9]{64}$ ]]\n'
        '          tmp_ssh="$(mktemp -d)"\n'
        "          trap 'rm -rf \"${tmp_ssh}\"' EXIT INT TERM\n"
        '          chmod 0700 "${tmp_ssh}" && umask 0077\n'
        '          printf \'%s\\n\' "${OPS11X_DEPLOY_SSH_KEY}" > "${tmp_ssh}/id_deploy"\n'
        '          printf \'%s\\n\' "${OPS11X_KNOWN_HOSTS}" > "${tmp_ssh}/known_hosts"\n'
        '          ssh -i "${tmp_ssh}/id_deploy" -o IdentitiesOnly=yes -o StrictHostKeyChecking=yes -o UserKnownHostsFile="${tmp_ssh}/known_hosts" -p "${OPS11X_SSH_PORT}" "ops-deploy@${OPS11X_TARGET_HOST}" "deploy ${OPS11X_APP_SLUG} ${OPS11X_IMAGE_DIGEST}"\n'
    )
    return build_cmd, deploy_steps


def _render_github_workflow(opts: BootstrapOptions) -> str:
    if opts.ci_mode == "include":
        return _render_github_include(opts)
    deploy_runner = (
        f"[self-hosted, {opts.client}-lan]"
        if opts.provider == "proxmox"
        else "ubuntu-24.04"
    )
    build_cmd, deploy_steps = _github_build_step(opts.profile)
    is_zstd = opts.profile == "zero_registry_zstd"
    extra_out = (
        "      archive_sha256: ${{ steps.build.outputs.archive_sha256 }}\n"
        if is_zstd
        else ""
    )
    extra_env = (
        "      OPS11X_ARCHIVE_SHA256: ${{ needs.build.outputs.archive_sha256 }}\n"
        if is_zstd
        else ""
    )
    return (
        "# Self-contained ops-11x v2.1.0 GitHub Actions CD workflow (REQ-099 / REQ-100)\n"
        "name: ops-11x-deploy\n"
        "on:\n"
        "  push:\n"
        "    branches: [main]\n"
        "  workflow_dispatch: {}\n"
        "permissions:\n"
        "  contents: read\n"
        "jobs:\n"
        "  build:\n"
        "    runs-on: ubuntu-24.04\n"
        "    timeout-minutes: 20\n"
        "    permissions:\n"
        "      contents: read\n"
        "      packages: write\n"
        "    outputs:\n"
        "      image_digest: ${{ steps.build.outputs.image_digest }}\n"
        f"{extra_out}"
        "    env:\n"
        f'      OPS11X_ARTIFACT_PROFILE: "{opts.profile}"\n'
        f'      OPS11X_APP_SLUG: "{opts.client}"\n'
        "    steps:\n"
        f"      - uses: {_CHECKOUT_SHA}\n"
        "        with:\n"
        "          persist-credentials: false\n"
        f"      - uses: {_BUILDX_SHA}\n"
        "      - id: build\n"
        "        env:\n"
        "          IMAGE_NAME: ${{ vars.OPS11X_IMAGE_NAME }}\n"
        "          REGISTRY_HOST: ${{ vars.OPS11X_REGISTRY_HOST || 'ghcr.io' }}\n"
        "          REGISTRY_USER: ${{ github.actor }}\n"
        "          REGISTRY_TOKEN: ${{ secrets.GITHUB_TOKEN }}\n"
        "          COMMIT_SHA: ${{ github.sha }}\n"
        "        run: |\n"
        "          set -euo pipefail\n"
        f"{build_cmd}"
        "  deploy_production:\n"
        "    needs: [build]\n"
        f"    runs-on: {deploy_runner}\n"
        "    environment: production\n"
        "    timeout-minutes: 10\n"
        "    env:\n"
        f'      OPS11X_APP_SLUG: "{opts.client}"\n'
        "      OPS11X_IMAGE_DIGEST: ${{ needs.build.outputs.image_digest }}\n"
        f"{extra_env}"
        "      OPS11X_TARGET_HOST: ${{ vars.OPS11X_TARGET_HOST }}\n"
        "      OPS11X_SSH_PORT: ${{ vars.OPS11X_SSH_PORT || '22' }}\n"
        "      OPS11X_DEPLOY_SSH_KEY: ${{ secrets.OPS11X_DEPLOY_SSH_KEY }}\n"
        "      OPS11X_KNOWN_HOSTS: ${{ secrets.OPS11X_KNOWN_HOSTS }}\n"
        "    steps:\n"
        f"{deploy_steps}"
    )


def _render_ci_entry(opts: BootstrapOptions) -> tuple[str, str]:
    if opts.forge == "github_actions":
        return (
            ".github/workflows/ops-11x-deploy.yml",
            _render_github_workflow(opts),
        )
    if opts.ci_mode == "include":
        return (".gitlab-ci.yml", _render_gitlab_ci_include(opts.client, opts.profile))
    return (".gitlab-ci.yml", _render_gitlab_ci_standalone(opts.client, opts.profile))


def _render_backend_tf(opts: BootstrapOptions) -> tuple[str, str] | None:
    if opts.provider not in _CLOUD_PROVIDERS:
        return None
    if opts.forge == "gitlab_ci":
        return (
            "opentofu/backend-gitlab.tf",
            "terraform {\n"
            '  required_version = ">= 1.8.0"\n'
            '  backend "http" {\n'
            '    lock_method    = "POST"\n'
            '    unlock_method  = "DELETE"\n'
            "    retry_wait_min = 5\n"
            "  }\n"
            "}\n",
        )
    if opts.provider == "aws":
        return (
            "opentofu/backend-s3.tf",
            "terraform {\n"
            '  required_version = ">= 1.8.0"\n'
            '  backend "s3" {\n'
            "    encrypt      = true\n"
            "    use_lockfile = true\n"
            "  }\n"
            "}\n",
        )
    return (
        "opentofu/backend-azurerm.tf",
        "terraform {\n"
        '  required_version = ">= 1.8.0"\n'
        '  backend "azurerm" {\n'
        "    use_oidc = true\n"
        "  }\n"
        "}\n",
    )


def _render_compose_prod(client: str) -> str:
    return (
        "services:\n"
        f"  {client}-app:\n"
        '    image: "${OPS11X_APP_IMAGE_REPO:?required}@${OPS11X_IMAGE_DIGEST:?required}"\n'
        '    user: "10001:10001"\n'
        "    read_only: true\n"
        "    cap_drop:\n"
        "      - ALL\n"
        "    security_opt:\n"
        "      - no-new-privileges:true\n"
        "    networks:\n"
        "      - app_internal\n"
        "networks:\n"
        "  app_internal:\n"
        "    internal: true\n"
    )


def _build_templates(opts: BootstrapOptions) -> list[tuple[str, str]]:
    items: list[tuple[str, str]] = [
        (
            "client-topology.yaml",
            _render_topology(opts.client, opts.provider, opts.profile),
        ),
        ("docker-compose.prod.yml", _render_compose_prod(opts.client)),
        _render_ci_entry(opts),
    ]
    backend = _render_backend_tf(opts)
    if backend is not None:
        items.append(backend)
    return items


def _is_unsafe_rel(rel: str) -> bool:
    rel_path = Path(rel)
    return ".." in rel_path.parts or rel_path.is_absolute()


def _assert_no_symlink_parts(root: Path, rel: str) -> Path:
    probe = root
    for part in Path(rel).parts:
        probe = probe / part
        if probe.is_symlink():
            raise BootstrapError(f"Symlink target forbidden: {rel}")
    return probe


def _safe_target_file(root: Path, rel: str) -> Path:
    if _is_unsafe_rel(rel):
        raise BootstrapError(f"Path traversal forbidden: {rel}")
    candidate = _assert_no_symlink_parts(root, rel)
    resolved = candidate.resolve()
    if resolved != root and root not in resolved.parents:
        raise BootstrapError(f"Target escapes confined workspace root: {rel}")
    return candidate


def _assert_valid_target_dir(target_dir: Path) -> Path:
    if target_dir.is_symlink():
        raise BootstrapError(f"Invalid target directory: {target_dir}")
    if target_dir.exists() and not target_dir.is_dir():
        raise BootstrapError(f"Invalid target directory: {target_dir}")
    return target_dir.resolve()


def _write_nofollow(target: Path, content: str) -> None:
    try:
        write_regular_nofollow_text(target, content, mode=0o644)
    except ValueError as exc:
        raise BootstrapError(str(exc)) from exc


def _write_conflict_entry(
    root: Path, rel: str, content: str, opts: BootstrapOptions
) -> dict[str, Any]:
    entry: dict[str, Any] = {
        "path": rel,
        "status": "skipped_existing",
        "sha256": _sha256_text(content),
    }
    if opts.write_examples_on_conflict:
        example_rel = f"{rel}.ops-11x.example"
        sidecar = _safe_target_file(root, example_rel)
        _write_nofollow(sidecar, content)
        entry["example_path"] = example_rel
    return entry


def _write_single_entry(
    root: Path, rel: str, content: str, opts: BootstrapOptions
) -> dict[str, Any]:
    target = _safe_target_file(root, rel)
    digest = _sha256_text(content)
    exists = target.exists()
    if opts.dry_run:
        status = "would_skip_existing" if exists else "would_create"
        return {"path": rel, "status": status, "sha256": digest}
    if exists:
        return _write_conflict_entry(root, rel, content, opts)
    _write_nofollow(target, content)
    return {"path": rel, "status": "created", "sha256": digest}


def bootstrap_workspace(target_dir: Path, opts: BootstrapOptions) -> dict[str, Any]:
    """Hydrate starter ops-11x configs safely without overwriting production files (REQ-035/REQ-100)."""
    _validate_inputs(opts)
    root = _assert_valid_target_dir(target_dir)
    if not opts.dry_run:
        root.mkdir(parents=True, exist_ok=True)
    actions = [
        _write_single_entry(root, rel, body, opts)
        for rel, body in _build_templates(opts)
    ]
    return {
        "schema_version": "2.0.0",
        "dry_run": opts.dry_run,
        "client": opts.client,
        "provider": opts.provider,
        "provisioner": _provisioner_for(opts.provider),
        "profile": opts.profile,
        "forge": opts.forge,
        "ci_mode": opts.ci_mode,
        "files": actions,
    }


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Hydrate ops-11x starter blueprints",
        epilog=EXIT_CODES_HELP,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("--target", required=True, help="Target workspace directory")
    parser.add_argument("--client", required=True, help="Lowercase client slug")
    parser.add_argument("--provider", default="ssh_existing")
    parser.add_argument("--profile", default="gitlab_registry")
    parser.add_argument(
        "--forge", choices=("gitlab_ci", "github_actions"), default="gitlab_ci"
    )
    parser.add_argument(
        "--ci-mode", choices=("standalone", "include"), default="standalone"
    )
    parser.add_argument("--apply", action="store_true", help="Write missing files")
    parser.add_argument("--write-examples", action="store_true")
    add_dual_ux_flags(parser)
    return parser


def main(argv: list[str] | None = None) -> int:
    """CLI entrypoint for local workspace blueprint hydration."""
    args = _build_parser().parse_args(argv)
    opts = BootstrapOptions(
        client=args.client,
        provider=args.provider,
        profile=args.profile,
        forge=args.forge,
        ci_mode=args.ci_mode,
        dry_run=not args.apply,
        write_examples_on_conflict=args.write_examples,
    )
    try:
        out = bootstrap_workspace(Path(args.target), opts)
    except (BootstrapError, OSError) as exc:
        err = {
            "status": "ERROR",
            "diagnostic_code": "OPS-BOOT-001",
            "error": str(exc),
            "remediation": "Use a valid lowercase client slug, provider, profile, forge, ci_mode, and local directory.",
        }
        env = build_envelope(
            "engine.bootstrap_ops",
            CliOutcome("ERROR", 2, "OPS-BOOT-001", err["remediation"]),
            err,
        )
        emit_dual_output(
            human_mode=args.human, envelope=env, raw_payload=err, stream=sys.stderr
        )
        return 2
    env = build_envelope(
        "engine.bootstrap_ops",
        CliOutcome(
            "PASS",
            0,
            "OPS-BOOT-000",
            "" if args.apply else "Pass --apply to create missing starter files.",
        ),
        out,
    )
    emit_dual_output(human_mode=args.human, envelope=env, raw_payload=out)
    return 0


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
