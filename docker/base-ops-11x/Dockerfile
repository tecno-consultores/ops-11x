# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Tecno Consultores
# Hardened multi-stage image for sinfallas/base-ops-11x (REQ-044 / OPS-RULE-ZERO).
# Assembles pinned static Go/Rust CLI binaries + minimal Python (ansible-core / ansible-lint).

ARG BASE_IMAGE=sinfallas/base-python-uv@sha256:b7b2fe03853e3e26229d3f61bb0a92ccfae3251b450eb402cd5f9c57e0e530f7

FROM ${BASE_IMAGE} AS builder

USER root
SHELL ["/bin/bash", "-euo", "pipefail", "-c"]

ARG TARGETARCH=amd64
ARG OPENTOFU_VERSION=1.13.11
ARG TFLINT_VERSION=0.66.0
ARG SOPS_VERSION=3.13.3
ARG AGE_VERSION=1.4.0
ARG AGE_SHA256_AMD64=63d2f666efd5456eff86c956449ecb322f2b6eb6c5a5af4714ebb318650867cd
ARG AGE_SHA256_ARM64=2d6f8a8c3eb30f365103993601a71fce71e57eeccf6a4c43c42192f899eab436
ARG CONFTEST_VERSION=0.71.1
ARG TRIVY_VERSION=0.77.0
ARG RESTIC_VERSION=0.20.0
ARG COSIGN_VERSION=3.1.6
ARG SQUAWK_VERSION=2.75.0
ARG SQUAWK_SHA256_AMD64=def514307e277cb4cd3a9de2c5c7b8eb1b600d02466afe45266b55737a2d6cc0
ARG SQUAWK_SHA256_ARM64=75deab7c0b2982f6806fdde1ba03d7505d06d5c906e34793d985177351d48b77
ARG GITLEAKS_VERSION=8.30.1
ARG GREENMASK_VERSION=0.3.2
ARG GREENMASK_SHA256_AMD64=99cb64d6f42f897eee54b7c4a8251bd32e2d1201615152f8acf38e3b52640ed7
ARG GREENMASK_SHA256_ARM64=e8a9ea709d27ef762dcdfff3d25bb1559979148fd2649e7a2c9caffe7b6a79d
ARG ANSIBLE_CORE_VERSION=2.22.1
ARG ANSIBLE_LINT_VERSION=26.11.1
ARG ANSIBLE_COMMUNITY_GENERAL_VERSION=14.1.0
ARG ANSIBLE_COMMUNITY_DOCKER_VERSION=5.4.2
ARG OPS11X_VERSION=1.0.2

ENV TOOL_BIN_DIR=/opt/ops11x/bin \
    VENV_DIR=/opt/ops11x/venv \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    PYTHONDONTWRITEBYTECODE=1

RUN mkdir -p "${TOOL_BIN_DIR}" /tmp/ops-dl && \
    apt-get update && \
    apt-get install -y --no-install-recommends ca-certificates curl tar unzip bzip2 zstd git && \
    rm -rf /var/lib/apt/lists/*

# Install lockfile-pinned ansible-core, ansible-lint, and core ops-11x collections via uv --frozen (QA-DOCKER-LOCK-01).
COPY pyproject.toml uv.lock /opt/ops11x/
RUN UV_OFFLINE=0 UV_PROJECT_ENVIRONMENT="${VENV_DIR}" uv sync --project /opt/ops11x --frozen --no-install-project --no-cache && \
    "${VENV_DIR}/bin/ansible-galaxy" collection install \
      -p /opt/ops11x/ansible_collections \
      "community.general:==${ANSIBLE_COMMUNITY_GENERAL_VERSION}" \
      "community.docker:==${ANSIBLE_COMMUNITY_DOCKER_VERSION}"

# Assemble pinned static Go/Rust release binaries and verify upstream SHA-256 checksums (zero curl|sh).
ARG VERIFY_UPSTREAM_CHECKSUMS=1
RUN set -euo pipefail && \
    arch="${TARGETARCH}" && \
    trivy_arch="$([ "${arch}" = "arm64" ] && echo "ARM64" || echo "64bit")" && \
    gitleaks_arch="$([ "${arch}" = "arm64" ] && echo "arm64" || echo "x64")" && \
    squawk_arch="$([ "${arch}" = "arm64" ] && echo "arm64" || echo "x64")" && \
    conftest_arch="$([ "${arch}" = "arm64" ] && echo "arm64" || echo "x86_64")" && \
    verify_sha() { \
      local file="$1" sum_url="$2" pattern="$3"; \
      if [ "${VERIFY_UPSTREAM_CHECKSUMS}" = "1" ]; then \
        curl -fsSL "${sum_url}" -o /tmp/ops-dl/checksums.txt; \
        local expected; \
        expected="$(grep -E "${pattern}" /tmp/ops-dl/checksums.txt | awk '{print $1}' | head -n 1)"; \
        test -n "${expected}"; \
        printf '%s  %s\n' "${expected}" "${file}" | sha256sum -c -; \
      fi; \
    } && \
    verify_pinned_sha() { \
      local file="$1" expected="$2"; \
      test -n "${expected}"; \
      printf '%s  %s\n' "${expected}" "${file}" | sha256sum -c -; \
    } && \
    age_sha="$([ "${arch}" = "arm64" ] && echo "${AGE_SHA256_ARM64}" || echo "${AGE_SHA256_AMD64}")" && \
    squawk_sha="$([ "${arch}" = "arm64" ] && echo "${SQUAWK_SHA256_ARM64}" || echo "${SQUAWK_SHA256_AMD64}")" && \
    greenmask_sha="$([ "${arch}" = "arm64" ] && echo "${GREENMASK_SHA256_ARM64}" || echo "${GREENMASK_SHA256_AMD64}")" && \
    curl -fsSL "https://github.com/opentofu/opentofu/releases/download/v${OPENTOFU_VERSION}/tofu_${OPENTOFU_VERSION}_linux_${arch}.zip" -o /tmp/ops-dl/tofu.zip && \
    verify_sha /tmp/ops-dl/tofu.zip "https://github.com/opentofu/opentofu/releases/download/v${OPENTOFU_VERSION}/tofu_${OPENTOFU_VERSION}_SHA256SUMS" "tofu_${OPENTOFU_VERSION}_linux_${arch}\\.zip$" && \
    unzip -qo /tmp/ops-dl/tofu.zip tofu -d "${TOOL_BIN_DIR}" && \
    curl -fsSL "https://github.com/terraform-linters/tflint/releases/download/v${TFLINT_VERSION}/tflint_linux_${arch}.zip" -o /tmp/ops-dl/tflint.zip && \
    verify_sha /tmp/ops-dl/tflint.zip "https://github.com/terraform-linters/tflint/releases/download/v${TFLINT_VERSION}/checksums.txt" "tflint_linux_${arch}\\.zip$" && \
    unzip -qo /tmp/ops-dl/tflint.zip tflint -d "${TOOL_BIN_DIR}" && \
    curl -fsSL "https://github.com/getsops/sops/releases/download/v${SOPS_VERSION}/sops-v${SOPS_VERSION}.linux.${arch}" -o "${TOOL_BIN_DIR}/sops" && \
    verify_sha "${TOOL_BIN_DIR}/sops" "https://github.com/getsops/sops/releases/download/v${SOPS_VERSION}/sops-v${SOPS_VERSION}.checksums.txt" "sops-v${SOPS_VERSION}\\.linux\\.${arch}$" && \
    curl -fsSL "https://github.com/FiloSottile/age/releases/download/v${AGE_VERSION}/age-v${AGE_VERSION}-linux-${arch}.tar.gz" -o /tmp/ops-dl/age.tgz && \
    verify_pinned_sha /tmp/ops-dl/age.tgz "${age_sha}" && \
    tar -xzf /tmp/ops-dl/age.tgz --strip-components=1 -C "${TOOL_BIN_DIR}" age/age age/age-keygen && \
    curl -fsSL "https://github.com/open-policy-agent/conftest/releases/download/v${CONFTEST_VERSION}/conftest_${CONFTEST_VERSION}_Linux_${conftest_arch}.tar.gz" -o /tmp/ops-dl/conftest.tgz && \
    verify_sha /tmp/ops-dl/conftest.tgz "https://github.com/open-policy-agent/conftest/releases/download/v${CONFTEST_VERSION}/checksums.txt" "conftest_${CONFTEST_VERSION}_Linux_${conftest_arch}\\.tar\\.gz$" && \
    tar -xzf /tmp/ops-dl/conftest.tgz -C "${TOOL_BIN_DIR}" conftest && \
    curl -fsSL "https://github.com/aquasecurity/trivy/releases/download/v${TRIVY_VERSION}/trivy_${TRIVY_VERSION}_Linux-${trivy_arch}.tar.gz" -o /tmp/ops-dl/trivy.tgz && \
    verify_sha /tmp/ops-dl/trivy.tgz "https://github.com/aquasecurity/trivy/releases/download/v${TRIVY_VERSION}/trivy_${TRIVY_VERSION}_checksums.txt" "trivy_${TRIVY_VERSION}_Linux-${trivy_arch}\\.tar\\.gz$" && \
    tar -xzf /tmp/ops-dl/trivy.tgz -C "${TOOL_BIN_DIR}" trivy && \
    curl -fsSL "https://github.com/restic/restic/releases/download/v${RESTIC_VERSION}/restic_${RESTIC_VERSION}_linux_${arch}.bz2" -o /tmp/ops-dl/restic.bz2 && \
    verify_sha /tmp/ops-dl/restic.bz2 "https://github.com/restic/restic/releases/download/v${RESTIC_VERSION}/SHA256SUMS" "restic_${RESTIC_VERSION}_linux_${arch}\\.bz2$" && \
    bzip2 -dc /tmp/ops-dl/restic.bz2 > "${TOOL_BIN_DIR}/restic" && \
    curl -fsSL "https://github.com/sigstore/cosign/releases/download/v${COSIGN_VERSION}/cosign-linux-${arch}" -o "${TOOL_BIN_DIR}/cosign" && \
    verify_sha "${TOOL_BIN_DIR}/cosign" "https://github.com/sigstore/cosign/releases/download/v${COSIGN_VERSION}/cosign_checksums.txt" "cosign-linux-${arch}$" && \
    curl -fsSL "https://github.com/sbdchd/squawk/releases/download/v${SQUAWK_VERSION}/squawk-linux-${squawk_arch}" -o "${TOOL_BIN_DIR}/squawk" && \
    verify_pinned_sha "${TOOL_BIN_DIR}/squawk" "${squawk_sha}" && \
    curl -fsSL "https://github.com/gitleaks/gitleaks/releases/download/v${GITLEAKS_VERSION}/gitleaks_${GITLEAKS_VERSION}_linux_${gitleaks_arch}.tar.gz" -o /tmp/ops-dl/gitleaks.tgz && \
    verify_sha /tmp/ops-dl/gitleaks.tgz "https://github.com/gitleaks/gitleaks/releases/download/v${GITLEAKS_VERSION}/gitleaks_${GITLEAKS_VERSION}_checksums.txt" "gitleaks_${GITLEAKS_VERSION}_linux_${gitleaks_arch}\\.tar\\.gz$" && \
    tar -xzf /tmp/ops-dl/gitleaks.tgz -C "${TOOL_BIN_DIR}" gitleaks && \
    curl -fsSL "https://github.com/GreenmaskIO/greenmask/releases/download/v${GREENMASK_VERSION}/greenmask-linux-${arch}.tar.gz" -o /tmp/ops-dl/greenmask.tgz && \
    verify_pinned_sha /tmp/ops-dl/greenmask.tgz "${greenmask_sha}" && \
    tar -xzf /tmp/ops-dl/greenmask.tgz -C "${TOOL_BIN_DIR}" greenmask && \
    chmod 0755 "${TOOL_BIN_DIR}"/* && \
    sha256sum "${TOOL_BIN_DIR}"/* > /opt/ops11x/bin.sha256sums && \
    rm -rf /tmp/ops-dl

# Record pinned tool manifest for SBOM / fleet-sync parity.
RUN cat <<EOF > /opt/ops11x/tool-versions.json
{
  "schema_version": "1.0.0",
  "image": "sinfallas/base-ops-11x",
  "target_arch": "${TARGETARCH}",
  "tools": {
    "opentofu": "${OPENTOFU_VERSION}",
    "tflint": "${TFLINT_VERSION}",
    "sops": "${SOPS_VERSION}",
    "age": "${AGE_VERSION}",
    "conftest": "${CONFTEST_VERSION}",
    "trivy": "${TRIVY_VERSION}",
    "restic": "${RESTIC_VERSION}",
    "zstd": "debian-apt",
    "cosign": "${COSIGN_VERSION}",
    "squawk": "${SQUAWK_VERSION}",
    "gitleaks": "${GITLEAKS_VERSION}",
    "greenmask": "${GREENMASK_VERSION}",
    "ansible-core": "${ANSIBLE_CORE_VERSION}",
    "ansible-lint": "${ANSIBLE_LINT_VERSION}",
    "ops-11x": "${OPS11X_VERSION}"
  }
}
EOF

FROM ${BASE_IMAGE} AS runtime

USER root
SHELL ["/bin/bash", "-euo", "pipefail", "-c"]

LABEL org.opencontainers.image.title="sinfallas/base-ops-11x" \
      org.opencontainers.image.description="Hardened non-root ops-11x verification and IaC toolset" \
      org.opencontainers.image.licenses="MIT" \
      org.opencontainers.image.source="https://github.com/tecno-consultores/ops-11x"

RUN apt-get update && \
    apt-get upgrade -y --no-install-recommends && \
    apt-get install -y --no-install-recommends ca-certificates zstd openssh-client && \
    rm -rf /var/lib/apt/lists/* && \
    (getent group 10001 >/dev/null || groupadd -g 10001 opsgroup) && \
    (getent passwd 10001 >/dev/null || useradd -u 10001 -g 10001 -s /sbin/nologin -d /tmp opsuser)

COPY --from=builder --chown=root:10001 /opt/ops11x /opt/ops11x
RUN chmod -R go-w /opt/ops11x && chmod 0755 /opt/ops11x/bin/*

ENV HOME=/tmp \
    PATH="/opt/ops11x/bin:/opt/ops11x/venv/bin:${PATH}" \
    PYTHONDONTWRITEBYTECODE=1 \
    ANSIBLE_LOCAL_TEMP=/tmp/.ansible \
    ANSIBLE_COLLECTIONS_PATH=/opt/ops11x/ansible_collections \
    QA_OFFLINE=1

WORKDIR /app
USER 10001:10001

HEALTHCHECK --interval=60s --timeout=5s --retries=1 CMD ["python3", "-c", "import json; json.load(open('/opt/ops11x/tool-versions.json'))"]

ENTRYPOINT ["/bin/bash"]
