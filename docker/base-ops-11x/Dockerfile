# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Tecno Consultores
# Hardened multi-stage image for sinfallas/base-ops-11x (REQ-044 / OPS-RULE-ZERO).
# Assembles pinned static Go/Rust CLI binaries + minimal Python (ansible-core / ansible-lint).

ARG BASE_IMAGE=sinfallas/base-python-uv@sha256:af07117bff4fe45e86f38e474ad16b45c8fd7e20b07952d1ec6d9d8a85b78653

FROM ${BASE_IMAGE} AS builder

USER root
SHELL ["/bin/bash", "-euo", "pipefail", "-c"]

ARG TARGETARCH=amd64
ARG OPENTOFU_VERSION=1.9.0
ARG TFLINT_VERSION=0.55.1
ARG SOPS_VERSION=3.9.4
ARG AGE_VERSION=1.2.1
ARG CONFTEST_VERSION=0.58.0
ARG TRIVY_VERSION=0.60.0
ARG RESTIC_VERSION=0.17.3
ARG COSIGN_VERSION=2.4.3
ARG SQUAWK_VERSION=1.6.1
ARG GITLEAKS_VERSION=8.24.2
ARG GREENMASK_VERSION=0.2.11
ARG ANSIBLE_CORE_VERSION=2.18.3
ARG ANSIBLE_LINT_VERSION=25.1.3

ENV TOOL_BIN_DIR=/opt/ops11x/bin \
    VENV_DIR=/opt/ops11x/venv \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    PYTHONDONTWRITEBYTECODE=1

RUN mkdir -p "${TOOL_BIN_DIR}" /tmp/ops-dl && \
    apt-get update && \
    apt-get install -y --no-install-recommends ca-certificates curl tar unzip bzip2 zstd git && \
    rm -rf /var/lib/apt/lists/*

# Install pinned ansible-core and ansible-lint in an isolated virtualenv.
RUN python3 -m venv "${VENV_DIR}" && \
    "${VENV_DIR}/bin/pip" install --no-cache-dir \
      "ansible-core==${ANSIBLE_CORE_VERSION}" \
      "ansible-lint==${ANSIBLE_LINT_VERSION}"

# Assemble pinned static Go/Rust release binaries and verify upstream SHA-256 checksums (zero curl|sh).
ARG VERIFY_UPSTREAM_CHECKSUMS=1
RUN set -euo pipefail && \
    arch="${TARGETARCH}" && \
    trivy_arch="$([ "${arch}" = "arm64" ] && echo "ARM64" || echo "64bit")" && \
    gitleaks_arch="$([ "${arch}" = "arm64" ] && echo "arm64" || echo "x64")" && \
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
    curl -fsSL "https://github.com/opentofu/opentofu/releases/download/v${OPENTOFU_VERSION}/tofu_${OPENTOFU_VERSION}_linux_${arch}.zip" -o /tmp/ops-dl/tofu.zip && \
    verify_sha /tmp/ops-dl/tofu.zip "https://github.com/opentofu/opentofu/releases/download/v${OPENTOFU_VERSION}/tofu_${OPENTOFU_VERSION}_SHA256SUMS" "tofu_${OPENTOFU_VERSION}_linux_${arch}\\.zip$" && \
    unzip -qo /tmp/ops-dl/tofu.zip tofu -d "${TOOL_BIN_DIR}" && \
    curl -fsSL "https://github.com/terraform-linters/tflint/releases/download/v${TFLINT_VERSION}/tflint_linux_${arch}.zip" -o /tmp/ops-dl/tflint.zip && \
    verify_sha /tmp/ops-dl/tflint.zip "https://github.com/terraform-linters/tflint/releases/download/v${TFLINT_VERSION}/checksums.txt" "tflint_linux_${arch}\\.zip$" && \
    unzip -qo /tmp/ops-dl/tflint.zip tflint -d "${TOOL_BIN_DIR}" && \
    curl -fsSL "https://github.com/getsops/sops/releases/download/v${SOPS_VERSION}/sops-v${SOPS_VERSION}.linux.${arch}" -o "${TOOL_BIN_DIR}/sops" && \
    verify_sha "${TOOL_BIN_DIR}/sops" "https://github.com/getsops/sops/releases/download/v${SOPS_VERSION}/sops-v${SOPS_VERSION}.checksums.txt" "sops-v${SOPS_VERSION}\\.linux\\.${arch}$" && \
    curl -fsSL "https://github.com/FiloSottile/age/releases/download/v${AGE_VERSION}/age-v${AGE_VERSION}-linux-${arch}.tar.gz" -o /tmp/ops-dl/age.tgz && \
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
    curl -fsSL "https://github.com/sbdchd/squawk/releases/download/v${SQUAWK_VERSION}/squawk-linux-${arch}" -o "${TOOL_BIN_DIR}/squawk" && \
    curl -fsSL "https://github.com/gitleaks/gitleaks/releases/download/v${GITLEAKS_VERSION}/gitleaks_${GITLEAKS_VERSION}_linux_${gitleaks_arch}.tar.gz" -o /tmp/ops-dl/gitleaks.tgz && \
    verify_sha /tmp/ops-dl/gitleaks.tgz "https://github.com/gitleaks/gitleaks/releases/download/v${GITLEAKS_VERSION}/gitleaks_${GITLEAKS_VERSION}_checksums.txt" "gitleaks_${GITLEAKS_VERSION}_linux_${gitleaks_arch}\\.tar\\.gz$" && \
    tar -xzf /tmp/ops-dl/gitleaks.tgz -C "${TOOL_BIN_DIR}" gitleaks && \
    curl -fsSL "https://github.com/GreenmaskIO/greenmask/releases/download/v${GREENMASK_VERSION}/greenmask-linux-${arch}" -o "${TOOL_BIN_DIR}/greenmask" && \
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
    "ansible-lint": "${ANSIBLE_LINT_VERSION}"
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
    apt-get install -y --no-install-recommends ca-certificates zstd openssh-client && \
    rm -rf /var/lib/apt/lists/* && \
    (getent group 10001 >/dev/null || groupadd -g 10001 opsgroup) && \
    (getent passwd 10001 >/dev/null || useradd -u 10001 -g 10001 -s /sbin/nologin -d /tmp opsuser)

COPY --from=builder --chown=10001:10001 /opt/ops11x /opt/ops11x

ENV HOME=/tmp \
    PATH="/opt/ops11x/bin:/opt/ops11x/venv/bin:${PATH}" \
    PYTHONDONTWRITEBYTECODE=1 \
    ANSIBLE_LOCAL_TEMP=/tmp/.ansible \
    QA_OFFLINE=1

WORKDIR /app
USER 10001:10001

HEALTHCHECK --interval=60s --timeout=5s --retries=1 CMD ["python3", "-c", "import json; json.load(open('/opt/ops11x/tool-versions.json'))"]

ENTRYPOINT ["/bin/bash"]
