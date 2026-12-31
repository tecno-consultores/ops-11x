# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Tecno Consultores
# Hardened multi-stage image for sinfallas/base-ops-11x (REQ-044 / REQ-096 / OPS-RULE-ZERO).
# Assembles pinned static Go/Rust CLI binaries + minimal Python (ops-11x CLI, zero Ansible).

ARG BASE_IMAGE=sinfallas/base-python-uv:3.15@sha256:c0603e722bf7883c880ceba441423a2e790203300e686b86bd54ba7c101098e2

FROM ${BASE_IMAGE} AS builder

USER root
SHELL ["/bin/bash", "-euo", "pipefail", "-c"]

ARG TARGETARCH
ARG OPENTOFU_VERSION=1.13.11
ARG OPENTOFU_SHA256_AMD64=3bbd03884e96daa05e11c94ae3d785ba4506d945993c636868eb9b847e3298ba
ARG OPENTOFU_SHA256_ARM64=9ac9aba534832edfa9d667a818841374ec04c3355dd22d746fc3ca66a50f4c6a
ARG TFLINT_VERSION=0.66.0
ARG TFLINT_SHA256_AMD64=22be11cadc25cd02401e94c0ccc91aa63467debb8485c2a755d98f4c0a9d1e2e
ARG TFLINT_SHA256_ARM64=1105a0a5ddee7cdac7957a3475571a946b839192ea1bc0c722c6c4686001067e
ARG SOPS_VERSION=3.13.3
ARG SOPS_SHA256_AMD64=e5bec3346a873ae91d871550f3e698c1aad962aff462a080e40f25fde17fef6b
ARG SOPS_SHA256_ARM64=53b0abacd38ef1b12a66d6c100956691b9cefce018d91f81e73ddf7438b94d77
ARG AGE_VERSION=1.4.0
ARG AGE_SHA256_AMD64=63d2f666efd5456eff86c956449ecb322f2b6eb6c5a5af4714ebb318650867cd
ARG AGE_SHA256_ARM64=2d6f8a8c3eb30f365103993601a71fce71e57eeccf6a4c43c42192f899eab436
ARG CONFTEST_VERSION=0.71.1
ARG CONFTEST_SHA256_AMD64=c3f6b2a753bd56e377a1e51a95ae3e057f926f2e9139f7d5b5dfbbaf810f7985
ARG CONFTEST_SHA256_ARM64=218c682e110ae7e826dc14a746a6f9b43eb782643dbe730b771fd305634e3f47
ARG TRIVY_VERSION=0.77.0
ARG TRIVY_SHA256_AMD64=c9504e6ff8184b91e8e7266c84ad8538f76347f1e5488e07cb083855883cd9a6
ARG TRIVY_SHA256_ARM64=fd74c0251b136a68532f1cdbe38c3a52c2da1b4f11b0b81f643babfbc36ca595
ARG RESTIC_VERSION=0.20.0
ARG RESTIC_SHA256_AMD64=0ccd9fa7885074a24603b051e01bf9bd8b5e45d6a1791e9d9887e9e9372107f7
ARG RESTIC_SHA256_ARM64=1188daded239bccb5952a01d2ad33e77a0d3dc34f9d9fc1e7fdda618d44938ef
ARG COSIGN_VERSION=3.1.6
ARG COSIGN_SHA256_AMD64=318a99ade4156a0c4113aa983b46c0a0830fa7896a096c63121ee47b610a94c6
ARG COSIGN_SHA256_ARM64=bbb2ebc765f483cf9fac42da8763dddc2b55b350ee12ea0c44a520a6d6d52334
ARG SQUAWK_VERSION=2.75.0
ARG SQUAWK_SHA256_AMD64=def514307e277cb4cd3a9de2c5c7b8eb1b600d02466afe45266b55737a2d6cc0
ARG SQUAWK_SHA256_ARM64=75deab7c0b2982f6806fdde1ba03d7505d06d5c906e34793d985177351d48b77
ARG GITLEAKS_VERSION=8.30.1
ARG GITLEAKS_SHA256_AMD64=551f6fc83ea457d62a0d98237cbad105af8d557003051f41f3e7ca7b3f2470eb
ARG GITLEAKS_SHA256_ARM64=e4a487ee7ccd7d3a7f7ec08657610aa3606637dab924210b3aee62570fb4b080
ARG GREENMASK_VERSION=0.3.2
ARG GREENMASK_SHA256_AMD64=99cb64d6f42f897eee54b7c4a8251bd32e2d1201615152f8acf38e3b52640ed7
ARG GREENMASK_SHA256_ARM64=e8a9ea709d27ef762dcdfff3d25bb1559979148fd2649e7a2c9caffe7b6a79d2
# Keep aligned with docker/base-ops-11x/uv.lock (ops-11x==2.1.1 published on PyPI).
ARG OPS11X_VERSION=2.1.1

ENV TOOL_BIN_DIR=/opt/ops11x/bin \
    VENV_DIR=/opt/ops11x/venv \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    PYTHONDONTWRITEBYTECODE=1

RUN mkdir -p "${TOOL_BIN_DIR}" /tmp/ops-dl && \
    apt-get update && \
    apt-get install -y --no-install-recommends ca-certificates curl tar unzip bzip2 && \
    rm -rf /var/lib/apt/lists/*

# Install lockfile-pinned ops-11x CLI virtualenv via uv --frozen (QA-DOCKER-LOCK-01; zero Ansible).
COPY pyproject.toml uv.lock /opt/ops11x/
RUN UV_OFFLINE=0 UV_PROJECT_ENVIRONMENT="${VENV_DIR}" uv sync --project /opt/ops11x --frozen --no-install-project --no-cache

# Assemble pinned static Go/Rust release binaries and verify hardcoded SHA-256 digests (zero TOFU, zero curl|sh).
RUN set -euo pipefail && \
    arch="${TARGETARCH:-$(dpkg --print-architecture)}" && \
    test "${arch}" = "amd64" -o "${arch}" = "arm64" && \
    trivy_arch="$([ "${arch}" = "arm64" ] && echo "ARM64" || echo "64bit")" && \
    gitleaks_arch="$([ "${arch}" = "arm64" ] && echo "arm64" || echo "x64")" && \
    squawk_arch="$([ "${arch}" = "arm64" ] && echo "arm64" || echo "x64")" && \
    conftest_arch="$([ "${arch}" = "arm64" ] && echo "arm64" || echo "x86_64")" && \
    verify_pinned_sha() { \
      local file="$1" expected="$2"; \
      test -n "${expected}"; \
      printf '%s  %s\n' "${expected}" "${file}" | sha256sum -c -; \
    } && \
    opentofu_sha="$([ "${arch}" = "arm64" ] && echo "${OPENTOFU_SHA256_ARM64}" || echo "${OPENTOFU_SHA256_AMD64}")" && \
    tflint_sha="$([ "${arch}" = "arm64" ] && echo "${TFLINT_SHA256_ARM64}" || echo "${TFLINT_SHA256_AMD64}")" && \
    sops_sha="$([ "${arch}" = "arm64" ] && echo "${SOPS_SHA256_ARM64}" || echo "${SOPS_SHA256_AMD64}")" && \
    age_sha="$([ "${arch}" = "arm64" ] && echo "${AGE_SHA256_ARM64}" || echo "${AGE_SHA256_AMD64}")" && \
    conftest_sha="$([ "${arch}" = "arm64" ] && echo "${CONFTEST_SHA256_ARM64}" || echo "${CONFTEST_SHA256_AMD64}")" && \
    trivy_sha="$([ "${arch}" = "arm64" ] && echo "${TRIVY_SHA256_ARM64}" || echo "${TRIVY_SHA256_AMD64}")" && \
    restic_sha="$([ "${arch}" = "arm64" ] && echo "${RESTIC_SHA256_ARM64}" || echo "${RESTIC_SHA256_AMD64}")" && \
    cosign_sha="$([ "${arch}" = "arm64" ] && echo "${COSIGN_SHA256_ARM64}" || echo "${COSIGN_SHA256_AMD64}")" && \
    squawk_sha="$([ "${arch}" = "arm64" ] && echo "${SQUAWK_SHA256_ARM64}" || echo "${SQUAWK_SHA256_AMD64}")" && \
    gitleaks_sha="$([ "${arch}" = "arm64" ] && echo "${GITLEAKS_SHA256_ARM64}" || echo "${GITLEAKS_SHA256_AMD64}")" && \
    greenmask_sha="$([ "${arch}" = "arm64" ] && echo "${GREENMASK_SHA256_ARM64}" || echo "${GREENMASK_SHA256_AMD64}")" && \
    curl -fsSL "https://github.com/opentofu/opentofu/releases/download/v${OPENTOFU_VERSION}/tofu_${OPENTOFU_VERSION}_linux_${arch}.zip" -o /tmp/ops-dl/tofu.zip && \
    verify_pinned_sha /tmp/ops-dl/tofu.zip "${opentofu_sha}" && \
    unzip -qo /tmp/ops-dl/tofu.zip tofu -d "${TOOL_BIN_DIR}" && \
    curl -fsSL "https://github.com/terraform-linters/tflint/releases/download/v${TFLINT_VERSION}/tflint_linux_${arch}.zip" -o /tmp/ops-dl/tflint.zip && \
    verify_pinned_sha /tmp/ops-dl/tflint.zip "${tflint_sha}" && \
    unzip -qo /tmp/ops-dl/tflint.zip tflint -d "${TOOL_BIN_DIR}" && \
    curl -fsSL "https://github.com/getsops/sops/releases/download/v${SOPS_VERSION}/sops-v${SOPS_VERSION}.linux.${arch}" -o "${TOOL_BIN_DIR}/sops" && \
    verify_pinned_sha "${TOOL_BIN_DIR}/sops" "${sops_sha}" && \
    curl -fsSL "https://github.com/FiloSottile/age/releases/download/v${AGE_VERSION}/age-v${AGE_VERSION}-linux-${arch}.tar.gz" -o /tmp/ops-dl/age.tgz && \
    verify_pinned_sha /tmp/ops-dl/age.tgz "${age_sha}" && \
    tar -xzf /tmp/ops-dl/age.tgz --strip-components=1 -C "${TOOL_BIN_DIR}" age/age age/age-keygen && \
    curl -fsSL "https://github.com/open-policy-agent/conftest/releases/download/v${CONFTEST_VERSION}/conftest_${CONFTEST_VERSION}_Linux_${conftest_arch}.tar.gz" -o /tmp/ops-dl/conftest.tgz && \
    verify_pinned_sha /tmp/ops-dl/conftest.tgz "${conftest_sha}" && \
    tar -xzf /tmp/ops-dl/conftest.tgz -C "${TOOL_BIN_DIR}" conftest && \
    curl -fsSL "https://github.com/aquasecurity/trivy/releases/download/v${TRIVY_VERSION}/trivy_${TRIVY_VERSION}_Linux-${trivy_arch}.tar.gz" -o /tmp/ops-dl/trivy.tgz && \
    verify_pinned_sha /tmp/ops-dl/trivy.tgz "${trivy_sha}" && \
    tar -xzf /tmp/ops-dl/trivy.tgz -C "${TOOL_BIN_DIR}" trivy && \
    curl -fsSL "https://github.com/restic/restic/releases/download/v${RESTIC_VERSION}/restic_${RESTIC_VERSION}_linux_${arch}.bz2" -o /tmp/ops-dl/restic.bz2 && \
    verify_pinned_sha /tmp/ops-dl/restic.bz2 "${restic_sha}" && \
    bzip2 -dc /tmp/ops-dl/restic.bz2 > "${TOOL_BIN_DIR}/restic" && \
    curl -fsSL "https://github.com/sigstore/cosign/releases/download/v${COSIGN_VERSION}/cosign-linux-${arch}" -o "${TOOL_BIN_DIR}/cosign" && \
    verify_pinned_sha "${TOOL_BIN_DIR}/cosign" "${cosign_sha}" && \
    curl -fsSL "https://github.com/sbdchd/squawk/releases/download/v${SQUAWK_VERSION}/squawk-linux-${squawk_arch}" -o "${TOOL_BIN_DIR}/squawk" && \
    verify_pinned_sha "${TOOL_BIN_DIR}/squawk" "${squawk_sha}" && \
    curl -fsSL "https://github.com/gitleaks/gitleaks/releases/download/v${GITLEAKS_VERSION}/gitleaks_${GITLEAKS_VERSION}_linux_${gitleaks_arch}.tar.gz" -o /tmp/ops-dl/gitleaks.tgz && \
    verify_pinned_sha /tmp/ops-dl/gitleaks.tgz "${gitleaks_sha}" && \
    tar -xzf /tmp/ops-dl/gitleaks.tgz -C "${TOOL_BIN_DIR}" gitleaks && \
    curl -fsSL "https://github.com/GreenmaskIO/greenmask/releases/download/v${GREENMASK_VERSION}/greenmask-linux-${arch}.tar.gz" -o /tmp/ops-dl/greenmask.tgz && \
    verify_pinned_sha /tmp/ops-dl/greenmask.tgz "${greenmask_sha}" && \
    tar -xzf /tmp/ops-dl/greenmask.tgz -C "${TOOL_BIN_DIR}" greenmask && \
    chmod 0755 "${TOOL_BIN_DIR}"/* && \
    sha256sum "${TOOL_BIN_DIR}"/* > /opt/ops11x/bin.sha256sums && \
    rm -rf /tmp/ops-dl

# Record pinned tool manifest for SBOM / fleet-sync parity.
RUN arch="${TARGETARCH:-$(dpkg --print-architecture)}" && \
    cat <<EOF > /opt/ops11x/tool-versions.json
{
  "schema_version": "1.0.0",
  "image": "sinfallas/base-ops-11x",
  "target_arch": "${arch}",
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
    QA_OFFLINE=1

WORKDIR /app
USER 10001:10001

# Build-time cross-arch smoke verification (runs natively on amd64 and under BuildKit QEMU on arm64; zero layer files written).
RUN set -euo pipefail && \
    smoke_home="$(mktemp -d)" && \
    trap 'rm -rf "${smoke_home}"' EXIT && \
    HOME="${smoke_home}" TRIVY_SKIP_VERSION_CHECK=true bash -euo pipefail -c '\
      test "$(id -u)" = "10001" && \
      sha256sum -c /opt/ops11x/bin.sha256sums >/dev/null && \
      command -v ssh >/dev/null && \
      tofu version >/dev/null && \
      tflint --version >/dev/null && \
      sops --version >/dev/null && \
      age --version >/dev/null && \
      conftest --version >/dev/null && \
      trivy --version >/dev/null && \
      restic version >/dev/null && \
      zstd --version >/dev/null && \
      cosign version >/dev/null && \
      squawk --version >/dev/null && \
      gitleaks version >/dev/null && \
      greenmask --version >/dev/null && \
      ops-11x version --json >/dev/null && \
      python3 -c "import json, platform; d=json.load(open(\"/opt/ops11x/tool-versions.json\")); m={\"x86_64\":\"amd64\",\"aarch64\":\"arm64\"}[platform.machine()]; assert d[\"schema_version\"]==\"1.0.0\" and d[\"target_arch\"]==m and d[\"tools\"].get(\"ops-11x\")"'

HEALTHCHECK --interval=60s --timeout=5s --retries=1 CMD ["python3", "-c", "import json; json.load(open('/opt/ops11x/tool-versions.json'))"]

ENTRYPOINT ["/bin/bash"]
