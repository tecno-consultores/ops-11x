# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Tecno Consultores
# Hardened non-root tool image blueprint for sinfallas/base-ops-11x (OPS-RULE-ZERO)

FROM sinfallas/base-python-uv@sha256:af07117bff4fe45e86f38e474ad16b45c8fd7e20b07952d1ec6d9d8a85b78653

LABEL org.opencontainers.image.title="sinfallas/base-ops-11x" \
      org.opencontainers.image.description="Ephemeral non-root infrastructure audit and packaging toolchain for ops-11x" \
      org.opencontainers.image.licenses="MIT" \
      org.opencontainers.image.source="https://github.com/tecno-consultores/ops-11x"

ENV HOME=/tmp \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    QA_OFFLINE=1

WORKDIR /workspace

USER 1001:1001

HEALTHCHECK --interval=30s --timeout=5s --start-period=5s --retries=3 \
  CMD ["python3", "-c", "import os, sys; sys.exit(0 if os.getuid() != 0 else 1)"]

ENTRYPOINT ["python3"]
