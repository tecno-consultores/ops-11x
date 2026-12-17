# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Tecno Consultores
# Minimal root OpenTofu constraint enabling `tofu -chdir=blueprints/opentofu/tests init -backend=false -test-directory=.`.

terraform {
  required_version = ">= 1.8.0"
}
