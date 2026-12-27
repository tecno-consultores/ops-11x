<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (C) 2026 Tecno Consultores -->

# 🤝 Contributing to `ops-11x`

> 🌐 **Language:** **English (Canonical)** · [🇪🇸 Leer en Español](CONTRIBUTING.es.md)

Thank you for contributing to `tecno-consultores/ops-11x` (100% MIT Open Source). All contributors must follow our [Code of Conduct](CODE_OF_CONDUCT.md), [Security Policy](SECURITY.md), and **Standard QA-11X (Tier: `enterprise`)**.

---

## 1. Core Engineering Rules

1. **Spec-Driven Development (SDD / EARS):** Any `FULL_11X` feature or behavioral change starts with an EARS specification (`REQ-NNN`) under `docs/specs/features/<slug>.spec.md` approved (`DRAFT` → `APPROVED`) before writing production code.
2. **Rule Zero Docker (`OPS-RULE-ZERO`):** Run all linters, typecheckers, unit tests, BATS suites, and Launchpad.net payload verifications inside serialized non-root ephemeral Docker containers (`QA_MAX_CONCURRENT_CONTAINERS=1`, `--rm --restart=no --cap-drop=ALL --network none`). Never run mutating tests directly on your host or mount `/var/run/docker.sock` inside test/build containers.
3. **Co-Evolved Testing (`QA-TEST-SYNC-01`):** Every behavior change or bug fix must include proportional unit, contract, or BATS regression tests referencing the corresponding `REQ-NNN` ID:
   - Python (`engine/`): pure Python `>= 3.12` stdlib (`dependencies = []`), Radon Grade A (`CC <= 5`), `mypy --strict`, `>= 95%` branch/diff coverage, `qa-integration` real chains.
   - TypeScript (`mcp-server/`): strict `tsconfig`, offline ESLint + TypeScript AST linter (`scripts/lint-mcp-ts.mjs`), `.npmrc` `ignore-scripts=true`, frozen `9/9` tools ceiling, `InMemoryTransport` & real CLI contract tests, `>= 95%` coverage.
   - Bash/Packaging (`packaging/deb-payloads/`, `scripts/`): `shellcheck -x`, `shfmt -i 2 -ci -d`, BATS + `kcov >= 95%` across all `9/9` `scripts/*.sh` and `.deb` payload scripts, Launchpad.net `MANIFEST.json` (`2.1.0-1`), executable mode `100755`.
4. **Bilingual Documentation Parity:** Human-facing repository docs (`README`, `ROADMAP`, `CHANGELOG`, `TESTING`, `SECURITY`, `CONTRIBUTING`, `CODE_OF_CONDUCT`, `docs/architecture/*.md`) must be updated in lockstep across English canonical (`*.md`) and Spanish mirror (`*.es.md`). Keep `AGENTS.md`, `.agents/**`, and `docs/specs/features/*.spec.md` in canonical English.
5. **Local Commit Sovereignty (`QA-GIT-GATE-01`):** Update `CHANGELOG.{md,es.md}` (`## [Unreleased]`), `ROADMAP.{md,es.md}`, and `TESTING.{md,es.md}` when applicable, pass `certify_11x_gate`, clean L1 caches (`clean_workspace_11x`), and commit locally. Never automate `git push`.

---

## 2. Pull Request Checklist

- [ ] Linked to an approved `REQ-NNN` spec (or `DOCS_ONLY` / `MICRO_CHANGE` justified).
- [ ] All 5 `ops-11x` Constitutional Laws preserved (`OPS-RULE-ZERO` through `OPS-ZERO-EXPOSURE-01`).
- [ ] Zero cleartext secrets, `:latest` image tags, or `0.0.0.0` datastore bindings.
- [ ] Bilingual EN/ES documentation mirrors synchronized.
- [ ] `certify_11x_gate` and `validate_calm_architecture` green with fresh evidence.
