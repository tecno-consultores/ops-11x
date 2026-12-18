<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (C) 2026 Tecno Consultores -->

# 🤝 Guía de Contribución — `ops-11x`

> 🌐 **Idioma:** [🇬🇧 Read in English (Canonical)](CONTRIBUTING.md) · **Español (Espejo 1:1)**

Gracias por contribuir a `tecno-consultores/ops-11x` (100% MIT Open Source). Todas las personas contribuidoras deben seguir nuestro [Código de Conducta](CODE_OF_CONDUCT.es.md), nuestra [Política de Seguridad](SECURITY.es.md) y el **Estándar QA-11X (Tier: `enterprise`)**.

---

## 1. Reglas Fundamentales de Ingeniería

1. **Desarrollo Guiado por Especificación (SDD / EARS):** Toda funcionalidad `FULL_11X` o cambio de comportamiento comienza con una especificación EARS (`REQ-NNN`) en `docs/specs/features/<slug>.spec.md` aprobada (`DRAFT` → `APPROVED`) antes de escribir código productivo.
2. **Regla Cero Docker (`OPS-RULE-ZERO`):** Ejecuta todos los linters, verificadores de tipos, pruebas unitarias, suites BATS y verificaciones de payloads para Launchpad.net dentro de contenedores Docker Linux efímeros non-root serializados (`QA_MAX_CONCURRENT_CONTAINERS=1`, `--rm --restart=no --cap-drop=ALL --network none`). Nunca ejecutes pruebas mutantes directo en el host ni montes `/var/run/docker.sock` dentro de contenedores de prueba o compilación.
3. **Pruebas Co-Evolucionadas (`QA-TEST-SYNC-01`):** Todo cambio funcional o corrección debe incluir pruebas proporcionales unitarias, de contrato o BATS citando el `REQ-NNN` correspondiente:
   - Python (`engine/`): Python 3.15 stdlib puro (`dependencies = []`), `CC <= 5`, `mypy --strict`, `>= 95%` cobertura de ramas/diff.
   - TypeScript (`mcp-server/`): `tsconfig` estricto, `.npmrc` `ignore-scripts=true`, tope `<= 8` tools RO, pruebas de contrato `InMemoryTransport`, `>= 95%` cobertura.
   - Bash/Empaquetado (`packaging/deb-payloads/`, `scripts/`): `shellcheck -x`, BATS + `kcov >= 95%`, verificaciones de payloads para Launchpad.net (`MANIFEST.json`), permiso ejecutable `100755`.
4. **Paridad de Documentación Bilingüe:** Los documentos humanos del repositorio (`README`, `ROADMAP`, `CHANGELOG`, `TESTING`, `SECURITY`, `CONTRIBUTING`, `CODE_OF_CONDUCT`, `docs/architecture/*.md`) deben actualizarse en sincronía en inglés canónico (`*.md`) y espejo en español (`*.es.md`). Mantén `AGENTS.md`, `.agents/**` y `docs/specs/features/*.spec.md` en inglés canónico.
5. **Soberanía de Commit Local (`QA-GIT-GATE-01`):** Actualiza `CHANGELOG.{md,es.md}` (`## [Unreleased]`), `ROADMAP.{md,es.md}` y `TESTING.{md,es.md}` cuando corresponda, aprueba `certify_11x_gate`, limpia cachés L1 (`clean_workspace_11x`) y realiza `git commit` local. Nunca automatices `git push`.

---

## 2. Checklist de Pull Request

- [ ] Vinculado a una especificación `REQ-NNN` aprobada (o cambio `DOCS_ONLY` / `MICRO_CHANGE` justificado).
- [ ] Las 5 Leyes Constitucionales de `ops-11x` preservadas (`OPS-RULE-ZERO` a `OPS-ZERO-EXPOSURE-01`).
- [ ] Cero secretos en texto plano, etiquetas `:latest` o bases de datos expuestas en `0.0.0.0`.
- [ ] Espejos bilingües EN/ES sincronizados.
- [ ] `certify_11x_gate` y `validate_calm_architecture` en verde con evidencia fresca.
