#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)
# Propósito: Auditoría efímera de Infraestructura como Código (IaC) usando Trivy.
# Cumple estrictamente con Regla Cero (no-root, --read-only, --network none cuando QA_OFFLINE=1, montaje :ro)
# e incluye caché criptográfica SHA-256 sobre IaC, Rego, Helm, workflows y lockfiles.

export LC_ALL=C
set -Eeuo pipefail
shopt -s inherit_errexit 2>/dev/null || true

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="${OPS11X_REPO_ROOT:-$(cd "${SCRIPT_DIR}/.." && pwd)}"
DOCKER_BIN="${OPS11X_DOCKER_BIN:-docker}"
QA_OFFLINE="${QA_OFFLINE:-1}"
FORCE_SCAN=false
STATIC_ONLY=false

for arg in "$@"; do
  case "${arg}" in
    --force)
      FORCE_SCAN=true
      ;;
    --static-only)
      STATIC_ONLY=true
      ;;
    -h | --help)
      echo "Uso: ./scripts/auditar-infra.sh [--force] [--static-only]"
      echo "  Audita IaC (Trivy config + fs) y guardas estáticas CI/Makefile en Docker efímero."
      exit 0
      ;;
    *)
      echo "❌ Error: Opción no reconocida: ${arg}" >&2
      exit 1
      ;;
  esac
done

audit_ci_and_submakefiles() {
  local found_err=0
  local rel=""
  local out=""
  local awk_wf_prog=""
  local awk_mk_prog=""

  read -r -d '' awk_wf_prog <<'AWK' || true
{
  lines[NR] = $0
  if (NR <= 5 && index($0, "qa-ci-escape-ok") > 0) {
    skip_file = 1
  }
}
END {
  if (skip_file) exit 0
  bad = 0
  prev = ""
  for (i = 1; i <= NR; i++) {
    line = lines[i]
    trimmed = line
    sub(/^[[:space:]]+/, "", trimmed)
    if (trimmed != "" && substr(trimmed, 1, 1) != "#" &&
      index(line, "qa-ci-escape-ok") == 0 &&
      index(prev, "qa-ci-escape-ok") == 0 &&
      line ~ /\$\$[({][A-Za-z_]/) {
      printf "❌ [QA-CI-ESCAPE-01] %s:%d: Escape de doble dólar estilo Makefile/Compose en GitHub Actions (use $(...) o ${...}).\n", file, i
      bad = 1
    }
    prev = line
  }
  exit bad
}
AWK

  read -r -d '' awk_mk_prog <<'AWK' || true
{
  lines[NR] = $0
  if (NR <= 5 && index($0, "qa-make-curdir-ok") > 0) {
    skip_file = 1
  }
}
END {
  if (skip_file) exit 0
  bad = 0
  prev = ""
  for (i = 1; i <= NR; i++) {
    line = lines[i]
    trimmed = line
    sub(/^[[:space:]]+/, "", trimmed)
    check = line
    gsub(/\$\$/, "__QA_DBL__", check)
    if (trimmed != "" && substr(trimmed, 1, 1) != "#" &&
      index(line, "qa-make-curdir-ok") == 0 &&
      index(prev, "qa-make-curdir-ok") == 0 &&
      (check ~ /\$\(PWD\)/ || check ~ /\$\{PWD\}/)) {
      printf "❌ [QA-MAKE-CURDIR-01] %s:%d: Sub-Makefile usa $(PWD)/${PWD} en lugar de $(CURDIR).\n", file, i
      bad = 1
    }
    prev = line
  }
  exit bad
}
AWK

  if [ -d "${REPO_ROOT}/.github" ]; then
    while IFS= read -r -d '' wf_file; do
      rel="${wf_file#"${REPO_ROOT}/"}"
      if ! out="$(awk -v file="${rel}" "${awk_wf_prog}" "${wf_file}")"; then
        printf '%s\n' "${out}" >&2
        found_err=1
      fi
    done < <(find "${REPO_ROOT}/.github" -type f \( -path '*/workflows/*.yml' -o -path '*/workflows/*.yaml' -o -path '*/actions/*/action.yml' -o -path '*/actions/*/action.yaml' \) -print0 2>/dev/null)
  fi

  while IFS= read -r -d '' mk_file; do
    rel="${mk_file#"${REPO_ROOT}/"}"
    if ! out="$(awk -v file="${rel}" "${awk_mk_prog}" "${mk_file}")"; then
      printf '%s\n' "${out}" >&2
      found_err=1
    fi
  done < <(find "${REPO_ROOT}" -mindepth 2 -maxdepth 4 \
    \( -name node_modules -o -name .git -o -name dist -o -name .venv -o -name vendor -o -name target -o -name graphify-out -o -name tests -o -name test -o -name __tests__ \) -prune \
    -o -type f \( -name 'Makefile' -o -name 'Makefile.example' \) -print0 2>/dev/null)

  local awk_loop_compose=""
  local awk_loop_script=""
  local -a cmp_files=()
  local -a sh_files=()

  read -r -d '' awk_loop_compose <<'AWK' || true
{
  lines[NR] = $0
  if (NR <= 5 && index($0, "qa-docker-loop-ok") > 0) {
    skip_file = 1
  }
}
END {
  if (skip_file) exit 0
  bad = 0
  prev = ""
  for (i = 1; i <= NR; i++) {
    line = lines[i]
    trimmed = line
    sub(/^[[:space:]]+/, "", trimmed)
    if (trimmed != "" && substr(trimmed, 1, 1) != "#" &&
      index(line, "qa-docker-loop-ok") == 0 &&
      index(prev, "qa-docker-loop-ok") == 0 &&
      line ~ /^[[:space:]]*restart[[:space:]]*:[[:space:]]*["\047]?(always|unless-stopped|on-failure)["\047]?[[:space:]]*(#.*)?$/) {
      printf "❌ [QA-DOCKER-LOOP-01] %s:%d: Política restart ilimitada en manifiesto QA/test/deploy (use restart: \"no\").\n", file, i
      bad = 1
    }
    prev = line
  }
  exit bad
}
AWK

  read -r -d '' awk_loop_script <<'AWK' || true
{
  lines[NR] = $0
  if (NR <= 5 && index($0, "qa-docker-loop-ok") > 0) {
    skip_file = 1
  }
}
END {
  if (skip_file) exit 0
  bad = 0
  prev = ""
  for (i = 1; i <= NR; i++) {
    line = lines[i]
    trimmed = line
    sub(/^[[:space:]]+/, "", trimmed)
    if (trimmed != "" && substr(trimmed, 1, 1) != "#" &&
      index(line, "qa-docker-loop-ok") == 0 &&
      index(prev, "qa-docker-loop-ok") == 0 &&
      line ~ /docker[[:space:]-]+compose[[:space:]]+([^#]*[[:space:]])?up[[:space:]].*--wait([[:space:]]|$)/ &&
      line !~ /--wait-timeout/) {
      printf "❌ [QA-DOCKER-LOOP-01] %s:%d: docker compose up --wait sin --wait-timeout.\n", file, i
      bad = 1
    }
    prev = line
  }
  exit bad
}
AWK

  mapfile -d '' -t cmp_files < <(find "${REPO_ROOT}" -maxdepth 4 \
    \( -name node_modules -o -name .git -o -name dist -o -name .venv -o -name vendor -o -name target -o -name graphify-out -o -name tests -o -name test -o -name __tests__ \) -prune \
    -o -type f \( \
    -name 'docker-compose.qa*.yml' -o -name 'docker-compose.qa*.yaml' -o -name 'docker-compose.qa*.yml.example' -o -name 'docker-compose.qa*.yaml.example' \
    -o -name 'docker-compose.test*.yml' -o -name 'docker-compose.test*.yaml' -o -name 'docker-compose.test*.yml.example' -o -name 'docker-compose.test*.yaml.example' \
    -o -name 'docker-compose.deploy*.yml' -o -name 'docker-compose.deploy*.yaml' -o -name 'docker-compose.deploy*.yml.example' -o -name 'docker-compose.deploy*.yaml.example' \
    -o -name 'compose.qa*.yml' -o -name 'compose.qa*.yaml' \
    -o -name 'compose.test*.yml' -o -name 'compose.test*.yaml' \
    -o -name 'compose.deploy*.yml' -o -name 'compose.deploy*.yaml' \
    \) -print0 2>/dev/null)
  for cmp_file in "${cmp_files[@]}"; do
    rel="${cmp_file#"${REPO_ROOT}/"}"
    if ! out="$(awk -v file="${rel}" "${awk_loop_compose}" "${cmp_file}")"; then
      printf '%s\n' "${out}" >&2
      found_err=1
    fi
  done

  mapfile -d '' -t sh_files < <(find "${REPO_ROOT}" -maxdepth 4 \
    \( -name node_modules -o -name .git -o -name dist -o -name .venv -o -name vendor -o -name target -o -name graphify-out -o -name tests -o -name test -o -name __tests__ \) -prune \
    -o -type f \( -name 'deploy*.sh' -o -name 'ci*.sh' -o -name 'probar-*.sh' -o -name 'release*.sh' -o -name 'Makefile' -o -name 'Makefile.example' -o -path '*/.github/workflows/*.yml' -o -path '*/.github/workflows/*.yaml' \) -print0 2>/dev/null)
  for sh_file in "${sh_files[@]}"; do
    rel="${sh_file#"${REPO_ROOT}/"}"
    if ! out="$(awk -v file="${rel}" "${awk_loop_script}" "${sh_file}")"; then
      printf '%s\n' "${out}" >&2
      found_err=1
    fi
  done

  return "${found_err}"
}

audit_ci_and_submakefiles || exit 1
if [ "${STATIC_ONLY}" = true ]; then
  echo "✔ [IaC Static] Reglas QA-CI-ESCAPE-01, QA-MAKE-CURDIR-01 y QA-DOCKER-LOOP-01 verificadas sin hallazgos."
  exit 0
fi

compute_iac_fingerprint() {
  local -a hasher=(sha256sum)
  if ! command -v sha256sum >/dev/null 2>&1; then
    hasher=(shasum -a 256)
  fi
  find "${REPO_ROOT}" \( -name node_modules -o -name .git -o -name dist -o -name .venv -o -name vendor -o -name graphify-out \) -prune -o -type f \( -name 'docker-compose*.yml' -o -name 'docker-compose*.yaml' -o -name 'compose*.yml' -o -name 'compose*.yaml' -o -name 'Dockerfile*' -o -name '.trivy.yaml' -o -name '.trivyignore*' -o -name '.openvex.json' -o -name 'package.json' -o -name 'pnpm-lock.yaml' -o -name 'package-lock.json' -o -name 'yarn.lock' -o -name 'pyproject.toml' -o -name 'uv.lock' -o -name 'requirements*.txt' -o -name 'Makefile' -o -name '*.tf' -o -name '*.tfvars' -o -name '*.rego' -o -name 'Chart.yaml' -o -name 'values.yaml' -o -name 'MANIFEST.json' -o -path '*/.github/workflows/*.yml' -o -path '*/.github/workflows/*.yaml' -o -path '*/blueprints/github-cd-workflows/*.yml' -o -path '*/blueprints/gitlab-cd-components/*.yml' -o -path '*/templates/*.yaml' -o -path '*/templates/*.yml' -o -path '*/templates/*.tpl' -o -path '*/gitops/*.yaml' -o -path '*/gitops/*.yml' -o -name '*.compose.yml.template' -o -name '*.compose.yaml.template' \) -print0 2>/dev/null | sort -z | xargs -0 "${hasher[@]}" 2>/dev/null | "${hasher[@]}" | awk '{print $1}'
}

IAC_FINGERPRINT="$(compute_iac_fingerprint)"

CACHE_DIR="${REPO_ROOT}/.agents/.cache/trivy"
CACHE_UTC_DAY="$(date -u +%Y%m%d 2>/dev/null || echo 'nodate')"
CACHE_MARKER="${CACHE_DIR}/marker_${IAC_FINGERPRINT}_${CACHE_UTC_DAY}"

if [ "${FORCE_SCAN}" = false ] && [ -n "${IAC_FINGERPRINT}" ] && [ -f "${CACHE_MARKER}" ]; then
  echo "✔ [Trivy] IaC (HIGH/CRIT=0) y File System (HIGH/CRIT=0) verificados sin hallazgos (caché SHA-256)."
  exit 0
fi

TRIVY_IMAGE="${QA_TRIVY_IMAGE:-aquasec/trivy:0.77.0@sha256:6c905f47039ccead7e05e9c452b9a880e02d5a410d7eb6b70fa71fd9f7f54a36}"
TRIVY_CACHE_HOST_DIR="${QA11X_TRIVY_CACHE_DIR:-${XDG_CACHE_HOME:-${HOME:-/tmp}/.cache}/qa-11x-trivy}"
if ! mkdir -p "${TRIVY_CACHE_HOST_DIR}" 2>/dev/null || [ ! -w "${TRIVY_CACHE_HOST_DIR}" ]; then
  TRIVY_CACHE_HOST_DIR="${TMPDIR:-/tmp}/.qa11x_trivy_cache_$(id -u 2>/dev/null || echo 0)"
  mkdir -p "${TRIVY_CACHE_HOST_DIR}"
fi
TRIVY_DB_REPOS="public.ecr.aws/aquasecurity/trivy-db:2,ghcr.io/aquasecurity/trivy-db:2,mirror.gcr.io/aquasec/trivy-db:2"
TRIVY_SKIP_DIRS="node_modules,.git,dist,target,graphify-out,vendor,.venv"
TRIVY_CONFIG_ARGS=(--skip-dirs "${TRIVY_SKIP_DIRS}")
if [ -f "${REPO_ROOT}/.trivy.yaml" ]; then
  TRIVY_CONFIG_ARGS=(--config .trivy.yaml)
fi

if ! command -v "${DOCKER_BIN}" >/dev/null 2>&1; then
  echo "❌ [IaC / Regla Cero] Se requiere Docker disponible en PATH para ejecutar Trivy en contenedor efímero (use --static-only para guardas estáticas)." >&2
  exit 1
fi

DOCKER_NET_FLAGS=()
TRIVY_CONFIG_EXTRA=()
TRIVY_FS_EXTRA=(--db-repository "${TRIVY_DB_REPOS}")
if [ "${QA_OFFLINE}" = "1" ]; then
  DOCKER_NET_FLAGS=(--network none)
  TRIVY_CONFIG_EXTRA=(--skip-check-update)
  TRIVY_FS_EXTRA=(--skip-db-update --skip-java-db-update --offline-scan)
fi

TRIVY_DOCKER_FLAGS=(run --rm --restart=no ${DOCKER_NET_FLAGS[@]+"${DOCKER_NET_FLAGS[@]}"} --read-only --tmpfs "/tmp:rw,noexec,nosuid,nodev,size=256m" --cap-drop=ALL --security-opt=no-new-privileges:true -u "$(id -u):$(id -g)" -e HOME=/tmp -e TRIVY_CACHE_DIR=/tmp/trivy-cache -v "${REPO_ROOT}:/app:ro" -v "${TRIVY_CACHE_HOST_DIR}:/tmp/trivy-cache" -w /app "${TRIVY_IMAGE}")

if ! IAC_OUT=$("${DOCKER_BIN}" "${TRIVY_DOCKER_FLAGS[@]}" config . --quiet "${TRIVY_CONFIG_ARGS[@]}" ${TRIVY_CONFIG_EXTRA[@]+"${TRIVY_CONFIG_EXTRA[@]}"} --severity HIGH,CRITICAL --exit-code 1 2>&1); then
  echo "❌ [Trivy IaC] Misconfiguraciones HIGH/CRITICAL detectadas:" >&2
  echo "${IAC_OUT}" >&2
  exit 1
fi

TRIVY_VEX_ARGS=()
if [ -f "${REPO_ROOT}/.openvex.json" ]; then
  TRIVY_VEX_ARGS=(--vex .openvex.json)
fi

if ! FS_OUT=$("${DOCKER_BIN}" "${TRIVY_DOCKER_FLAGS[@]}" fs . --quiet --scanners vuln "${TRIVY_CONFIG_ARGS[@]}" ${TRIVY_VEX_ARGS[@]+"${TRIVY_VEX_ARGS[@]}"} "${TRIVY_FS_EXTRA[@]}" --timeout 10m --severity HIGH,CRITICAL --exit-code 1 2>&1); then
  echo "❌ [Trivy FS] Vulnerabilidades HIGH/CRITICAL detectadas:" >&2
  echo "${FS_OUT}" >&2
  exit 1
fi

if [ -n "${IAC_FINGERPRINT}" ]; then
  if mkdir -p "${CACHE_DIR}" 2>/dev/null; then
    chmod 700 "${REPO_ROOT}/.agents/.cache" "${CACHE_DIR}" 2>/dev/null || true
    rm -f "${CACHE_DIR}/marker_"* 2>/dev/null || true
    : >"${CACHE_MARKER}" 2>/dev/null || true
    chmod 600 "${CACHE_MARKER}" 2>/dev/null || true
  fi
fi

echo "✔ [Trivy] IaC (HIGH/CRIT=0) y File System (HIGH/CRIT=0) verificados sin hallazgos."
exit 0
