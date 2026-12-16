#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Tecno Consultores
# REQ-005: Reproducible offline Docker .deb builder for Ubuntu LTS (24.04) & Debian Stable (12).
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
readonly SCRIPT_DIR
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"
readonly REPO_ROOT
readonly QA_BASH_IMAGE="${QA_BASH_IMAGE:-sinfallas/base-bash-qa@sha256:9aa9aff39303b33268917378585f1706cfec079a02aaabc6bf29c8df2cd5059d}"
readonly DOCKER_BIN="${OPS11X_DOCKER_BIN:-docker}"
export SOURCE_DATE_EPOCH="${SOURCE_DATE_EPOCH:-1765800000}"
export TZ="UTC"
export LC_ALL="C"

readonly PACKAGES=("ops-11x-deploy-gate" "ops-11x-target-host" "ops-11x-runner-host")
readonly DISTROS=("ubuntu24.04" "debian12")

verify_reproducible=0
out_dir="${SCRIPT_DIR}/dist"
validate_deb_file=""
validate_deb_pkg=""

parse_args() {
  while [ "$#" -gt 0 ]; do
    case "$1" in
      --verify-reproducible)
        verify_reproducible=1
        shift
        ;;
      --out-dir)
        out_dir="$2"
        shift 2
        ;;
      --validate-deb)
        validate_deb_file="$2"
        validate_deb_pkg="$3"
        shift 3
        ;;
      *)
        printf 'Unknown argument: %s\n' "$1" >&2
        exit 2
        ;;
    esac
  done
}

delegate_to_docker() {
  local -a args=("--out-dir" "/app/packaging/deb/dist")
  if [ "${verify_reproducible}" = "1" ]; then
    args+=("--verify-reproducible")
  fi
  "${DOCKER_BIN}" run --rm --restart=no --init \
    --cpus=2 --memory=1g --pids-limit=256 \
    --cap-drop=ALL --security-opt=no-new-privileges:true \
    --network none \
    -u "$(id -u):$(id -g)" \
    -e HOME=/tmp \
    -e OPS11X_IN_DOCKER=1 \
    -e SOURCE_DATE_EPOCH="${SOURCE_DATE_EPOCH}" \
    -v "${REPO_ROOT}:/app" \
    -w /app \
    "${QA_BASH_IMAGE}" \
    bash /app/packaging/deb/build-deb-offline.sh "${args[@]}"
}

validate_deb_policy() {
  local deb_file="$1"
  local pkg_name="$2"
  local info
  info="$(dpkg-deb --info "${deb_file}")"

  for field in "Package:" "Version:" "Architecture:" "Maintainer:" "Description:"; do
    if ! printf '%s\n' "${info}" | grep -q "${field}"; then
      printf 'Policy error in %s: missing %s\n' "${deb_file}" "${field}" >&2
      return 1
    fi
  done

  if [ "${pkg_name}" = "ops-11x-target-host" ]; then
    if ! printf '%s\n' "${info}" | grep -q "Conflicts:.*gitlab-runner"; then
      printf 'Policy error in %s: missing Conflicts: gitlab-runner\n' "${deb_file}" >&2
      return 1
    fi
    if ! printf '%s\n' "${info}" | grep -q "Depends:.*ops-11x-deploy-gate"; then
      printf 'Policy error in %s: missing Depends: ops-11x-deploy-gate\n' "${deb_file}" >&2
      return 1
    fi
  fi

  local contents
  contents="$(dpkg-deb --contents "${deb_file}")"
  if printf '%s\n' "${contents}" | grep -Eq '^[-d].{7}w'; then
    printf 'Policy error in %s: world-writable path detected\n' "${deb_file}" >&2
    return 1
  fi

  local etc_files conffiles_list etc_path
  etc_files="$(printf '%s\n' "${contents}" | awk '$1 ~ /^-/ && $6 ~ /^\.\/etc\// {sub(/^\./, "", $6); print $6}')"
  if [ -n "${etc_files}" ]; then
    conffiles_list="$(dpkg-deb --info "${deb_file}" conffiles 2>/dev/null || true)"
    while IFS= read -r etc_path; do
      if ! printf '%s\n' "${conffiles_list}" | grep -Fxq "${etc_path}"; then
        printf 'Policy error in %s: %s missing from DEBIAN/conffiles\n' "${deb_file}" "${etc_path}" >&2
        return 1
      fi
    done <<<"${etc_files}"
  fi

  if command -v lintian >/dev/null 2>&1; then
    lintian --fail-on error "${deb_file}"
  fi
}

build_once() {
  local target_dir="$1"
  local work_root
  work_root="$(mktemp -d /tmp/ops11x-deb-XXXXXX)"

  mkdir -p "${target_dir}"

  local distro pkg src_dir stage_dir base_ver full_ver out_deb
  for distro in "${DISTROS[@]}"; do
    for pkg in "${PACKAGES[@]}"; do
      src_dir="${SCRIPT_DIR}/${pkg}"
      stage_dir="${work_root}/${pkg}-${distro}"
      cp -a "${src_dir}" "${stage_dir}"

      base_ver="$(sed -nE 's/^Version:[[:space:]]*([^[:space:]]+)$/\1/p' "${stage_dir}/DEBIAN/control")"
      full_ver="${base_ver}+${distro}"
      sed -i -E "s|^Version:.*$|Version: ${full_ver}|" "${stage_dir}/DEBIAN/control"

      find "${stage_dir}" -type d -exec chmod 0755 {} +
      find "${stage_dir}" -type f -exec chmod 0644 {} +
      if [ -f "${stage_dir}/DEBIAN/postinst" ]; then
        chmod 0755 "${stage_dir}/DEBIAN/postinst"
      fi
      if [ -f "${stage_dir}/usr/local/lib/ops-11x/deploy-gate" ]; then
        chmod 0755 "${stage_dir}/usr/local/lib/ops-11x/deploy-gate"
      fi

      find "${stage_dir}" -exec touch -h -d "@${SOURCE_DATE_EPOCH}" {} +

      out_deb="${target_dir}/${pkg}_${full_ver}_all.deb"
      dpkg-deb --root-owner-group --uniform-compression -Zgzip --build "${stage_dir}" "${out_deb}" >/dev/null
      validate_deb_policy "${out_deb}" "${pkg}"
    done
  done

  (cd "${target_dir}" && sha256sum ./*.deb | sort) >"${target_dir}/SHA256SUMS"
  rm -rf "${work_root}"
}

main() {
  parse_args "$@"

  if [ -n "${validate_deb_file}" ]; then
    validate_deb_policy "${validate_deb_file}" "${validate_deb_pkg}"
    exit 0
  fi

  if [ "${OPS11X_IN_DOCKER:-0}" != "1" ] && { [ ! -f /.dockerenv ] || [ "${OPS11X_FORCE_DELEGATE:-0}" = "1" ]; }; then
    delegate_to_docker
    exit 0
  fi

  build_once "${out_dir}"

  if [ "${verify_reproducible}" = "1" ]; then
    local second_dir
    second_dir="$(mktemp -d /tmp/ops11x-repro-XXXXXX)"
    build_once "${second_dir}"
    diff -u "${out_dir}/SHA256SUMS" "${second_dir}/SHA256SUMS"
    rm -rf "${second_dir}"
    printf '✅ Reproducible .deb build verified (6/6 identical SHA-256 checksums, SOURCE_DATE_EPOCH=%s)\n' "${SOURCE_DATE_EPOCH}"
  fi
}

main "$@"
