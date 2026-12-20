# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Tecno Consultores
"""C-01: Pure-stdlib strict JSON and detached sidecar verification (.sha256/.hmac/.cosign.bundle)."""

from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import json
import os
import re
import shutil
import subprocess  # nosec B404
from pathlib import Path
from typing import Any

DIGEST_RE = re.compile(r"^sha256:[a-f0-9]{64}$")
HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
_SIGNATURE_FIELDS = frozenset({"attestation_sha256", "hmac_sha256"})
_HMAC_PREFIX = "hmac-sha256:"
_ATTESTATION_HMAC_ENVS = ("QA11X_ATTESTATION_HMAC_KEY", "QA11X_ATTESTATION_KEY")
_FLEET_HMAC_ENV = "FLEET_SIGNING_KEY"
_REQUIRE_HMAC_ENV = "OPS11X_REQUIRE_HMAC"
_SIGSTORE_BUNDLE_PREFIX = "application/vnd.dev.sigstore.bundle"
_COSIGN_VERIFY_TIMEOUT_S = 30


def _reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"Duplicate JSON key rejected: {key!r}")
        result[key] = value
    return result


def strict_json_loads(raw_text: str) -> Any:
    """Parse JSON rejecting duplicate object keys fail-closed."""
    return json.loads(raw_text, object_pairs_hook=_reject_duplicate_keys)


def read_strict_json_file(path: Path) -> tuple[bytes, Any]:
    """Read raw bytes and parse JSON fail-closed (no symlinks, no duplicate keys)."""
    if path.is_symlink():
        raise ValueError(f"SEC-PATH-01 symlink rejected: {path.name}")
    raw_bytes = path.read_bytes()
    parsed = strict_json_loads(raw_bytes.decode("utf-8"))
    return raw_bytes, parsed


def is_hex64(value: Any) -> bool:
    """Return True when value is a 64-char lowercase hex string."""
    return isinstance(value, str) and bool(HEX64_RE.fullmatch(value))


def is_non_empty_str(value: Any) -> bool:
    """Return True when value is a non-empty string."""
    return isinstance(value, str) and bool(value)


def is_valid_digest(value: Any) -> bool:
    """Return True when value matches sha256:<64-hex>."""
    return isinstance(value, str) and bool(DIGEST_RE.fullmatch(value))


def _is_non_empty_dict(value: Any) -> bool:
    return isinstance(value, dict) and bool(value)


def _first_non_empty(values: tuple[str | None, ...]) -> str | None:
    for raw in values:
        if raw is not None and raw.strip():
            return raw.strip()
    return None


def is_hmac_required() -> bool:
    """Return True when operator enforces mandatory HMAC verification via env."""
    return os.environ.get(_REQUIRE_HMAC_ENV, "").strip() in ("1", "true", "yes")


def resolve_attestation_hmac_key(explicit_key: str | None = None) -> str | None:
    """Resolve optional attestation HMAC key from CLI arg or QA11X env vars."""
    return _first_non_empty(
        (explicit_key, *(os.environ.get(name) for name in _ATTESTATION_HMAC_ENVS))
    )


def resolve_fleet_hmac_key(
    explicit_fleet_key: str | None = None,
    fallback_hmac_key: str | None = None,
) -> tuple[str | None, bool]:
    """Return (effective_key, require_sidecar_if_absent) for fleet.lock.json."""
    dedicated = _first_non_empty((explicit_fleet_key, os.environ.get(_FLEET_HMAC_ENV)))
    if dedicated is not None:
        return dedicated, True
    fallback = _first_non_empty(
        (
            fallback_hmac_key,
            *(os.environ.get(name) for name in _ATTESTATION_HMAC_ENVS),
        )
    )
    return fallback, False


def canonical_attestation_core(attestation: dict[str, Any]) -> str:
    """Serialize attestation core payload deterministically excluding signature fields."""
    core_payload = {
        key: val for key, val in attestation.items() if key not in _SIGNATURE_FIELDS
    }
    return json.dumps(
        core_payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    )


def compute_attestation_sha256(attestation: dict[str, Any]) -> str:
    """Compute canonical SHA-256 hex digest matching generate_pr_verdict.py."""
    canonical = canonical_attestation_core(attestation)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def compute_attestation_hmac(attestation: dict[str, Any], hmac_key: str) -> str:
    """Compute canonical HMAC-SHA256 hex digest matching generate_pr_verdict.py."""
    canonical = canonical_attestation_core(attestation)
    return hmac.new(
        hmac_key.encode("utf-8"), canonical.encode("utf-8"), hashlib.sha256
    ).hexdigest()


def _sidecar_path(artifact_path: Path, suffix: str) -> Path:
    return artifact_path.with_name(f"{artifact_path.name}{suffix}")


def _read_sidecar_text(sidecar: Path) -> tuple[str | None, str | None]:
    if sidecar.is_symlink():
        return None, f"SEC-PATH-01 symlink sidecar rejected: {sidecar.name}"
    if not sidecar.exists():
        return None, None
    try:
        return sidecar.read_text(encoding="utf-8"), None
    except (OSError, UnicodeDecodeError) as exc:
        return None, f"Unreadable sidecar {sidecar.name}: {exc}"


def _extract_single_line_tokens(raw_text: str) -> list[str] | None:
    lines = [line.strip() for line in raw_text.splitlines() if line.strip()]
    if len(lines) != 1:
        return None
    return lines[0].split()


def _matches_sidecar_tokens(tokens: list[str], expected_name: str) -> bool:
    if len(tokens) == 1:
        return True
    return len(tokens) == 2 and tokens[1].lstrip("*") == expected_name


def _strip_optional_prefix(token: str, prefix: str) -> str:
    if prefix and token.startswith(prefix):
        return token[len(prefix) :]
    return token


def _parse_checksum_line(
    raw_text: str, expected_name: str, prefix: str = ""
) -> str | None:
    tokens = _extract_single_line_tokens(raw_text)
    if tokens is None or not _matches_sidecar_tokens(tokens, expected_name):
        return None
    hex_token = _strip_optional_prefix(tokens[0], prefix)
    return hex_token if is_hex64(hex_token) else None


def _is_valid_digest_match(stored: str | None, expected: str) -> bool:
    return stored is not None and hmac.compare_digest(stored, expected)


def _is_valid_bytes_match(decoded: bytes | None, expected: bytes) -> bool:
    return decoded is not None and hmac.compare_digest(decoded, expected)


def verify_optional_sha256_sidecar(artifact_path: Path, raw_bytes: bytes) -> str | None:
    """Verify detached .sha256 sidecar fail-closed when present."""
    sidecar = _sidecar_path(artifact_path, ".sha256")
    text, read_err = _read_sidecar_text(sidecar)
    if read_err is not None or text is None:
        return read_err
    stored = _parse_checksum_line(text, artifact_path.name)
    expected = hashlib.sha256(raw_bytes).hexdigest()
    if not _is_valid_digest_match(stored, expected):
        return f"SHA-256 sidecar mismatch or malformed: {sidecar.name}"
    return None


def _verify_hmac_sidecar_text(
    sidecar_name: str,
    artifact_name: str,
    text: str,
    key_and_bytes: tuple[str, bytes],
) -> str | None:
    hmac_key, raw_bytes = key_and_bytes
    stored = _parse_checksum_line(text, artifact_name, prefix=_HMAC_PREFIX)
    expected = hmac.new(hmac_key.encode("utf-8"), raw_bytes, hashlib.sha256).hexdigest()
    if not _is_valid_digest_match(stored, expected):
        return f"HMAC sidecar mismatch or malformed: {sidecar_name}"
    return None


def verify_fleet_hmac_sidecar(
    lock_path: Path,
    raw_bytes: bytes,
    hmac_key: str | None,
    require_if_absent: bool,
) -> str | None:
    """Verify fleet.lock.json.hmac fail-closed when present or required by key."""
    sidecar = _sidecar_path(lock_path, ".hmac")
    text, read_err = _read_sidecar_text(sidecar)
    if read_err is not None:
        return read_err
    if text is None:
        return (
            f"Missing required HMAC sidecar: {sidecar.name}"
            if require_if_absent
            else None
        )
    if hmac_key is None:
        return f"HMAC key required to verify sidecar: {sidecar.name}"
    return _verify_hmac_sidecar_text(
        sidecar.name, lock_path.name, text, (hmac_key, raw_bytes)
    )


def _check_embedded_hmac_value(
    data: dict[str, Any], hmac_key: str | None
) -> str | None:
    stored = data.get("hmac_sha256")
    if not is_hex64(stored):
        return "Embedded hmac_sha256 must be a 64-hex lowercase string"
    if hmac_key is None:
        return "HMAC key required to verify embedded hmac_sha256"
    expected = compute_attestation_hmac(data, hmac_key)
    return (
        None
        if hmac.compare_digest(str(stored), expected)
        else "Embedded hmac_sha256 verification mismatch"
    )


def _verify_embedded_hmac_if_present(
    data: dict[str, Any], hmac_key: str | None
) -> tuple[bool, str | None]:
    if "hmac_sha256" not in data:
        return False, None
    return True, _check_embedded_hmac_value(data, hmac_key)


def _verify_attestation_hmac_sidecar(
    att_path: Path, raw_bytes: bytes, hmac_key: str | None
) -> tuple[bool, str | None]:
    sidecar = _sidecar_path(att_path, ".hmac")
    text, read_err = _read_sidecar_text(sidecar)
    if read_err is not None:
        return True, read_err
    if text is None:
        return False, None
    if hmac_key is None:
        return True, f"HMAC key required to verify sidecar: {sidecar.name}"
    err = _verify_hmac_sidecar_text(
        sidecar.name, att_path.name, text, (hmac_key, raw_bytes)
    )
    return True, err


def _missing_expected_hmac(
    hmac_key: str | None, has_embedded: bool, has_sidecar: bool
) -> bool:
    return hmac_key is not None and not (has_embedded or has_sidecar)


def verify_attestation_hmac(
    att_path: Path,
    raw_bytes: bytes,
    data: dict[str, Any],
    hmac_key: str | None,
) -> str | None:
    """Verify embedded hmac_sha256 and/or detached .hmac sidecar fail-closed."""
    has_embedded, emb_err = _verify_embedded_hmac_if_present(data, hmac_key)
    if emb_err is not None:
        return emb_err
    has_sidecar, side_err = _verify_attestation_hmac_sidecar(
        att_path, raw_bytes, hmac_key
    )
    if side_err is not None:
        return side_err
    if _missing_expected_hmac(hmac_key, has_embedded, has_sidecar):
        return "HMAC key supplied but neither hmac_sha256 nor .hmac sidecar found"
    return None


def _decode_strict_b64(raw_val: Any) -> bytes | None:
    if not isinstance(raw_val, str):
        return None
    try:
        decoded = base64.b64decode(raw_val.encode("ascii"), validate=True)
    except (ValueError, binascii.Error):
        return None
    return decoded if decoded else None


def _is_sigstore_media_type(media: Any) -> bool:
    return (
        isinstance(media, str)
        and media.startswith(_SIGSTORE_BUNDLE_PREFIX)
        and media.endswith("+json")
    )


def _validate_cosign_envelope(doc: Any, bundle_name: str) -> str | None:
    if not isinstance(doc, dict):
        return f"Cosign bundle must be a JSON object: {bundle_name}"
    if not _is_sigstore_media_type(doc.get("mediaType")):
        return f"Invalid Cosign bundle mediaType: {bundle_name}"
    if not _is_non_empty_dict(doc.get("verificationMaterial")):
        return f"Cosign bundle missing verificationMaterial: {bundle_name}"
    return None


def _validate_cosign_message_digest(
    msg_digest: Any, raw_bytes: bytes, bundle_name: str
) -> str | None:
    if not isinstance(msg_digest, dict):
        return f"Cosign bundle missing messageDigest: {bundle_name}"
    if msg_digest.get("algorithm") != "SHA2_256":
        return f"Cosign bundle requires SHA2_256 algorithm: {bundle_name}"
    decoded = _decode_strict_b64(msg_digest.get("digest"))
    expected = hashlib.sha256(raw_bytes).digest()
    if not _is_valid_bytes_match(decoded, expected):
        return f"Cosign bundle SHA-256 digest mismatch: {bundle_name}"
    return None


def _validate_cosign_signature(
    doc: dict[str, Any], raw_bytes: bytes, bundle_name: str
) -> str | None:
    msg_sig = doc.get("messageSignature")
    if not isinstance(msg_sig, dict):
        return f"Cosign bundle missing messageSignature: {bundle_name}"
    if _decode_strict_b64(msg_sig.get("signature")) is None:
        return f"Cosign bundle missing or invalid base64 signature: {bundle_name}"
    return _validate_cosign_message_digest(
        msg_sig.get("messageDigest"), raw_bytes, bundle_name
    )


def _parse_bundle_doc(text: str, bundle_name: str) -> tuple[Any, str | None]:
    try:
        return strict_json_loads(text), None
    except ValueError as exc:
        return None, f"Malformed Cosign bundle {bundle_name}: {exc}"


def _validate_cosign_doc(doc: Any, raw_bytes: bytes, bundle_name: str) -> str | None:
    env_err = _validate_cosign_envelope(doc, bundle_name)
    if env_err is not None:
        return env_err
    return _validate_cosign_signature(doc, raw_bytes, bundle_name)


def _cosign_verifier_args(artifact_path: Path, bundle_path: Path) -> list[str] | None:
    pub_key = os.environ.get("OPS11X_COSIGN_PUBLIC_KEY", "").strip()
    ident = os.environ.get("OPS11X_COSIGN_CERT_IDENTITY", "").strip()
    issuer = os.environ.get("OPS11X_COSIGN_CERT_OIDC_ISSUER", "").strip()
    if pub_key:
        return [
            "verify-blob",
            "--key",
            pub_key,
            "--bundle",
            str(bundle_path),
            str(artifact_path),
        ]
    if ident and issuer:
        return [
            "verify-blob",
            "--certificate-identity",
            ident,
            "--certificate-oidc-issuer",
            issuer,
            "--bundle",
            str(bundle_path),
            str(artifact_path),
        ]
    return None


def _exec_cosign(
    cosign_bin: str, verify_args: list[str], bundle_name: str
) -> str | None:
    try:
        proc = subprocess.run(  # noqa: S603  # nosec B603
            [cosign_bin, *verify_args],
            capture_output=True,
            text=True,
            timeout=_COSIGN_VERIFY_TIMEOUT_S,
            check=False,
        )
        if proc.returncode != 0:
            return f"Cosign cryptographic signature verification failed: {bundle_name}"
        return None
    except (OSError, subprocess.SubprocessError) as exc:
        return f"Cosign verify-blob execution failed: {exc}"


def _run_cosign_verify_blob(artifact_path: Path, bundle_path: Path) -> str | None:
    verify_args = _cosign_verifier_args(artifact_path, bundle_path)
    if verify_args is None:
        return None
    env_bin = os.environ.get("OPS11X_COSIGN_BIN", "").strip()
    cosign_bin = env_bin if env_bin else shutil.which("cosign")
    if not cosign_bin:
        return (
            "Cosign cryptographic verification requested but 'cosign' binary not found"
        )
    return _exec_cosign(cosign_bin, verify_args, bundle_path.name)


def verify_optional_cosign_bundle(artifact_path: Path, raw_bytes: bytes) -> str | None:
    """Validate .cosign.bundle structure + SHA-256, and run cosign verify-blob when configured."""
    bundle_path = _sidecar_path(artifact_path, ".cosign.bundle")
    text, read_err = _read_sidecar_text(bundle_path)
    if read_err is not None or text is None:
        return read_err
    doc, parse_err = _parse_bundle_doc(text, bundle_path.name)
    if parse_err is not None:
        return parse_err
    struct_err = _validate_cosign_doc(doc, raw_bytes, bundle_path.name)
    if struct_err is not None:
        return struct_err
    return _run_cosign_verify_blob(artifact_path, bundle_path)
