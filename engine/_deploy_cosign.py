# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Tecno Consultores
"""C-01: Pure-stdlib Cosign Sigstore bundle structural and cryptographic verification."""

from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import os
import re
import shutil
import subprocess  # nosec B404
from pathlib import Path
from typing import Any

_SIGSTORE_BUNDLE_PREFIX = "application/vnd.dev.sigstore.bundle"
_COSIGN_VERIFY_TIMEOUT_S = 30
_SAFE_COSIGN_NAME_RE = re.compile(r"^cosign(?:-[a-z0-9._-]+)?$")


def _is_non_empty_dict(value: Any) -> bool:
    return isinstance(value, dict) and bool(value)


def _decode_strict_b64(raw_val: Any) -> bytes | None:
    if not isinstance(raw_val, str):
        return None
    try:
        decoded = base64.b64decode(raw_val.encode("ascii"), validate=True)
    except (ValueError, binascii.Error):
        return None
    return decoded if decoded else None


def _is_valid_bytes_match(decoded: bytes | None, expected: bytes) -> bool:
    return decoded is not None and hmac.compare_digest(decoded, expected)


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


def validate_cosign_doc(doc: Any, raw_bytes: bytes, bundle_name: str) -> str | None:
    """Validate Cosign Sigstore bundle envelope, signature, and SHA2_256 digest."""
    env_err = _validate_cosign_envelope(doc, bundle_name)
    if env_err is not None:
        return env_err
    return _validate_cosign_signature(doc, raw_bytes, bundle_name)


def _has_leading_dash(values: tuple[str, ...]) -> bool:
    return any(val.startswith("-") for val in values)


def _pubkey_verify_args(
    pub_key: str, artifact_path: Path, bundle_path: Path
) -> list[str] | None:
    if not pub_key or _has_leading_dash(
        (pub_key, str(bundle_path), str(artifact_path))
    ):
        return None
    return [
        "verify-blob",
        "--key",
        pub_key,
        "--bundle",
        str(bundle_path),
        str(artifact_path),
    ]


def _oidc_verify_args(artifact_path: Path, bundle_path: Path) -> list[str] | None:
    ident = os.environ.get("OPS11X_COSIGN_CERT_IDENTITY", "").strip()
    issuer = os.environ.get("OPS11X_COSIGN_CERT_OIDC_ISSUER", "").strip()
    if not (ident and issuer):
        return None
    if _has_leading_dash((ident, issuer, str(bundle_path), str(artifact_path))):
        return None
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


def _cosign_verifier_args(artifact_path: Path, bundle_path: Path) -> list[str] | None:
    pub_key = os.environ.get("OPS11X_COSIGN_PUBLIC_KEY", "").strip()
    args = _pubkey_verify_args(pub_key, artifact_path, bundle_path)
    return args if args is not None else _oidc_verify_args(artifact_path, bundle_path)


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


def _has_invalid_cosign_chars(raw_bin: str) -> bool:
    return "\x00" in raw_bin or any(ch.isspace() for ch in raw_bin)


def _is_valid_cosign_path(bin_path: Path) -> bool:
    if not bin_path.is_absolute() or ".." in bin_path.parts:
        return False
    if not _SAFE_COSIGN_NAME_RE.fullmatch(bin_path.name):
        return False
    return not bin_path.is_symlink() and not bin_path.is_dir()


def validate_cosign_bin(raw_bin: str) -> str | None:
    """Validate an explicit OPS11X_COSIGN_BIN path against traversal/symlink spoofing."""
    if _has_invalid_cosign_chars(raw_bin):
        return None
    return raw_bin if _is_valid_cosign_path(Path(raw_bin)) else None


def run_cosign_verify_blob(artifact_path: Path, bundle_path: Path) -> str | None:
    """Run cosign verify-blob fail-closed when a .cosign.bundle sidecar is present."""
    verify_args = _cosign_verifier_args(artifact_path, bundle_path)
    if verify_args is None:
        return (
            "Cosign bundle present but neither OPS11X_COSIGN_PUBLIC_KEY nor "
            f"OIDC identity/issuer configured: {bundle_path.name}"
        )
    env_bin = os.environ.get("OPS11X_COSIGN_BIN", "").strip()
    if env_bin:
        cosign_bin = validate_cosign_bin(env_bin)
        if cosign_bin is None:
            return f"Invalid or disallowed OPS11X_COSIGN_BIN path: {env_bin}"
    else:
        cosign_bin = shutil.which("cosign")
    if not cosign_bin:
        return (
            "Cosign cryptographic verification requested but 'cosign' binary not found"
        )
    return _exec_cosign(cosign_bin, verify_args, bundle_path.name)
