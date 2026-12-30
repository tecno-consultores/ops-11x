# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Tecno Consultores
"""SEC-04 / SEC-PATH-01: Pure-stdlib TOCTOU-free O_NOFOLLOW + fstat(fd)/fchmod(fd) file helpers."""

from __future__ import annotations

import errno
import os
import stat
from pathlib import Path

__all__ = [
    "assert_no_symlink_ancestors",
    "read_regular_nofollow_bytes",
    "write_regular_nofollow_text",
]


def assert_no_symlink_ancestors(target: Path) -> None:
    """Reject any symlink component along target (ancestors or leaf)."""
    if target.is_absolute():
        probe, parts = Path(target.anchor), target.parts[1:]
    else:
        probe, parts = Path("."), target.parts
    for part in parts:
        probe = probe / part
        if probe.is_symlink():
            raise ValueError(f"SEC-PATH-01 symlink in path rejected: {part}")


def _open_nofollow_ro(path: Path) -> int:
    flags = os.O_RDONLY | os.O_NOFOLLOW | getattr(os, "O_NONBLOCK", 0)
    try:
        return os.open(path, flags)
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise ValueError(f"SEC-PATH-01 symlink rejected: {path.name}") from exc
        raise


def _open_nofollow_wo(path: Path, mode: int) -> int:
    flags = (
        os.O_WRONLY
        | os.O_CREAT
        | os.O_TRUNC
        | os.O_NOFOLLOW
        | getattr(os, "O_NONBLOCK", 0)
    )
    try:
        return os.open(path, flags, mode)
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise ValueError(f"SEC-PATH-01 symlink rejected: {path.name}") from exc
        if exc.errno == errno.ENXIO:
            raise ValueError(
                f"SEC-PATH-01 must be a regular non-symlink file: {path.name}"
            ) from exc
        raise


def _assert_regular_and_mode(
    st: os.stat_result, path: Path, require_mode_0600: bool
) -> None:
    if not stat.S_ISREG(st.st_mode):
        raise ValueError(f"SEC-PATH-01 must be a regular non-symlink file: {path.name}")
    if require_mode_0600 and (stat.S_IMODE(st.st_mode) & 0o077):
        raise ValueError(f"Key file permissions must be 0600 or stricter: {path}")


def _validate_open_read_fd(
    fd: int, path: Path, max_bytes: int, require_mode_0600: bool
) -> None:
    st = os.fstat(fd)
    _assert_regular_and_mode(st, path, require_mode_0600)
    if st.st_size > max_bytes:
        raise ValueError(f"File exceeds {max_bytes} byte limit: {path.name}")


def read_regular_nofollow_bytes(
    path: Path,
    *,
    max_bytes: int,
    require_mode_0600: bool = False,
    check_ancestors: bool = False,
) -> bytes:
    """Read a regular file atomically via O_NOFOLLOW + fstat(fd) with strict size/mode caps."""
    if check_ancestors:
        assert_no_symlink_ancestors(path)
    fd = _open_nofollow_ro(path)
    try:
        _validate_open_read_fd(fd, path, max_bytes, require_mode_0600)
    except BaseException:
        os.close(fd)
        raise
    with os.fdopen(fd, "rb") as handle:
        data = bytes(handle.read(max_bytes + 1))
    if len(data) > max_bytes:
        raise ValueError(f"File exceeds {max_bytes} byte limit: {path.name}")
    return data


def write_regular_nofollow_text(path: Path, content: str, mode: int = 0o644) -> None:
    """Write UTF-8 text atomically via O_NOFOLLOW + fstat(fd) + fchmod(fd)."""
    assert_no_symlink_ancestors(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    fd = _open_nofollow_wo(path, mode)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ValueError(
                f"SEC-PATH-01 must be a regular non-symlink file: {path.name}"
            )
        os.fchmod(fd, mode)
    except BaseException:
        os.close(fd)
        raise
    with os.fdopen(fd, "w", encoding="utf-8") as handle:
        handle.write(content)
