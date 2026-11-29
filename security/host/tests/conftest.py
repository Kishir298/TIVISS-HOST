"""Shared fixtures for the PDP host test suite."""

from __future__ import annotations

import shutil
import tempfile
from collections.abc import Iterator
from pathlib import Path

import pytest


@pytest.fixture()
def sock_dir() -> Iterator[Path]:
    """Short directory for bind tests (AF_UNIX paths cap at ~104 bytes)."""
    path = Path(tempfile.mkdtemp(prefix="tsec-"))
    try:
        yield path
    finally:
        shutil.rmtree(path, ignore_errors=True)


def pytest_collection_modifyitems(config, items):
    if hasattr(__import__("socket"), "AF_UNIX"):
        return
    import pytest as _pytest

    skip = _pytest.mark.skip(reason="Unix-domain sockets are not available on this platform")
    for item in items:
        if item.path.name in {"test_server.py", "test_cli.py"}:
            item.add_marker(skip)
