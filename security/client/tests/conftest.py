"""Shared fixtures for the PDP host test suite."""

from __future__ import annotations

import shutil
import sys
import tempfile
from collections.abc import Iterator
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).parent))


@pytest.fixture()
def sock_dir() -> Iterator[Path]:
    """Short directory for bind tests (AF_UNIX paths cap at ~104 bytes)."""
    path = Path(tempfile.mkdtemp(prefix="tsec-"))
    try:
        yield path
    finally:
        shutil.rmtree(path, ignore_errors=True)


def pytest_ignore_collect(collection_path, config):
    """Skip this package's tests where Unix-domain sockets do not exist."""
    import socket

    return not hasattr(socket, "AF_UNIX")
