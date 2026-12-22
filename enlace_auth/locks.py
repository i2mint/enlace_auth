"""One lock for a "read, check, write back" that several processes may do at once.

The file stores have no compare-and-set, so whoever rewrites a record from a copy
holds a lock from the read to the write. Imports nothing from enlace_auth.
"""

from __future__ import annotations

import contextlib
import os
import threading
from collections.abc import Callable
from pathlib import Path
from typing import ContextManager

try:
    import fcntl
except ImportError:  # Windows
    fcntl = None  # type: ignore[assignment]

__all__ = ["file_lock", "thread_lock"]


def file_lock(path, *, folder: bool = False) -> Callable[[], ContextManager]:
    """A lock factory over ``flock`` on *path*: exclusive across processes on a host.

    *path* is a file, or with *folder* a directory (one there is anyway): then a command
    an operator runs as another user leaves no lock file that the platform may not open.
    Either is made when missing. For a local filesystem: Linux over NFS cannot lock a
    directory, and other network filesystems lock on one host only.

    Each call returns a fresh context manager. Without ``fcntl`` (Windows) it falls
    back to a process-local lock. Not reentrant.
    """
    path = Path(os.path.expanduser(str(path)))
    local = threading.Lock()

    @contextlib.contextmanager
    def hold():
        with local:  # flock is per open file; threads in one process share it
            if fcntl is None:  # pragma: no cover
                yield
                return
            if folder:
                path.mkdir(parents=True, exist_ok=True)
                fd = os.open(str(path), os.O_RDONLY)
            else:
                path.parent.mkdir(parents=True, exist_ok=True)
                fd = os.open(str(path), os.O_CREAT | os.O_RDWR, 0o600)
            try:
                fcntl.flock(fd, fcntl.LOCK_EX)
                yield
            finally:
                os.close(fd)  # releases the flock

    return hold


def thread_lock() -> Callable[[], ContextManager]:
    """A lock factory that holds within this process only. Not reentrant."""
    lock = threading.Lock()
    return lambda: lock
