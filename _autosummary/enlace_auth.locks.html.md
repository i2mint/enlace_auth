# enlace_auth.locks

One lock for a “read, check, write back” that several processes may do at once.

The file stores have no compare-and-set, so whoever rewrites a record from a copy
holds a lock from the read to the write. Imports nothing from enlace_auth.

### Functions

| [`file_lock`](#enlace_auth.locks.file_lock)(path, \*[, folder])             | A lock factory over `flock` on *path*: exclusive across processes on a host.                                            |
|--------------------------------------------------------------------------------------------|-------------------------------------------------------------------------------------------------------------------------|
| [`striped_file_locks`](#enlace_auth.locks.striped_file_locks)(folder, \*[, stripes]) | `lock(name)`, a [`file_lock()`](#enlace_auth.locks.file_lock) for *name* out of a fixed set in *folder*. |
| [`thread_lock`](#enlace_auth.locks.thread_lock)()                             | A lock factory that holds within this process only.                                                                     |

### enlace_auth.locks.file_lock(path, `*`, folder=False)

A lock factory over `flock` on *path*: exclusive across processes on a host.

*path* is a file, or with *folder* a directory (one there is anyway): then a command
an operator runs as another user leaves no lock file that the platform may not open.
Either is made when missing. For a local filesystem: Linux over NFS cannot lock a
directory, and other network filesystems lock on one host only.

Each call returns a fresh context manager. Without `fcntl` (Windows) it falls
back to a process-local lock. Not reentrant.

* **Return type:**
  [`Callable`](https://docs.python.org/3/library/collections.abc.html#collections.abc.Callable)[[], [`ContextManager`](https://docs.python.org/3/library/typing.html#typing.ContextManager)]

### enlace_auth.locks.striped_file_locks(folder, `*`, stripes=64)

`lock(name)`, a [`file_lock()`](#enlace_auth.locks.file_lock) for *name* out of a fixed set in *folder*.

Two names may share one, so never hold two at once.

```pycon
>>> import tempfile
>>> lock = striped_file_locks(tempfile.mkdtemp())
>>> with lock("ann@example.com/notes/"):
...     pass
```

* **Return type:**
  [`Callable`](https://docs.python.org/3/library/collections.abc.html#collections.abc.Callable)[[[`str`](https://docs.python.org/3/builtins/stdtypes.html#str)], [`ContextManager`](https://docs.python.org/3/library/typing.html#typing.ContextManager)]

### enlace_auth.locks.thread_lock()

A lock factory that holds within this process only. Not reentrant.

* **Return type:**
  [`Callable`](https://docs.python.org/3/library/collections.abc.html#collections.abc.Callable)[[], [`ContextManager`](https://docs.python.org/3/library/typing.html#typing.ContextManager)]
