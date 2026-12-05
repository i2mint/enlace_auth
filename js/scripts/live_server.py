"""Serve a throwaway enlace gateway for ``tests/live.test.ts`` (the contract test).

One app, ``notes``, with ``user_store = true``, and two accounts, all in a fresh
temporary folder. It prints the URL, then serves until stopped::

    python js/scripts/live_server.py            # prints http://127.0.0.1:<port>
    ENLACE_STORE_LIVE_URL=http://127.0.0.1:<port> npm test   # from js/

Needs enlace and enlace_auth importable (``pip install -e .`` at the repo root).
"""

from __future__ import annotations

import os
import socket
import sys
import tempfile
import time
from pathlib import Path

EMAIL = "live@example.com"
OTHER_EMAIL = "other@example.com"  # for the "another account signed in" test
PASSWORD = "live-test-password-long-enough"


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def main() -> None:
    import uvicorn
    from enlace.base import PlatformConfig
    from enlace.compose import build_backend
    from enlace.discover import discover_apps

    from enlace_auth import plugin as auth_plugin
    from enlace_auth.auth.passwords import hash_password
    from enlace_auth.stores import make_file_store_factory

    root = Path(tempfile.mkdtemp(prefix="enlace-store-live-"))
    app_dir = root / "apps" / "notes"
    app_dir.mkdir(parents=True)
    (app_dir / "server.py").write_text("from fastapi import FastAPI\napp = FastAPI()\n")
    (app_dir / "app.toml").write_text('access = "public"\nuser_store = true\n')
    os.environ.setdefault(
        "ENLACE_SIGNING_KEY", "live-test-signing-key-thirty-two-bytes!"
    )
    platform_store = root / "platform"
    config = PlatformConfig(
        apps_dir=root / "apps",
        auth={
            "enabled": True,
            "secure_cookies": False,
            "stores": {"backend": "file", "path": str(platform_store)},
        },
        stores={"user_data": {"backend": "file", "path": str(root / "user_data")}},
    )
    app = build_backend(discover_apps(config), plugins=[auth_plugin])
    users = make_file_store_factory(str(platform_store))("users")
    for email in (EMAIL, OTHER_EMAIL):
        users[email] = {
            "password_hash": hash_password(PASSWORD),
            "created_at": time.time(),
        }
    port = _free_port()
    print(f"http://127.0.0.1:{port}", flush=True)
    uvicorn.run(app, host="127.0.0.1", port=port, log_level="warning")


if __name__ == "__main__":
    sys.exit(main())
