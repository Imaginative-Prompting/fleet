"""Runtime test-isolation fence so unit tests never discover or message live sessions outside FLEET_TEST_ROOT."""
from __future__ import annotations

import os
from pathlib import Path


def test_root() -> Path | None:
    """Return resolved `FLEET_TEST_ROOT` when running under the test bootstrap, else None."""
    raw = (os.environ.get("FLEET_TEST_ROOT") or "").strip()
    if not raw:
        return None
    try:
        return Path(os.path.realpath(os.path.expanduser(raw)))
    except OSError:
        return Path(raw).expanduser()


def is_test_mode() -> bool:
    """True whenever `FLEET_TEST_ROOT` is active."""
    return test_root() is not None


def profile_root() -> Path | None:
    """Return isolated CLI profile root (`FLEET_PROFILE_ROOT` or `<FLEET_TEST_ROOT>/profiles`), else None."""
    raw = (os.environ.get("FLEET_PROFILE_ROOT") or "").strip()
    if raw:
        try:
            return Path(os.path.realpath(os.path.expanduser(raw)))
        except OSError:
            return Path(raw).expanduser()
    tr = test_root()
    if tr is not None:
        return tr / "profiles"
    return None


def test_caller_name() -> str | None:
    """Return fixed test caller identity ONLY when FLEET_TEST_ROOT test mode is active."""
    if not is_test_mode():
        return None
    explicit = (os.environ.get("FLEET_TEST_CALLER") or "").strip()
    return explicit or "fleet-test-caller"


def is_path_allowed_in_test(path: str | Path | None) -> bool:
    """In test mode allow ONLY paths inside `FLEET_TEST_ROOT`; outside test mode always True."""
    tr = test_root()
    if tr is None:
        return True
    if not path:
        return False
    try:
        real_p = os.path.realpath(os.path.expanduser(str(path)))
        real_tr = str(tr)
        return real_p == real_tr or real_p.startswith(real_tr + os.sep)
    except OSError:
        return False


def assert_socket_allowed(sock_path: str | Path) -> None:
    """Fail closed before opening any AF_UNIX socket outside `FLEET_TEST_ROOT` during tests."""
    if not is_path_allowed_in_test(sock_path):
        raise PermissionError(
            f"Test fence blocked AF_UNIX socket outside FLEET_TEST_ROOT: {sock_path}"
        )


def is_live_daemon_port_blocked(port: int) -> bool:
    """In test mode, refuse accidental loopback calls to live daemon port 7399."""
    if not is_test_mode():
        return False
    env_port = (os.environ.get("FLEET_PORT") or "").strip()
    if not env_port:
        return True
    try:
        return int(port) == 7399
    except (TypeError, ValueError):
        return True
