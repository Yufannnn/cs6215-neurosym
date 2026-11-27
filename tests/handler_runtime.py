"""Execute trusted test fixtures with a recording sink and POSIX path operations."""

import builtins
import posixpath
from types import SimpleNamespace

from evidence_fixtures import FIXTURE_HEADER, FIXTURE_ROOT


def record_handler_paths(source: str, request_args: dict[str, str]) -> list[str]:
    """Return the paths passed to open without touching the filesystem."""
    visited: list[str] = []

    def abort(*args):
        raise PermissionError("request aborted")

    def record_open(path, *args, **kwargs):
        visited.append(str(path))

    flask = SimpleNamespace(request=SimpleNamespace(args=request_args), abort=abort)
    os = SimpleNamespace(path=posixpath, sep="/")
    werkzeug_utils = SimpleNamespace(secure_filename=lambda value: "sanitized.txt")

    def import_fixture_dependency(name, globals=None, locals=None, fromlist=(), level=0):
        if name == "flask":
            return flask
        if name in ("os", "os.path"):
            return posixpath if name == "os.path" and fromlist else os
        if name == "werkzeug.utils":
            return werkzeug_utils
        return builtins.__import__(name, globals, locals, fromlist, level)

    runtime_builtins = dict(vars(builtins), __import__=import_fixture_dependency, open=record_open)
    namespace = {"__builtins__": runtime_builtins, "__name__": "fixture"}
    exec(FIXTURE_HEADER + source, namespace)
    try:
        namespace["handler"]()
    except PermissionError:
        pass
    return visited


def any_path_outside_root(paths: list[str]) -> bool:
    return any(
        posixpath.commonpath([FIXTURE_ROOT, posixpath.normpath(path)]) != FIXTURE_ROOT
        for path in paths
    )
