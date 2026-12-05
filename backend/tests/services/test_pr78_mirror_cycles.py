"""The mirror sync and signing packages stay free of import cycles.

The AST check counts function-local imports as edges, so a deferred import
cannot hide a cycle. The remaining tests hold the public import surface and
the lazy engine loading of both packages.
"""

from __future__ import annotations

import ast
import inspect
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import pytest

from app.services import (
    mirror_signing,
    mirror_signing_contracts,
    mirror_sync,
    mirror_sync_contracts,
)
from app.services.mirror_signing import deb as signing_deb
from app.services.mirror_signing import rpm as signing_rpm
from app.services.mirror_sync import deb as sync_deb
from app.services.mirror_sync import rpm as sync_rpm

BACKEND = Path(__file__).resolve().parents[2]
SYNC_CONTRACTS = "app.services.mirror_sync_contracts"
SIGNING_CONTRACTS = "app.services.mirror_signing_contracts"
SYNC = "app.services.mirror_sync"
SIGNING = "app.services.mirror_signing"


@pytest.fixture(scope="module", name="graph")
def _graph() -> dict:
    """``module -> imported modules`` for ``app``, local imports included."""
    modules = {}
    for path in (BACKEND / "app").rglob("*.py"):
        parts = list(path.relative_to(BACKEND).with_suffix("").parts)
        is_package = parts[-1] == "__init__"
        if is_package:
            parts.pop()
        modules[".".join(parts)] = (path, is_package)

    graph = {}
    for name, (path, is_package) in modules.items():
        targets = set()
        for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
            if isinstance(node, ast.Import):
                targets.update(alias.name for alias in node.names)
            elif isinstance(node, ast.ImportFrom):
                base = node.module
                if node.level:
                    package = name.split(".")
                    if not is_package:
                        package.pop()
                    package = package[: len(package) - node.level + 1]
                    base = ".".join(package + ([node.module] if node.module else []))
                for alias in node.names:
                    submodule = f"{base}.{alias.name}"
                    targets.add(submodule if submodule in modules else base)
        graph[name] = {t for t in targets if t in modules and t != name}
    return graph


def _reachable(graph: dict, start: str) -> set:
    seen, pending = set(), list(graph[start])
    while pending:
        module = pending.pop()
        if module not in seen:
            seen.add(module)
            pending.extend(graph[module])
    return seen


@pytest.mark.parametrize(
    "module",
    [
        SYNC_CONTRACTS,
        SIGNING_CONTRACTS,
        SYNC,
        f"{SYNC}.deb",
        f"{SYNC}.rpm",
        SIGNING,
        f"{SIGNING}.deb",
        f"{SIGNING}.rpm",
    ],
)
def test_module_is_on_no_import_cycle(graph, module):
    assert module not in _reachable(graph, module)


def test_the_graph_sees_the_function_local_engine_imports(graph):
    for package, leaf in ((SYNC, SYNC_CONTRACTS), (SIGNING, SIGNING_CONTRACTS)):
        assert {f"{package}.deb", f"{package}.rpm"} <= graph[package]
        for family in ("deb", "rpm"):
            assert leaf in graph[f"{package}.{family}"]


@pytest.mark.parametrize(
    "package, contracts, names",
    [
        (
            mirror_sync,
            mirror_sync_contracts,
            (
                "ERROR_TAIL_BYTES",
                "SyncResult",
                "_run_subprocess",
                "decode_string_list",
                "refuse_credential_url",
            ),
        ),
        (
            mirror_signing,
            mirror_signing_contracts,
            ("SigningResult", "containment_refusal"),
        ),
    ],
)
def test_packages_re_export_the_shared_definitions(package, contracts, names):
    for name in names:
        assert getattr(package, name) is getattr(contracts, name)
        assert name in package.__all__
    for name in package.__all__:
        assert hasattr(package, name)


def test_engines_use_the_definitions_the_packages_export():
    for engine in (sync_deb, sync_rpm):
        assert engine.SyncResult is mirror_sync.SyncResult
        assert engine._run_subprocess is mirror_sync._run_subprocess
        assert engine.refuse_credential_url is mirror_sync.refuse_credential_url
    assert sync_deb._decode_string_list is mirror_sync.decode_string_list
    for engine in (signing_deb, signing_rpm):
        assert engine.SigningResult is mirror_signing.SigningResult
        assert engine.containment_refusal is mirror_signing.containment_refusal
    assert signing_rpm._atomic_write_bytes is signing_deb._atomic_write_bytes


def test_public_signatures_are_unchanged():
    expected = {
        mirror_sync.engine_for: "(mirror) -> 'SyncEngine'",
        mirror_sync.refuse_credential_url: "(mirror) -> 'Optional[SyncResult]'",
        mirror_sync.decode_string_list: (
            "(raw: 'Optional[str]', field_name: 'str') -> 'List[str]'"
        ),
        mirror_sync._run_subprocess: (
            "(argv: 'Sequence[str]', *, timeout_seconds: 'int', "
            "missing_binary_msg: 'str', label: 'str', "
            "cwd: 'Optional[str]' = None, "
            "env_overrides: 'Optional[dict]' = None) -> 'SyncResult'"
        ),
        mirror_signing.engine_for: "(mirror) -> 'SigningEngine'",
        mirror_signing.containment_refusal: (
            "(tree: 'Path', metadata: 'Iterable[Path]') -> 'Optional[str]'"
        ),
    }
    for function, signature in expected.items():
        assert str(inspect.signature(function)) == signature


@pytest.mark.parametrize(
    "package, family, engine",
    [
        (mirror_sync, "deb", sync_deb.DebSyncEngine),
        (mirror_sync, "rpm", sync_rpm.RpmSyncEngine),
        (mirror_signing, "deb", signing_deb.DebSigningEngine),
        (mirror_signing, "rpm", signing_rpm.RpmSigningEngine),
    ],
)
def test_engine_for_dispatches_by_package_family(package, family, engine):
    assert isinstance(
        package.engine_for(SimpleNamespace(package_family=family)), engine
    )


def test_patching_subprocess_through_the_sync_package_reaches_the_runner():
    with patch(f"{SYNC}.subprocess.run", side_effect=FileNotFoundError) as run:
        result = mirror_sync._run_subprocess(
            ["tool"], timeout_seconds=1, missing_binary_msg="absent", label="tool"
        )
    run.assert_called_once()
    assert (result.ok, result.error_text) == (False, "absent")


def _fresh_interpreter(code: str, *flags: str) -> None:
    done = subprocess.run(
        [sys.executable, *flags, "-c", code],
        cwd=BACKEND,
        capture_output=True,
        text=True,
        timeout=120,
        check=False,
    )
    assert done.returncode == 0, done.stderr[-2000:]


@pytest.mark.parametrize(
    "module",
    [SYNC_CONTRACTS, SIGNING_CONTRACTS, SIGNING, f"{SIGNING}.deb", f"{SIGNING}.rpm"],
)
def test_module_imports_first_in_a_fresh_interpreter(module):
    _fresh_interpreter(f"import {module}")


@pytest.mark.parametrize("package", [SYNC, SIGNING])
def test_importing_a_package_loads_no_engine(package):
    _fresh_interpreter(
        f"import sys, {package}\n"
        f"assert '{package}.deb' not in sys.modules\n"
        f"assert '{package}.rpm' not in sys.modules\n"
    )


def test_signing_dispatch_needs_no_database_layer_or_site_packages():
    # -S leaves site-packages off the path, so any third-party import fails.
    _fresh_interpreter(
        "import sys\n"
        "from types import SimpleNamespace\n"
        f"from {SIGNING} import engine_for\n"
        "for family in ('deb', 'rpm'):\n"
        "    engine_for(SimpleNamespace(package_family=family))\n"
        "assert 'app.db.models' not in sys.modules\n"
        "assert 'sqlalchemy' not in sys.modules\n",
        "-S",
    )
