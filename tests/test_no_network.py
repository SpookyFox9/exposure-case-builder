"""The engine and the MCP server make no network calls (README, "Every outbound destination").

`scripts/fetch_tenable.py` is the only outbound path. No module under `src/` may directly import a network library,
and importing the whole package must not load casekit's optional `fetch` module, so the documented outbound list stays
complete. (The `mcp` SDK itself imports HTTP transports; the server uses only its stdio transport.)
"""

import ast
import subprocess
import sys
from pathlib import Path

import pytest

SRC = Path(__file__).resolve().parent.parent / "src" / "exposure_case"
SOURCES = sorted(SRC.rglob("*.py"))
NETWORK = {
    "aiohttp",
    "casekit.fetch",
    "ftplib",
    "http",
    "httpx",
    "httpx2",
    "mcp.client",
    "requests",
    "smtplib",
    "socket",
    "ssl",
    "urllib",
    "urllib3",
    "xmlrpc",
}


def imported_modules(path: Path) -> set[str]:
    names: set[str] = set()
    for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
        if isinstance(node, ast.Import):
            names.update(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            names.add(node.module)
            names.update(f"{node.module}.{alias.name}" for alias in node.names)
    return names


def is_network(name: str) -> bool:
    return any(name == banned or name.startswith(banned + ".") for banned in NETWORK)


@pytest.mark.unit
def test_the_scan_covers_the_engine_and_the_server():
    names = {p.name for p in SOURCES}
    assert {"server.py", "service.py", "ingest.py", "export.py"} <= names


@pytest.mark.unit
@pytest.mark.parametrize("path", SOURCES, ids=lambda p: str(p.relative_to(SRC)))
def test_no_source_module_imports_a_network_library(path):
    assert not [name for name in imported_modules(path) if is_network(name)]


@pytest.mark.unit
@pytest.mark.parametrize(
    "source",
    ["import urllib.request", "from http import client", "from casekit import fetch as f", "import casekit.fetch"],
)
def test_the_scan_catches_each_import_form(tmp_path, source):
    probe = tmp_path / "probe.py"
    probe.write_text(f"def later():\n    {source}\n", encoding="utf-8")
    assert any(is_network(name) for name in imported_modules(probe))


@pytest.mark.integration
def test_importing_every_module_does_not_load_casekit_fetch():
    parts = [p.relative_to(SRC).with_suffix("").parts for p in SOURCES]
    modules = [".".join(("exposure_case", *part)) for part in parts if part[-1] != "__init__"]
    probe = (
        "import importlib, sys\n"
        f"for m in {modules!r}:\n"
        "    importlib.import_module(m)\n"
        "print('casekit.fetch' in sys.modules)\n"
    )
    result = subprocess.run([sys.executable, "-c", probe], capture_output=True, text=True, encoding="utf-8", check=True)
    assert result.stdout.strip() == "False"
