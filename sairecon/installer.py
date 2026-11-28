"""
Dependency installer for SaiRecon.

`pip` installs the Python libraries/CLI tools; `go install` builds the Go
binaries. System packages (whois, dig) are reported with hints but never
installed silently, because they require root/administrator privileges.
"""
from __future__ import annotations

import os
import shutil
import subprocess
import sys
from typing import Dict, List, Tuple

from sairecon.config import (
    GO_TOOLS,
    OPTIONAL_TOOLS,
    PYTHON_TOOLS,
    REQUIRED_TOOLS,
)
from sairecon.utils import tool_exists

PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
REQUIREMENTS = os.path.join(PROJECT_ROOT, "requirements.txt")


def _run(cmd: List[str], timeout: int = 900) -> Tuple[int, str]:
    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
        )
        return proc.returncode, (proc.stdout or "") + (proc.stderr or "")
    except FileNotFoundError:
        return 127, f"not found: {cmd[0]}"
    except subprocess.TimeoutExpired:
        return -1, f"timeout after {timeout}s: {' '.join(cmd)}"
    except Exception as exc:  # noqa: BLE001
        return -1, str(exc)


def _go_binary_name(package: str) -> str:
    """Derive the installed binary name from a `go install` package path."""
    path = package.split("@", 1)[0]
    parts = [p for p in path.split("/") if p]
    if not parts:
        return package
    name = parts[-1]
    if name.startswith("v") and name[1:].isdigit() and len(parts) >= 2:
        name = parts[-2]
    return name


def _present(binary: str) -> bool:
    # tool_exists() checks PATH, the current venv Scripts/bin directory and
    # %USERPROFILE%\go\bin (which is often missing from PATH on Windows).
    return tool_exists(binary)


def missing_tools(include_optional: bool = False) -> List[str]:
    names = list(REQUIRED_TOOLS)
    if include_optional:
        names += [t for t in OPTIONAL_TOOLS if t not in names]
    else:
        names = [t for t in names if t not in OPTIONAL_TOOLS]
    return [t for t in names if not _present(t)]


def install_python_deps() -> Tuple[bool, str]:
    if not os.path.isfile(REQUIREMENTS):
        return False, f"requirements.txt not found: {REQUIREMENTS}"

    logs: List[str] = []
    commands = [
        [sys.executable, "-m", "pip", "install", "--upgrade",
         "--disable-pip-version-check", "pip"],
        [sys.executable, "-m", "pip", "install",
         "--disable-pip-version-check", "-r", REQUIREMENTS],
        [sys.executable, "-m", "pip", "install",
         "--disable-pip-version-check", *PYTHON_TOOLS],
        [sys.executable, "-m", "pip", "install",
         "--disable-pip-version-check", "-e", PROJECT_ROOT],
    ]
    for cmd in commands:
        rc, out = _run(cmd)
        logs.append(f"$ {subprocess.list2cmdline(cmd)}\n{out[-1200:]}")
        if rc != 0:
            return False, "\n".join(logs)
    return True, "\n".join(logs)


def install_go_tools() -> Tuple[bool, str]:
    go = shutil.which("go")
    if not go:
        return False, (
            "Go is not installed or not in PATH.\n"
            "Install Go 1.22+ from https://go.dev/dl/ and reopen the terminal."
        )

    logs: List[str] = []
    failed: List[str] = []
    for package in GO_TOOLS:
        binary = _go_binary_name(package)
        if _present(binary):
            logs.append(f"[skip] {binary} already installed")
            continue
        rc, out = _run([go, "install", package])
        if rc == 0 and _present(binary):
            logs.append(f"[ok] {binary}")
        else:
            logs.append(f"[fail] {binary}  ({package})\n{out[-500:]}")
            failed.append(binary)
    if failed:
        logs.append("Failed: " + ", ".join(failed))
    return not failed, "\n".join(logs)


def run_install(check_only: bool = False, python_only: bool = False,
                go_only: bool = False) -> Dict[str, object]:
    before = missing_tools()
    result: Dict[str, object] = {
        "missing_before": before,
        "python": "skipped",
        "python_log": "",
        "go": "skipped",
        "go_log": "",
        "missing_after": before,
    }
    if check_only:
        return result

    if not go_only:
        ok, log = install_python_deps()
        result["python"] = "ok" if ok else "failed"
        result["python_log"] = log

    if not python_only:
        ok, log = install_go_tools()
        result["go"] = "ok" if ok else "failed"
        result["go_log"] = log

    result["missing_after"] = missing_tools()
    return result


def install_hints() -> str:
    """Return manual hints for tools that are not pip/go packages."""
    hints = []
    platform_key = "install_windows" if sys.platform.startswith("win") else "install_linux"
    for tool, info in REQUIRED_TOOLS.items():
        if _present(tool):
            continue
        hint = info.get(platform_key, "")
        if hint:
            hints.append(f"  {tool:<22} {hint}")
    return "\n".join(hints)
