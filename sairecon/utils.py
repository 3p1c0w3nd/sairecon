"""
Shared helpers: subprocess execution, tool detection, target parsing,
unique output-path generation, global rate limiting and out-of-scope filtering.
"""
from __future__ import annotations

import os
import re
import shutil
import subprocess
import sys
import threading
import time
from dataclasses import dataclass
from datetime import datetime
from typing import Iterable, List, Optional


IS_WINDOWS = sys.platform.startswith("win")


def tool_exists(tool_name: str) -> bool:
    """Check PATH plus the current venv and the user's Go bin directory."""
    if shutil.which(tool_name):
        return True
    candidates = [
        os.path.dirname(sys.executable),
        os.path.join(os.path.expanduser("~"), "go", "bin"),
    ]
    suffixes = (".exe", ".bat", ".cmd", "") if IS_WINDOWS else ("",)
    for directory in candidates:
        for suffix in suffixes:
            if os.path.isfile(os.path.join(directory, tool_name + suffix)):
                return True
    return False


# ---------------------------------------------------------------------------
# Global rate limiting
# ---------------------------------------------------------------------------

class RateLimiter:
    """Thread-safe global request limiter.

    Spaces requests evenly so N threads cannot burst the target. A rate <= 0
    disables limiting (not recommended).
    """

    def __init__(self, rate: float):
        try:
            self.rate = float(rate)
        except (TypeError, ValueError):
            self.rate = 0.0
        self.min_interval = (1.0 / self.rate) if self.rate > 0 else 0.0
        self._lock = threading.Lock()
        self._next_at = 0.0

    def acquire(self) -> None:
        if self.min_interval <= 0:
            return
        with self._lock:
            now = time.monotonic()
            if self._next_at > now:
                time.sleep(self._next_at - now)
                now = time.monotonic()
            self._next_at = max(now, self._next_at) + self.min_interval


@dataclass
class CommandResult:
    cmd: str
    returncode: int
    stdout: str = ""
    stderr: str = ""
    timed_out: bool = False
    duration_sec: float = 0.0


def run_command(
    cmd_args: List[str],
    timeout_sec: int = 120,
    input_text: Optional[str] = None,
    cwd: Optional[str] = None,
) -> CommandResult:
    cmd_str = subprocess.list2cmdline(cmd_args)
    start = time.time()
    try:
        proc = subprocess.run(
            cmd_args,
            input=input_text,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout_sec,
            cwd=cwd,
        )
        return CommandResult(
            cmd=cmd_str,
            returncode=proc.returncode,
            stdout=proc.stdout or "",
            stderr=proc.stderr or "",
            duration_sec=round(time.time() - start, 2),
        )
    except subprocess.TimeoutExpired as e:
        partial_stdout = ""
        if e.stdout:
            partial_stdout = e.stdout.decode("utf-8", errors="replace") if isinstance(e.stdout, bytes) else e.stdout
        return CommandResult(
            cmd=cmd_str,
            returncode=-1,
            stdout=partial_stdout,
            stderr=f"Command timed out after {timeout_sec}s",
            timed_out=True,
            duration_sec=round(time.time() - start, 2),
        )
    except FileNotFoundError:
        return CommandResult(cmd=cmd_str, returncode=127,
                             stderr=f"Executable not found: {cmd_args[0]}")
    except Exception as e:
        return CommandResult(cmd=cmd_str, returncode=-1, stderr=str(e))


# ---------------------------------------------------------------------------
# Target normalisation
# ---------------------------------------------------------------------------

_WILDCARD_RE = re.compile(r"^\*\.")
_HOST_RE = re.compile(
    r"^(?=.{1,253}$)(?!-)[A-Za-z0-9-]{1,63}(?<!-)"
    r"(\.(?!-)[A-Za-z0-9-]{1,63}(?<!-))*\.[A-Za-z]{2,63}$"
)
_MULTI_TLDS = {
    # India (.in)
    "ac.in", "edu.in", "res.in", "gov.in", "mil.in", "net.in", "org.in", "co.in",
    "gen.in", "firm.in", "ind.in",
    # United Kingdom (.uk)
    "co.uk", "ac.uk", "gov.uk", "org.uk", "net.uk", "me.uk", "ltd.uk", "plc.uk", "sch.uk",
    # Australia (.au)
    "com.au", "net.au", "org.au", "edu.au", "gov.au", "asn.au", "id.au",
    # New Zealand (.nz)
    "co.nz", "net.nz", "org.nz", "ac.nz", "govt.nz", "edu.nz",
    # Japan (.jp)
    "co.jp", "ne.jp", "or.jp", "ac.jp", "go.jp", "ed.jp", "ad.jp", "gr.jp", "lg.jp",
    # Brazil (.br)
    "com.br", "net.br", "org.br", "gov.br", "edu.br", "mil.br",
    # South Africa (.za)
    "co.za", "net.za", "org.za", "ac.za", "gov.za", "edu.za", "web.za",
    # Singapore (.sg)
    "com.sg", "edu.sg", "gov.sg", "net.sg", "org.sg", "per.sg",
    # Malaysia (.my)
    "com.my", "edu.my", "gov.my", "net.my", "org.my", "mil.my",
    # Indonesia (.id)
    "co.id", "ac.id", "go.id", "or.id", "net.id", "web.id", "sch.id",
    # South Korea (.kr)
    "co.kr", "ne.kr", "or.kr", "re.kr", "pe.kr", "go.kr", "ac.kr",
    # Philippines (.ph)
    "com.ph", "net.ph", "org.ph", "edu.ph", "gov.ph",
    # Pakistan (.pk)
    "com.pk", "net.pk", "org.pk", "edu.pk", "gov.pk",
    # Canada (.ca)
    "gc.ca",
}


@dataclass
class Target:
    raw: str
    is_wildcard: bool
    apex_domain: str
    single_host: Optional[str]


def parse_target(raw: str) -> Target:
    clean = raw.strip().strip("'\"").lower()
    # Strip URL protocol scheme if provided (e.g. https://, http://, wss://)
    clean = re.sub(r"^[a-zA-Z0-9+.-]+://", "", clean)
    # Strip trailing slashes, paths, query parameters, and fragments
    clean = clean.split("/")[0].split("?")[0].split("#")[0].strip()
    # Strip port if present (e.g. example.com:8080)
    if ":" in clean:
        clean = clean.split(":")[0]

    is_wildcard = bool(_WILDCARD_RE.match(clean))
    stripped = _WILDCARD_RE.sub("", clean)

    if not _HOST_RE.match(stripped):
        raise ValueError(
            f"'{raw}' is not a valid domain, URL, or wildcard (e.g. example.com, www.example.com/, or *.example.com)"
        )

    labels = stripped.split(".")
    if len(labels) >= 3 and ".".join(labels[-2:]) in _MULTI_TLDS:
        apex = ".".join(labels[-3:])
    else:
        apex = ".".join(labels[-2:]) if len(labels) >= 2 else stripped

    if is_wildcard:
        return Target(raw=clean, is_wildcard=True, apex_domain=apex, single_host=None)
    if stripped == apex:
        return Target(raw=clean, is_wildcard=True, apex_domain=apex, single_host=None)
    return Target(raw=clean, is_wildcard=False, apex_domain=apex, single_host=stripped)


def safe_filename(value: str) -> str:
    """Convert any string to a safe filename component."""
    return re.sub(r"[^A-Za-z0-9._-]+", "_", value).strip("_")


def make_scan_output_dir(base_dir: str, target_raw: str) -> str:
    """
    Returns a unique directory path for a scan:
        <base_dir>/<target_safe>_<YYYYMMDD_HHMMSS>/

    Examples:
        example.com        → sairecon_output/example.com_20261023_141502/
        sub.example.com    → sairecon_output/sub.example.com_20261023_142001/
        *.example.com      → sairecon_output/wildcard_example.com_20261023_143000/

    Every scan gets its own folder — re-scanning the same target never
    overwrites a previous run.
    """
    # Replace leading *. with "wildcard_" so the folder name is valid
    clean = target_raw.lstrip("*").lstrip(".")
    prefix = "wildcard_" if target_raw.startswith("*") else ""
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    folder_name = f"{prefix}{clean}_{timestamp}"
    path = os.path.join(base_dir, folder_name)
    os.makedirs(path, exist_ok=True)
    return path


def dedupe_keep_order(items: List[str]) -> List[str]:
    seen: set = set()
    out = []
    for item in items:
        if item and item not in seen:
            seen.add(item)
            out.append(item)
    return out


# ---------------------------------------------------------------------------
# Out-of-scope handling
# ---------------------------------------------------------------------------

def _normalize_host_value(value: str) -> Optional[str]:
    """Normalise a host, URL or wildcard entry to a bare lowercase hostname."""
    if not value:
        return None
    v = value.strip().strip("'\"").lower()
    if not v or v.startswith("#"):
        return None
    # Remove URL scheme
    v = re.sub(r"^[a-z][a-z0-9+.-]*://", "", v)
    # Remove path / query / fragment
    v = v.split("/")[0].split("?")[0].split("#")[0]
    # Remove userinfo
    if "@" in v:
        v = v.rsplit("@", 1)[-1]
    # IPv6 literal [::1]:443 -> ::1
    if v.startswith("[") and "]" in v:
        v = v[1:v.index("]")]
    elif v.count(":") == 1:
        # host:port -> host
        v = v.split(":")[0]
    # Trim wildcard prefix and dots
    v = v.strip().strip(".")
    if v.startswith("*."):
        v = v[2:]
    return v or None


def load_out_of_scope(path: Optional[str]) -> List[str]:
    """Load out-of-scope domains from a text file.

    Rules:
      - one entry per line;
      - blank lines and lines starting with ``#`` are ignored;
      - inline comments (`` # ...``) are ignored;
      - ``example.com`` covers the domain and every subdomain;
      - ``*.example.com`` and ``.example.com`` are accepted too;
      - full URLs are accepted (only the host is used).
    """
    if not path:
        return []
    try:
        with open(path, "r", encoding="utf-8-sig", errors="replace") as fh:
            lines = fh.readlines()
    except (OSError, IOError):
        return []

    entries: List[str] = []
    for line in lines:
        raw = line.strip()
        if not raw or raw.startswith("#"):
            continue
        raw = re.split(r"\s+#", raw, maxsplit=1)[0].strip()
        if not raw:
            continue
        host = _normalize_host_value(raw)
        if host and host not in entries:
            entries.append(host)
    return entries


def is_out_of_scope(value: str, patterns: Iterable[str]) -> bool:
    """Return True when a host/URL matches any out-of-scope domain."""
    patterns = list(patterns or [])
    if not patterns:
        return False
    host = _normalize_host_value(value)
    if not host:
        return False
    for pattern in patterns:
        p = str(pattern).strip().lower().strip("*.")
        if not p:
            continue
        if host == p or host.endswith("." + p):
            return True
    return False


def filter_hosts(hosts: Iterable[str], patterns: Iterable[str]) -> List[str]:
    patterns = list(patterns or [])
    if not patterns:
        return list(hosts)
    return [h for h in hosts if not is_out_of_scope(h, patterns)]


def filter_urls(urls: Iterable[str], patterns: Iterable[str]) -> List[str]:
    patterns = list(patterns or [])
    if not patterns:
        return list(urls)
    return [u for u in urls if not is_out_of_scope(u, patterns)]


def find_default_out_of_scope_file() -> Optional[str]:
    """Find ``outofscope.txt`` in the current directory or project root."""
    candidates = [
        os.path.join(os.getcwd(), "outofscope.txt"),
        os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "outofscope.txt"),
    ]
    seen = set()
    for candidate in candidates:
        if candidate in seen:
            continue
        seen.add(candidate)
        if os.path.isfile(candidate):
            return candidate
    return None
