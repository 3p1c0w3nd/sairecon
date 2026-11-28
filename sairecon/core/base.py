"""
BaseModule: contract every recon module implements.
"""
from __future__ import annotations

import os
import subprocess
from concurrent.futures import ThreadPoolExecutor
from typing import Any, Callable, Dict, List, Optional, TypeVar

import requests

from sairecon.config import (
    DEFAULT_RATE,
    DEFAULT_TOOL_THREADS,
    IS_WINDOWS,
    REQUIRED_TOOLS,
)
from sairecon.utils import (
    CommandResult,
    RateLimiter,
    filter_hosts,
    run_command,
    tool_exists,
)


class BaseModule:
    name: str = "base"
    description: str = "Base recon module"
    # Hard-required tools. If none are present the module records a SKIPPED
    # finding and returns — no silent pure-Python reimplementation.
    required_tools: List[str] = []

    def __init__(
        self,
        target: str,
        log_callback=None,
        hosts: Optional[List[str]] = None,
        shared_context: Optional[Dict[str, Any]] = None,
    ):
        self.target = target.strip().lower()
        self.log_callback = log_callback
        self.findings: List[Dict[str, Any]] = []
        self.hosts: List[str] = hosts if hosts is not None else [self.target]
        self.shared_context: Dict[str, Any] = (
            shared_context if shared_context is not None else {}
        )
        self.concurrency: int = int(self.shared_context.get("concurrency", 4))

        # Global network controls shared by every module in this scan.
        try:
            self.rate: float = float(self.shared_context.get("rate", DEFAULT_RATE))
        except (TypeError, ValueError):
            self.rate = DEFAULT_RATE
        try:
            self.tool_threads: int = int(
                self.shared_context.get("tool_threads", DEFAULT_TOOL_THREADS)
            )
        except (TypeError, ValueError):
            self.tool_threads = DEFAULT_TOOL_THREADS
        self.tool_threads = max(1, self.tool_threads)

        self.out_of_scope: List[str] = list(
            self.shared_context.get("out_of_scope", []) or []
        )
        if self.out_of_scope and self.hosts:
            before = len(self.hosts)
            self.hosts = filter_hosts(self.hosts, self.out_of_scope)
            removed = before - len(self.hosts)
            if removed:
                self.log(f"Out-of-scope filter removed {removed} host(s)")

        self.rate_limiter: Optional[RateLimiter] = self.shared_context.get("rate_limiter")
        if self.rate_limiter is None:
            self.rate_limiter = RateLimiter(self.rate)

    def log(self, message: str) -> None:
        if self.log_callback:
            self.log_callback(self.name, message)

    def add_finding(
        self,
        title: str,
        command: str,
        result: Any,
        severity: Optional[str] = None,
    ) -> Dict[str, Any]:
        finding = {
            "title": title,
            "command": command,
            "source_module": self.name,
            "result": result,
            "severity": severity,
        }
        self.findings.append(finding)
        return finding

    def missing_tools(self) -> List[str]:
        return [t for t in self.required_tools if not tool_exists(t)]

    def guard_required_tools(self) -> bool:
        if not self.hosts:
            self.log("SKIPPED — no in-scope hosts remain after outofscope.txt filtering")
            self.add_finding(
                title=f"{self.description} — skipped (no in-scope hosts)",
                command="n/a",
                result={
                    "status": "skipped",
                    "reason": "every host was filtered by outofscope.txt",
                },
                severity=None,
            )
            return False

        missing = self.missing_tools()
        if missing and self.required_tools:
            platform_key = "install_windows" if IS_WINDOWS else "install_linux"
            hints = "; ".join(
                f"{t}: {REQUIRED_TOOLS.get(t, {}).get(platform_key, 'see README')}"
                for t in missing
            )
            self.log(f"SKIPPED — missing required tool(s): {', '.join(missing)}")
            self.add_finding(
                title=f"{self.description} — skipped (missing tools)",
                command=f"required: {', '.join(self.required_tools)}",
                result={"status": "skipped", "missing_tools": missing, "install_hints": hints},
                severity=None,
            )
            return False
        return True

    def http_get(self, url: str, **kwargs) -> "requests.Response":
        """Rate-limited GET used by every Python-native module."""
        if self.rate_limiter is not None:
            self.rate_limiter.acquire()
        kwargs.setdefault("timeout", 8)
        return requests.get(url, **kwargs)

    def cap_hosts(self, limit: int) -> None:
        """Bound a noisy module's host list so runtime stays reasonable."""
        if limit and limit > 0 and len(self.hosts) > limit:
            self.log(
                f"Limiting module to {limit} host(s) "
                f"(from {len(self.hosts)}) to bound runtime"
            )
            self.hosts = self.hosts[:limit]

    def run(
        self,
        cmd_args: List[str],
        timeout_sec: int = 120,
        input_text: Optional[str] = None,
        cwd: Optional[str] = None,
    ) -> CommandResult:
        # Sanitize sensitive arguments (API keys/tokens) before logging.
        # NOTE: "-t" is threads for most tools; only github-subdomains uses it
        # as a token, so do not redact it globally.
        exe = os.path.basename(cmd_args[0]).lower() if cmd_args else ""
        redact_next = {
            "--token", "--key", "-key", "--api-key", "-api-key",
            "--apikey", "--secret",
        }
        if exe in ("github-subdomains", "github-subdomains.exe"):
            redact_next.add("-t")

        safe_args = []
        skip_next = False
        for arg in cmd_args:
            if skip_next:
                safe_args.append("[REDACTED]")
                skip_next = False
            elif arg in redact_next:
                safe_args.append(arg)
                skip_next = True
            elif any(k in arg.lower() for k in ("token=", "key=", "apikey=", "secret=")):
                prefix, _, _ = arg.partition("=")
                safe_args.append(f"{prefix}=[REDACTED]")
            else:
                safe_args.append(arg)
        self.log(f"$ {subprocess.list2cmdline(safe_args)}")
        result = run_command(
            cmd_args,
            timeout_sec=timeout_sec,
            input_text=input_text,
            cwd=cwd,
        )
        if result.timed_out:
            self.log(f"... timed out after {timeout_sec}s")
        return result

    def execute(self) -> List[Dict[str, Any]]:
        raise NotImplementedError("Subclasses must implement execute()")

    T = TypeVar("T")

    def map_hosts(self, fn: "Callable[[str], T]") -> "Dict[str, T]":
        """Run fn(host) across self.hosts with a bounded thread pool."""
        results: Dict[str, Any] = {}
        workers = max(1, min(self.concurrency, 8))
        with ThreadPoolExecutor(max_workers=workers) as pool:
            future_to_host = {pool.submit(fn, host): host for host in self.hosts}
            for future in future_to_host:
                host = future_to_host[future]
                try:
                    results[host] = future.result()
                except Exception as e:  # noqa: BLE001
                    results[host] = e
        return results
