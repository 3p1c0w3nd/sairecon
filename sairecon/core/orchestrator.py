"""
ReconOrchestrator: drives the full pipeline.

Flow:
  1. Domain-level modules (whois, dns, subdomain_enum, asn, passive_exposure,
     email_security) run once against the apex domain.
  2. subdomain_enum resolves candidates → resolved_hosts list.
  3. live_recon probes resolved_hosts → live_hosts list.
  4. Remaining modules run against appropriate host lists.
  5. url_discovery output is passed to js_secrets + param_discovery via shared_context.

Network discipline:
  - Every Python HTTP request goes through one shared RateLimiter.
  - External tools receive rate/concurrency flags from the same settings.
  - Host lists are capped by --max-hosts before the noisy modules run.

Module isolation:
  Every module's execute() is wrapped in an independent try/except.
  An unhandled exception records an error finding and the pipeline continues.
  modules_status and modules_timing track per-module outcomes.
"""
from __future__ import annotations

import os
import time
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from sairecon.utils import RateLimiter, Target, filter_hosts, filter_urls


def _load_dotenv() -> None:
    """Load .env from the project root (two levels up from this file) if present."""
    here = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    env_path = os.path.join(here, ".env")
    if not os.path.exists(env_path):
        return
    try:
        with open(env_path, encoding="utf-8", errors="replace") as f:
            for line in f:
                line = line.strip()
                if not line or line.startswith("#") or "=" not in line:
                    continue
                key, _, val = line.partition("=")
                key = key.strip()
                val = val.strip()
                if key and key not in os.environ:
                    os.environ[key] = val
    except (OSError, PermissionError, IOError):
        pass  # .env unreadable — proceed without it


_load_dotenv()

MODULE_REGISTRY: Dict[str, Any] = {}


def _lazy_import_modules() -> None:
    if MODULE_REGISTRY:
        return
    from sairecon.modules.whois_mod import WhoisModule
    from sairecon.modules.dns_mod import DNSModule
    from sairecon.modules.subdomain_enum_mod import SubdomainEnumModule
    from sairecon.modules.asn_cloud_recon_mod import ASNCloudReconModule
    from sairecon.modules.passive_exposure_mod import PassiveExposureModule
    from sairecon.modules.live_recon_mod import LiveReconModule
    from sairecon.modules.subdomain_takeover_mod import SubdomainTakeoverModule
    from sairecon.modules.port_scan_mod import PortScanModule
    from sairecon.modules.ssl_cert_mod import SSLCertModule
    from sairecon.modules.techstack_mod import TechStackModule
    from sairecon.modules.waf_detect_mod import WAFDetectModule
    from sairecon.modules.security_posture_mod import SecurityPostureModule
    from sairecon.modules.email_security_mod import EmailSecurityModule
    from sairecon.modules.url_discovery_mod import URLDiscoveryModule
    from sairecon.modules.content_discovery_mod import ContentDiscoveryModule
    from sairecon.modules.param_discovery_mod import ParamDiscoveryModule
    from sairecon.modules.js_secrets_mod import JSSecretsModule
    from sairecon.modules.wayback_robots_mod import WaybackRobotsModule
    from sairecon.modules.sensitive_files_mod import SensitiveFilesModule
    from sairecon.modules.screenshot_mod import ScreenshotModule
    from sairecon.modules.breach_mod import BreachModule
    from sairecon.modules.websocket_recon_mod import WebSocketReconModule
    from sairecon.modules.nvd_correlate_mod import NVDCorrelateModule

    MODULE_REGISTRY.update({
        "whois_recon":        WhoisModule,
        "dns_recon":          DNSModule,
        "subdomain_enum":     SubdomainEnumModule,
        "asn_cloud_recon":    ASNCloudReconModule,
        "passive_exposure":   PassiveExposureModule,
        "live_recon":         LiveReconModule,
        "subdomain_takeover": SubdomainTakeoverModule,
        "port_scan":          PortScanModule,
        "ssl_cert":           SSLCertModule,
        "techstack":          TechStackModule,
        "waf_detect":         WAFDetectModule,
        "security_posture":   SecurityPostureModule,
        "websocket_recon":    WebSocketReconModule,
        "email_security":     EmailSecurityModule,
        "url_discovery":      URLDiscoveryModule,
        "content_discovery":  ContentDiscoveryModule,
        "param_discovery":    ParamDiscoveryModule,
        "js_secrets":         JSSecretsModule,
        "wayback_robots":     WaybackRobotsModule,
        "sensitive_files":    SensitiveFilesModule,
        "screenshot":         ScreenshotModule,
        "breach_check":       BreachModule,
        "nvd_correlate":      NVDCorrelateModule,
    })


class ReconOrchestrator:
    def __init__(
        self,
        target: Target,
        modules_to_run: Optional[List[str]] = None,
        output_dir: str = ".",
        concurrency: int = 4,
        log_callback=None,
        rate: float = 5.0,
        tool_threads: int = 2,
        out_of_scope: Optional[List[str]] = None,
        max_hosts: int = 200,
        port_scan_limit: int = 200,
    ):
        self.target = target
        self.modules_to_run = modules_to_run
        self.output_dir = output_dir
        self.concurrency = max(1, int(concurrency))
        self.log_callback = log_callback
        self.rate = float(rate)
        self.tool_threads = max(1, int(tool_threads))
        self.out_of_scope = list(out_of_scope or [])
        self.max_hosts = max(0, int(max_hosts))
        self.port_scan_limit = max(0, int(port_scan_limit))

    def _log(self, module: str, message: str) -> None:
        if self.log_callback:
            self.log_callback(module, message)
        else:
            print(f"[{module}] {message}", flush=True)

    def _scope_filter(self, hosts: List[str], module: str) -> List[str]:
        if not self.out_of_scope:
            return hosts
        before = len(hosts)
        kept = filter_hosts(hosts, self.out_of_scope)
        removed = before - len(kept)
        if removed:
            self._log(module, f"Out-of-scope filter removed {removed} host(s)")
        return kept

    def _cap(self, hosts: List[str], limit: int, module: str) -> List[str]:
        if limit and limit > 0 and len(hosts) > limit:
            self._log(
                module,
                f"Capping host list to {limit} (from {len(hosts)}) to avoid network saturation",
            )
            return hosts[:limit]
        return hosts

    def run(self) -> Dict[str, Any]:
        from sairecon.config import MODULE_ORDER, DOMAIN_LEVEL_MODULES, VERSION

        _lazy_import_modules()

        order = self.modules_to_run if self.modules_to_run else MODULE_ORDER
        order = [m for m in order if m in MODULE_REGISTRY]

        started_at = datetime.now(timezone.utc).isoformat()
        t_start = time.time()

        shared: Dict[str, Any] = {
            "concurrency": self.concurrency,
            "rate": self.rate,
            "tool_threads": self.tool_threads,
            "out_of_scope": self.out_of_scope,
            "rate_limiter": RateLimiter(self.rate),
            "max_hosts": self.max_hosts,
            "port_scan_limit": self.port_scan_limit,
        }
        all_findings: List[Dict[str, Any]] = []
        modules_run: List[str] = []
        modules_status: Dict[str, str] = {}
        modules_timing: Dict[str, float] = {}

        resolved_hosts: List[str] = []
        live_hosts: List[str] = []
        apex = self.target.apex_domain

        for mod_name in order:
            cls = MODULE_REGISTRY.get(mod_name)
            if not cls:
                continue

            # --- choose hosts ---
            if mod_name in DOMAIN_LEVEL_MODULES:
                hosts = [apex]
            elif mod_name in ("live_recon", "subdomain_takeover", "port_scan",
                              "ssl_cert", "waf_detect"):
                hosts = resolved_hosts if resolved_hosts else [apex]
            elif mod_name in ("techstack", "security_posture", "url_discovery",
                              "content_discovery", "wayback_robots",
                              "sensitive_files", "screenshot", "websocket_recon"):
                hosts = live_hosts if live_hosts else []
                if not hosts:
                    self._log(mod_name, "No live hosts — skipping HTTP-dependent module.")
                    modules_status[mod_name] = "skipped"
                    modules_timing[mod_name] = 0.0
                    continue
            else:
                hosts = live_hosts if live_hosts else [apex]

            hosts = self._scope_filter(hosts, mod_name)
            if not hosts:
                self._log(mod_name, "No in-scope hosts — skipping module.")
                modules_status[mod_name] = "skipped"
                modules_timing[mod_name] = 0.0
                continue

            if mod_name == "port_scan":
                hosts = self._cap(hosts, self.port_scan_limit, mod_name)
            elif mod_name not in DOMAIN_LEVEL_MODULES:
                hosts = self._cap(hosts, self.max_hosts, mod_name)

            self._log(mod_name, f"Starting ...")
            shared["all_findings"] = list(all_findings)

            # --- instantiate module ---
            try:
                if mod_name == "screenshot":
                    mod = cls(
                        target=apex,
                        log_callback=lambda n, m: self._log(n, m),
                        hosts=hosts,
                        shared_context=shared,
                        output_dir=os.path.join(self.output_dir, "screenshots"),
                    )
                else:
                    mod = cls(
                        target=apex,
                        log_callback=lambda n, m: self._log(n, m),
                        hosts=hosts,
                        shared_context=shared,
                    )
            except Exception as inst_exc:
                self._log(mod_name, f"ERROR instantiating module — {type(inst_exc).__name__}: {inst_exc}")
                modules_status[mod_name] = "failed"
                modules_timing[mod_name] = 0.0
                all_findings.append({
                    "title": f"{mod_name} — instantiation error",
                    "command": "",
                    "source_module": mod_name,
                    "result": {"status": "error", "error": str(inst_exc),
                               "type": type(inst_exc).__name__},
                    "severity": None,
                })
                continue

            # --- execute with full isolation ---
            mod_start = time.time()
            try:
                findings = mod.execute()
                mod_dur = round(time.time() - mod_start, 2)

                # Determine status from finding content
                if findings and findings[0].get("result", {}).get("status") == "skipped":
                    mod_status = "skipped"
                elif findings and findings[0].get("result", {}).get("status") == "error":
                    mod_status = "failed"
                else:
                    mod_status = "ok"

                self._log(mod_name, f"Completed in {mod_dur}s — {len(findings)} finding(s)")

            except Exception as exc:
                mod_dur = round(time.time() - mod_start, 2)
                mod_status = "failed"
                findings = [{
                    "title": f"{mod_name} — unexpected error",
                    "command": "",
                    "source_module": mod_name,
                    "result": {
                        "status": "error",
                        "error": str(exc),
                        "type": type(exc).__name__,
                        "duration_sec": mod_dur,
                    },
                    "severity": None,
                }]
                self._log(mod_name, f"ERROR — {type(exc).__name__}: {exc}")

            all_findings.extend(findings)
            modules_run.append(mod_name)
            modules_status[mod_name] = mod_status
            modules_timing[mod_name] = mod_dur if 'mod_dur' in dir() else 0.0

            # --- pipeline wiring ---
            if mod_name == "subdomain_enum":
                resolved_hosts = getattr(mod, "resolved_hosts", [])
                if not resolved_hosts:
                    for f in findings:
                        if "candidates" in f.get("result", {}):
                            resolved_hosts = f["result"]["candidates"][:500]
                            self._log(
                                mod_name,
                                f"dnsx unavailable — using {len(resolved_hosts)} unresolved "
                                f"candidates (capped at 500) for downstream."
                            )
                            break
                resolved_hosts = self._scope_filter(resolved_hosts, mod_name)
                self._log(mod_name, f"Resolved hosts: {len(resolved_hosts)}")

            if mod_name == "live_recon":
                live_hosts = self._scope_filter(getattr(mod, "live_hosts", []), mod_name)
                self._log(mod_name, f"Live hosts: {len(live_hosts)}")

            if mod_name == "url_discovery":
                discovered = getattr(mod, "discovered_urls", [])
                if self.out_of_scope:
                    before = len(discovered)
                    discovered = filter_urls(discovered, self.out_of_scope)
                    removed = before - len(discovered)
                    if removed:
                        self._log(mod_name, f"Out-of-scope filter removed {removed} URL(s)")
                shared["discovered_urls"] = discovered

        finished_at = datetime.now(timezone.utc).isoformat()
        duration = round(time.time() - t_start, 2)

        return {
            "sairecon_version": VERSION,
            "target_raw": self.target.raw,
            "apex_domain": apex,
            "is_wildcard": self.target.is_wildcard,
            "started_at": started_at,
            "finished_at": finished_at,
            "duration_sec": duration,
            "rate_limit": self.rate,
            "tool_threads": self.tool_threads,
            "out_of_scope": self.out_of_scope,
            "resolved_hosts": resolved_hosts,
            "live_hosts": live_hosts,
            "modules_run": modules_run,
            "modules_status": modules_status,
            "modules_timing": modules_timing,
            "findings": all_findings,
        }
