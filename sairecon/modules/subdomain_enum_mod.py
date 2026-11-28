"""
subdomain_enum — multi-source passive subdomain discovery.

CLI tools:
  subfinder, assetfinder, findomain, github-subdomains,
  amass (optional, deep mode), chaos (optional, deep mode)

HTTP sources (free/passive):
  crt.sh, Cert Spotter, AlienVault OTX, Wayback CDX,
  Anubis, HackerTarget, RapidDNS, VirusTotal (optional VT_API_KEY)

Resolution:
  dnsx when available. It can be disabled with --no-resolve.

The final list is filtered by outofscope.txt before it reaches dnsx or any
downstream module.
"""
from __future__ import annotations

import os
import re
import shutil
import tempfile
import urllib.parse
from typing import List, Optional

from sairecon.core.base import BaseModule
from sairecon.utils import dedupe_keep_order, filter_hosts, tool_exists


class SubdomainEnumModule(BaseModule):
    name = "subdomain_enum"
    description = (
        "Subdomain enumeration — subfinder / assetfinder / findomain / "
        "github-subdomains / amass / chaos + crt.sh / Cert Spotter / OTX / "
        "Wayback / Anubis / HackerTarget / RapidDNS / VirusTotal, resolved with dnsx"
    )
    # Any single source is enough: HTTP APIs work even without subfinder.
    required_tools = []

    SOURCES = [
        "subfinder",
        "assetfinder",
        "findomain",
        "github-subdomains",
        "crt.sh",
        "certspotter",
        "otx",
        "wayback",
        "anubis",
        "hackertarget",
        "rapiddns",
        "virustotal (VT_API_KEY)",
        "amass (deep mode)",
        "chaos (deep mode)",
    ]

    def execute(self):
        if not self.guard_required_tools():
            return self.findings

        apex = self.target
        all_candidates: List[str] = []
        sources_used: List[dict] = []
        sources_skipped: List[str] = []
        sources_failed: List[str] = []

        self.deep = bool(self.shared_context.get("deep_subdomains", False))
        self.resolve = bool(self.shared_context.get("resolve_subdomains", True))

        def collect(name: str, found: Optional[List[str]]) -> List[str]:
            if found is None:
                sources_failed.append(name)
                return []
            cleaned = [str(x).strip() for x in found if str(x).strip()]
            if cleaned:
                sources_used.append({"tool": name, "count": len(cleaned)})
            return cleaned

        # ------------------------------------------------------------------
        # 1. subfinder
        # ------------------------------------------------------------------
        if tool_exists("subfinder"):
            self.log(f"subfinder passive enum for {apex}...")
            r = self.run([
                "subfinder", "-d", apex, "-silent", "-all",
                "-rl", str(max(1, int(self.rate))),
                "-t", str(max(1, self.tool_threads)),
            ], timeout_sec=300)
            found = [l.strip() for l in r.stdout.splitlines() if l.strip()]
            if r.returncode != 0 and not found:
                sources_failed.append("subfinder")
            else:
                all_candidates += collect("subfinder", found)
        else:
            sources_skipped.append("subfinder (not installed)")

        # ------------------------------------------------------------------
        # 2. assetfinder
        # ------------------------------------------------------------------
        if tool_exists("assetfinder"):
            self.log(f"assetfinder for {apex}...")
            r = self.run(["assetfinder", "--subs-only", apex], timeout_sec=120)
            found = [l.strip() for l in r.stdout.splitlines() if l.strip()]
            all_candidates += collect("assetfinder", found)
        else:
            sources_skipped.append("assetfinder (not installed)")

        # ------------------------------------------------------------------
        # 3. findomain (temp cwd: it may write <target>.txt)
        # ------------------------------------------------------------------
        if tool_exists("findomain"):
            self.log(f"findomain for {apex}...")
            tmpdir = tempfile.mkdtemp(prefix="sairecon-findomain-")
            try:
                r = self.run(
                    ["findomain", "--target", apex, "--quiet",
                     "--source-timeout", "10", "--source-budget", "60"],
                    timeout_sec=120,
                    cwd=tmpdir,
                )
            finally:
                shutil.rmtree(tmpdir, ignore_errors=True)
            found = [l.strip() for l in r.stdout.splitlines() if l.strip()]
            all_candidates += collect("findomain", found)
        else:
            sources_skipped.append("findomain (not installed)")

        # ------------------------------------------------------------------
        # 4. github-subdomains
        # ------------------------------------------------------------------
        if tool_exists("github-subdomains"):
            token = os.environ.get("GITHUB_TOKEN", "")
            if token:
                self.log(f"github-subdomains for {apex}...")
                tmpdir = tempfile.mkdtemp(prefix="sairecon-ghsub-")
                found = []
                try:
                    out_file = os.path.join(tmpdir, f"{apex}.txt")
                    r = self.run(
                        ["github-subdomains", "-d", apex, "-t", token,
                         "-q", "-o", out_file],
                        timeout_sec=120,
                        cwd=tmpdir,
                    )
                    found = [l.strip() for l in r.stdout.splitlines() if l.strip()]
                    if os.path.isfile(out_file):
                        try:
                            with open(out_file, encoding="utf-8", errors="replace") as fh:
                                found += [line.strip() for line in fh if line.strip()]
                        except OSError:
                            pass
                finally:
                    shutil.rmtree(tmpdir, ignore_errors=True)
                all_candidates += collect("github-subdomains", found)
            else:
                sources_skipped.append("github-subdomains (GITHUB_TOKEN not set)")
        else:
            sources_skipped.append("github-subdomains (not installed)")

        # ------------------------------------------------------------------
        # 5. Deep CLI sources (only in --subdomains mode)
        # ------------------------------------------------------------------
        if self.deep:
            if tool_exists("amass"):
                self.log(f"amass passive enum for {apex}...")
                tmpdir = tempfile.mkdtemp(prefix="sairecon-amass-")
                found = []
                try:
                    r = self.run(
                        ["amass", "enum", "-d", apex, "-silent", "-timeout", "1"],
                        timeout_sec=150,
                        cwd=tmpdir,
                    )
                    found = [l.strip() for l in r.stdout.splitlines() if l.strip()]
                    # amass may write <apex>.txt instead of only stdout.
                    amass_file = os.path.join(tmpdir, f"{apex}.txt")
                    if os.path.isfile(amass_file):
                        try:
                            with open(amass_file, encoding="utf-8", errors="replace") as fh:
                                found += [line.strip() for line in fh if line.strip()]
                        except OSError:
                            pass
                    if r.returncode != 0 and not found:
                        sources_failed.append("amass")
                    else:
                        all_candidates += collect("amass", found)
                finally:
                    shutil.rmtree(tmpdir, ignore_errors=True)
            else:
                sources_skipped.append("amass (not installed)")

            if tool_exists("chaos"):
                chaos_key = os.environ.get("CHAOS_KEY", "")
                if chaos_key:
                    self.log(f"chaos for {apex}...")
                    r = self.run(
                        ["chaos", "-d", apex, "-silent", "-key", chaos_key],
                        timeout_sec=60,
                    )
                    found = [l.strip() for l in r.stdout.splitlines() if l.strip()]
                    all_candidates += collect("chaos", found)
                else:
                    sources_skipped.append("chaos (CHAOS_KEY not set)")
            else:
                sources_skipped.append("chaos (not installed)")

        # ------------------------------------------------------------------
        # 6. HTTP passive sources
        # ------------------------------------------------------------------
        for source_name, getter in (
            ("crt.sh", lambda: self._crt_sh(apex)),
            ("certspotter", lambda: self._certspotter(apex)),
            ("otx", lambda: self._otx(apex)),
            ("wayback", lambda: self._wayback(apex)),
            ("anubis", lambda: self._anubis(apex)),
            ("hackertarget", lambda: self._hackertarget(apex)),
            ("rapiddns", lambda: self._rapiddns(apex)),
        ):
            found = getter()
            all_candidates += collect(source_name, found)

        vt_key = os.environ.get("VT_API_KEY", "").strip()
        if vt_key:
            all_candidates += collect("virustotal", self._virustotal(apex, vt_key))
        else:
            sources_skipped.append("virustotal (VT_API_KEY not set)")

        # ------------------------------------------------------------------
        # 7. Normalise, filter to apex and apply outofscope.txt
        # ------------------------------------------------------------------
        merged = self._filter_names(all_candidates, apex)
        self.candidates = merged

        self.add_finding(
            title=f"Subdomain Enumeration for {apex} ({len(merged)} unique candidates)",
            command="subfinder + assetfinder + findomain + github-subdomains + "
                    "crt.sh + certspotter + otx + wayback + anubis + hackertarget + "
                    "rapiddns + optional amass/chaos/virustotal",
            result={
                "total_unique_candidates": len(merged),
                "sources_used": sources_used,
                "sources_skipped": sources_skipped,
                "sources_failed": sources_failed,
                "candidates": merged,
                "deep_mode": self.deep,
                "resolution": "dnsx" if self.resolve else "disabled",
            },
            severity=None,
        )

        # ------------------------------------------------------------------
        # 8. Resolve with dnsx (optional)
        # ------------------------------------------------------------------
        resolved: List[str] = []
        if not self.resolve:
            self.log("Resolution disabled — returning candidates only.")
        elif not merged:
            self.log("No candidates to resolve.")
        elif tool_exists("dnsx"):
            # Conservative DNS rate: never burst the target's resolvers.
            dnsx_threads = max(5, min(50, self.tool_threads * 10))
            dnsx_rate = max(10, min(300, int(self.rate * 20)))
            dnsx_timeout = min(900, max(300, len(merged) // 20))
            self.log(
                f"Resolving {len(merged)} candidates with dnsx "
                f"(timeout={dnsx_timeout}s, -t {dnsx_threads}, -rl {dnsx_rate})..."
            )
            r = self.run(
                ["dnsx", "-silent", "-a", "-resp",
                 "-t", str(dnsx_threads), "-rl", str(dnsx_rate)],
                timeout_sec=dnsx_timeout,
                input_text="\n".join(merged),
            )
            if r.timed_out:
                self.log(
                    f"dnsx timed out after {dnsx_timeout}s — "
                    f"passing partial results downstream."
                )
            for line in r.stdout.splitlines():
                line = line.strip()
                if line:
                    resolved.append(line.split(" ")[0])
            resolved = dedupe_keep_order(resolved)
            self.add_finding(
                title=f"DNS-Resolved Subdomains ({len(resolved)} / {len(merged)})",
                command=f"dnsx -silent -a -resp -t {dnsx_threads} -rl {dnsx_rate}  "
                        f"[timeout={dnsx_timeout}s]",
                result={"resolved_count": len(resolved), "resolved_hosts": resolved},
                severity=None,
            )
        else:
            self.log("dnsx not found — no resolution performed.")

        self.resolved_hosts = resolved
        return self.findings

    # ------------------------------------------------------------------
    # HTTP helpers
    # ------------------------------------------------------------------
    def _http_json(self, url: str, headers: Optional[dict] = None,
                   timeout: int = 20):
        try:
            merged_headers = {
                "User-Agent": (
                    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
                    "AppleWebKit/537.36 (KHTML, like Gecko) "
                    "Chrome/131.0.0.0 Safari/537.36"
                ),
                "Accept": "application/json,text/plain,*/*",
            }
            merged_headers.update(headers or {})
            resp = self.http_get(
                url,
                timeout=timeout,
                verify=False,
                headers=merged_headers,
            )
            if resp.status_code != 200:
                return None
            return resp.json()
        except Exception:
            return None

    def _crt_sh(self, domain: str) -> Optional[List[str]]:
        data = self._http_json(
            f"https://crt.sh/?q=%.{domain}&output=json",
            timeout=20,
        )
        if not isinstance(data, list):
            return None
        names: List[str] = []
        for entry in data:
            if isinstance(entry, dict):
                names.extend(entry.get("name_value", "").splitlines())
        return names

    def _certspotter(self, domain: str) -> Optional[List[str]]:
        data = self._http_json(
            "https://api.certspotter.com/v1/issuances"
            f"?domain={urllib.parse.quote(domain)}"
            "&include_subdomains=true&expand=dns_names",
            timeout=15,
        )
        if not isinstance(data, list):
            return None
        names: List[str] = []
        for item in data:
            if isinstance(item, dict):
                names.extend(item.get("dns_names", []) or [])
        return names

    def _otx(self, domain: str) -> Optional[List[str]]:
        data = self._http_json(
            "https://otx.alienvault.com/api/v1/indicators/domain/"
            f"{urllib.parse.quote(domain)}/passive_dns",
            timeout=10,
        )
        if not isinstance(data, dict):
            return None
        names = []
        for record in data.get("passive_dns", []) or []:
            if isinstance(record, dict) and record.get("hostname"):
                names.append(record["hostname"])
        return names

    def _wayback(self, domain: str) -> Optional[List[str]]:
        data = self._http_json(
            "https://web.archive.org/cdx/search/cdx"
            f"?url=*.{urllib.parse.quote(domain)}/*"
            "&output=json&fl=original&collapse=urlkey&limit=5000",
            timeout=12,
        )
        if not isinstance(data, list):
            return None
        names: List[str] = []
        for row in data[1:]:
            if not isinstance(row, list) or not row:
                continue
            try:
                host = urllib.parse.urlparse(row[0]).hostname
            except Exception:
                host = None
            if host:
                names.append(host)
        return names

    def _anubis(self, domain: str) -> Optional[List[str]]:
        data = self._http_json(
            f"https://jldc.me/anubis/subdomains/{urllib.parse.quote(domain)}",
            timeout=8,
        )
        if isinstance(data, list):
            return [str(name) for name in data]
        return None

    def _hackertarget(self, domain: str) -> Optional[List[str]]:
        try:
            resp = self.http_get(
                "https://api.hackertarget.com/hostsearch/"
                f"?q={urllib.parse.quote(domain)}",
                timeout=10,
                verify=False,
                headers={"User-Agent": "Mozilla/5.0 (compatible; SaiRecon/1.0)"},
            )
            if resp.status_code != 200:
                return None
            text = resp.text.strip()
            if not text or "error" in text.lower() or "API count exceeded" in text:
                return None
            names = []
            for line in text.splitlines():
                if "," in line:
                    names.append(line.split(",", 1)[0].strip())
            return names
        except Exception:
            return None

    def _rapiddns(self, domain: str) -> Optional[List[str]]:
        try:
            resp = self.http_get(
                f"https://rapiddns.io/subdomain/{urllib.parse.quote(domain)}?full=1",
                timeout=10,
                verify=False,
                headers={"User-Agent": "Mozilla/5.0 (compatible; SaiRecon/1.0)"},
            )
            if resp.status_code != 200:
                return None
            pattern = r"[a-zA-Z0-9](?:[a-zA-Z0-9._-]*[a-zA-Z0-9])?\." + re.escape(domain)
            return re.findall(pattern, resp.text, re.IGNORECASE)
        except Exception:
            return None

    def _virustotal(self, domain: str, key: str) -> Optional[List[str]]:
        data = self._http_json(
            "https://www.virustotal.com/api/v3/domains/"
            f"{urllib.parse.quote(domain)}/subdomains?limit=40",
            headers={"x-apikey": key},
            timeout=15,
        )
        if not isinstance(data, dict):
            return None
        names = []
        for item in data.get("data", []) or []:
            if isinstance(item, dict) and item.get("id"):
                names.append(item["id"])
        return names

    @staticmethod
    def _clean_name(name: str) -> str:
        return str(name).strip().lower().lstrip("*.").rstrip(".")

    def _filter_names(self, names: List[str], apex: str) -> List[str]:
        cleaned = []
        for raw in names:
            name = self._clean_name(raw)
            if not name:
                continue
            if name == apex or name.endswith("." + apex):
                cleaned.append(name)
        return filter_hosts(dedupe_keep_order(cleaned), self.out_of_scope)
