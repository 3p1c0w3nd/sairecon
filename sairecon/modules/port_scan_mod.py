"""
port_scan — naabu-only port discovery.

Service/version fingerprinting was removed intentionally: it launched one
extra scan per host and was slow/noisy. naabu is rate-limited and easier to
keep inside a safe network budget.
"""
import json
from collections import defaultdict

from sairecon.core.base import BaseModule


class PortScanModule(BaseModule):
    name = "port_scan"
    description = "Port discovery (naabu, rate-limited)"
    required_tools = ["naabu"]

    def execute(self):
        if not self.guard_required_tools():
            return self.findings

        # naabu -rate is packets/second. Keep it proportional to the global
        # HTTP rate but never above 200 pps.
        packet_rate = max(10, min(200, int(self.rate * 20)))
        concurrency = max(1, self.tool_threads)
        self.log(
            f"Running naabu against {len(self.hosts)} host(s) "
            f"(rate={packet_rate} pps, c={concurrency})..."
        )
        result = self.run(
            [
                "naabu", "-silent", "-json",
                "-top-ports", "100",
                "-rate", str(packet_rate),
                "-c", str(concurrency),
                "-retries", "1",
            ],
            timeout_sec=min(1800, max(300, len(self.hosts) * 3)),
            input_text="\n".join(self.hosts),
        )

        ports_by_host: dict = defaultdict(list)
        for line in result.stdout.splitlines():
            try:
                rec = json.loads(line.strip())
                host = rec.get("host") or rec.get("ip")
                port = rec.get("port")
                if host and port:
                    ports_by_host[host].append(port)
            except Exception:
                pass

        self.add_finding(
            title=f"Open Ports (naabu top-100) — {sum(len(v) for v in ports_by_host.values())} total",
            command=f"naabu -silent -json -top-ports 100 -rate {packet_rate} -c {concurrency} < host_list.txt",
            result={
                "hosts_with_open_ports": len(ports_by_host),
                "ports_by_host": dict(ports_by_host),
                "rate_pps": packet_rate,
                "concurrency": concurrency,
                "note": "Service/version fingerprinting is disabled; only naabu port discovery runs.",
            },
            severity=None,
        )
        return self.findings
