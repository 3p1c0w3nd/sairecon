#!/usr/bin/env python3
"""
resolver.py — resuelve una lista de dominios/subdominios por DNS.

Por defecto consulta A, AAAA y CNAME. Puedes añadir MX, NS, TXT y SOA con
--types. Usa dnspython, rate limit global y concurrencia acotada.

Ejemplos:
  python resolver.py dominios.txt
  python resolver.py dominios.txt --dry-run
  python resolver.py dominios.txt --types A,AAAA,CNAME,MX
  python resolver.py dominios.txt --nameservers 1.1.1.1,8.8.8.8
  python resolver.py dominios.txt --threads 5 --rate 25 --timeout 3 --lifetime 5
  python resolver.py dominios.txt --no-scope

Salidas (por defecto en resolver_<fecha>/):
  results.jsonl      un JSON por host con todos los registros
  results.tsv        tabla host/status/A/AAAA/CNAME/MX/NS/TXT/SOA
  resolved.txt       hosts con A, AAAA o CNAME
  exists.txt         hosts con cualquier registro (aunque no tengan A/AAAA/CNAME)
  unresolved.txt     NXDOMAIN, timeout, error o sin respuesta
  skipped.txt        líneas ignoradas y motivo
  summary.json       contadores y configuración
"""
from __future__ import annotations

import argparse
import ipaddress
import json
import os
import re
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, List, Optional, Sequence, Set, Tuple

try:
    import dns.exception
    import dns.name
    import dns.resolver
except ImportError:
    print("[ERROR] Falta dnspython. Instálalo con: pip install dnspython", file=sys.stderr)
    raise SystemExit(2)


LABEL = r"[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?"
HOST_RE = re.compile(rf"^(?:{LABEL}\.)+{LABEL}\.?$")
SCHEME_RE = re.compile(r"^[a-zA-Z][a-zA-Z0-9+.-]*://")
ALLOWED_TYPES = {"A", "AAAA", "CNAME", "MX", "NS", "TXT", "SOA"}
DEFAULT_TYPES = ["A", "AAAA", "CNAME"]


class RateLimiter:
    def __init__(self, rate: float):
        self.rate = max(0.0, float(rate))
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


def log(msg: str = "") -> None:
    print(msg, flush=True)


def clean_host(raw: str) -> Tuple[Optional[str], Optional[str]]:
    line = raw.strip()
    if not line or line.startswith("#"):
        return None, None
    line = re.split(r"\s+#", line, maxsplit=1)[0].strip()
    if not line:
        return None, None

    value = SCHEME_RE.sub("", line)
    value = value.split("/")[0].split("?")[0].split("#")[0]
    if "@" in value:
        value = value.rsplit("@", 1)[-1]
    if value.startswith("["):
        return None, "IPv6 (resolver espera nombres DNS)"
    if value.count(":") == 1:
        value = value.split(":")[0]
    value = value.strip().strip(".").lower()

    if not value:
        return None, "vacío"
    if value.startswith("*."):
        return None, "wildcard (usa una lista de subdominios concretos)"
    if value == "localhost":
        return None, "localhost no es un nombre DNS público"

    try:
        ipaddress.ip_address(value)
        return None, "IP (resolver espera nombres DNS)"
    except ValueError:
        pass

    if HOST_RE.match(value + "."):
        return value, None
    return None, "host inválido"


def load_scope(path: Optional[str]) -> List[str]:
    if not path or not os.path.isfile(path):
        return []
    entries: List[str] = []
    with open(path, encoding="utf-8", errors="replace") as fh:
        for line in fh:
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            line = re.split(r"\s+#", line, maxsplit=1)[0].strip()
            value = SCHEME_RE.sub("", line).split("/")[0].split("?")[0].split("#")[0]
            value = value.strip().strip(".*").strip(".").lower()
            if value and value not in entries:
                entries.append(value)
    return entries


def is_out_of_scope(host: str, scope: Sequence[str]) -> bool:
    h = host.lower().strip(".")
    return any(h == p or h.endswith("." + p) for p in scope)


def parse_types(value: str) -> List[str]:
    types: List[str] = []
    for item in value.split(","):
        item = item.strip().upper()
        if not item:
            continue
        if item not in ALLOWED_TYPES:
            raise ValueError(f"tipo no soportado: {item} (usa {', '.join(sorted(ALLOWED_TYPES))})")
        if item not in types:
            types.append(item)
    return types


def make_resolver(args: argparse.Namespace) -> "dns.resolver.Resolver":
    resolver = dns.resolver.Resolver(configure=True)
    if args.nameservers:
        resolver.nameservers = list(args.nameservers)
    resolver.timeout = max(0.5, args.timeout)
    resolver.lifetime = max(0.5, args.lifetime)
    return resolver


_thread_local = threading.local()


def resolver_for(args: argparse.Namespace) -> "dns.resolver.Resolver":
    resolver = getattr(_thread_local, "resolver", None)
    if resolver is None:
        resolver = make_resolver(args)
        _thread_local.resolver = resolver
    return resolver


def parse_answer(rdtype: str, answers) -> List[str]:
    values: List[str] = []
    for rdata in answers:
        if rdtype in ("A", "AAAA"):
            values.append(rdata.address)
        elif rdtype in ("CNAME", "NS"):
            values.append(str(rdata.target).rstrip("."))
        elif rdtype == "MX":
            values.append(f"{rdata.preference} {str(rdata.exchange).rstrip('.')}")
        elif rdtype == "TXT":
            chunks = []
            for part in getattr(rdata, "strings", []):
                if isinstance(part, bytes):
                    chunks.append(part.decode("utf-8", errors="replace"))
                else:
                    chunks.append(str(part))
            values.append("".join(chunks))
        elif rdtype == "SOA":
            values.append(
                f"{str(rdata.mname).rstrip('.')} {str(rdata.rname).rstrip('.')} "
                f"{rdata.serial} {rdata.refresh} {rdata.retry} {rdata.expire} {rdata.minimum}"
            )
        else:
            values.append(str(rdata))
    return values


def resolve_host(host: str, args: argparse.Namespace, limiter: RateLimiter) -> Dict:
    resolver = resolver_for(args)
    record: Dict = {
        "host": host,
        "status": "unresolved",
        "a": [],
        "aaaa": [],
        "cname": [],
        "mx": [],
        "ns": [],
        "txt": [],
        "soa": [],
        "error": "",
    }

    nxdomain = False
    noanswer = 0
    timeout = False
    errors: List[str] = []

    for rdtype in args.types:
        limiter.acquire()
        key = rdtype.lower()
        try:
            answers = resolver.resolve(host, rdtype, lifetime=args.lifetime)
            record[key] = parse_answer(rdtype, answers)
        except dns.resolver.NXDOMAIN:
            nxdomain = True
            break
        except dns.resolver.NoAnswer:
            noanswer += 1
        except dns.resolver.NoNameservers as exc:
            errors.append(f"{rdtype}: NoNameservers ({exc})")
        except (dns.resolver.Timeout, dns.resolver.LifetimeTimeout):
            timeout = True
            errors.append(f"{rdtype}: timeout")
        except dns.exception.DNSException as exc:
            errors.append(f"{rdtype}: {exc}")
        except Exception as exc:  # noqa: BLE001
            errors.append(f"{rdtype}: {type(exc).__name__}: {exc}")

    has_address = bool(record["a"] or record["aaaa"] or record["cname"])
    has_any = any(record[key] for key in ("a", "aaaa", "cname", "mx", "ns", "txt", "soa"))

    if nxdomain:
        record["status"] = "nxdomain"
    elif has_address:
        record["status"] = "resolved"
    elif has_any:
        record["status"] = "exists"
    elif timeout:
        record["status"] = "timeout"
    elif noanswer == len(args.types):
        record["status"] = "noanswer"
    else:
        record["status"] = "error"

    if errors:
        record["error"] = "; ".join(errors)
    return record


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Resuelve una lista de dominios/subdominios por DNS.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=__doc__,
    )
    parser.add_argument("input", nargs="?", default="dominios.txt",
                        help="Archivo con un dominio por línea (default: dominios.txt)")
    parser.add_argument("-o", "--output-dir", default=None,
                        help="Directorio de salida (default: resolver_<fecha>)")
    parser.add_argument("--types", default=",".join(DEFAULT_TYPES),
                        help="Tipos DNS separados por coma: A,AAAA,CNAME,MX,NS,TXT,SOA "
                             f"(default: {','.join(DEFAULT_TYPES)})")
    parser.add_argument("--nameservers", default=None,
                        help="Nameservers separados por coma (default: los del sistema)")
    parser.add_argument("--threads", type=int, default=5,
                        help="Consultas concurrentes (default: 5)")
    parser.add_argument("--rate", type=float, default=25.0,
                        help="Consultas DNS por segundo, global (default: 25)")
    parser.add_argument("--timeout", type=float, default=3.0,
                        help="Timeout de socket por consulta en segundos (default: 3)")
    parser.add_argument("--lifetime", type=float, default=5.0,
                        help="Lifetime total por consulta en segundos (default: 5)")
    parser.add_argument("--max-hosts", type=int, default=5000,
                        help="Máximo de hosts a procesar (default: 5000; 0 = sin límite)")
    parser.add_argument("--scope-file", default=None,
                        help="Archivo out-of-scope (default: ./outofscope.txt si existe)")
    parser.add_argument("--no-scope", action="store_true",
                        help="No aplicar filtro de alcance")
    parser.add_argument("--dry-run", action="store_true",
                        help="Mostrar el plan y salir sin consultar DNS")
    args = parser.parse_args()

    if not os.path.isfile(args.input):
        log(f"[ERROR] No existe el archivo: {args.input}")
        return 2

    try:
        args.types = parse_types(args.types)
    except ValueError as exc:
        log(f"[ERROR] {exc}")
        return 2
    if not args.types:
        log("[ERROR] No hay tipos DNS para consultar.")
        return 2

    nameservers: Optional[List[str]] = None
    if args.nameservers:
        nameservers = []
        for ns in args.nameservers.split(","):
            ns = ns.strip()
            if not ns:
                continue
            try:
                ipaddress.ip_address(ns)
            except ValueError:
                log(f"[ERROR] Nameserver inválido: {ns}")
                return 2
            nameservers.append(ns)
        if not nameservers:
            log("[ERROR] No hay nameservers válidos.")
            return 2
    args.nameservers = nameservers

    scope_path = None if args.no_scope else (args.scope_file or ("outofscope.txt" if os.path.isfile("outofscope.txt") else None))
    scope = load_scope(scope_path)

    hosts: List[str] = []
    skipped: List[Tuple[str, str]] = []
    with open(args.input, encoding="utf-8", errors="replace") as fh:
        for line in fh:
            host, reason = clean_host(line)
            if host:
                if is_out_of_scope(host, scope):
                    skipped.append((line.strip(), "fuera de alcance"))
                    continue
                if host not in hosts:
                    hosts.append(host)
            elif reason:
                skipped.append((line.strip(), reason))

    if args.max_hosts and len(hosts) > args.max_hosts:
        for host in hosts[args.max_hosts:]:
            skipped.append((host, "límite --max-hosts"))
        hosts = hosts[:args.max_hosts]

    if not hosts:
        log("[ERROR] No quedaron hosts válidos después de filtrar.")
        for raw, reason in skipped[:20]:
            log(f"  - {raw!r}: {reason}")
        return 2

    stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    out_dir = Path(args.output_dir or f"resolver_{stamp}").resolve()

    log("=" * 64)
    log(" resolver — resolución DNS de listas")
    log("=" * 64)
    log(f"Hosts:       {len(hosts)}")
    log(f"Tipos:       {', '.join(args.types)}")
    log(f"Nameservers: {', '.join(args.nameservers) if args.nameservers else 'sistema'}")
    log(f"Threads:     {args.threads}")
    log(f"Rate:        {args.rate} consultas/s")
    log(f"Timeout:     {args.timeout}s / lifetime {args.lifetime}s")
    log(f"Scope:       {scope_path or 'desactivado'}")
    log(f"Salida:      {out_dir}")

    if args.dry_run:
        log("\n[DRY RUN] No se harán consultas DNS.")
        log(f"  Hosts: {', '.join(hosts[:20])}{' ...' if len(hosts) > 20 else ''}")
        return 0

    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / "skipped.txt").write_text(
        "\n".join(f"{raw}\t{reason}" for raw, reason in skipped) + ("\n" if skipped else ""),
        encoding="utf-8",
    )

    limiter = RateLimiter(args.rate)
    started = time.time()
    results: List[Dict] = []
    total = len(hosts)
    done = 0

    with ThreadPoolExecutor(max_workers=max(1, args.threads)) as pool:
        futures = {pool.submit(resolve_host, host, args, limiter): host for host in hosts}
        for future in as_completed(futures):
            try:
                results.append(future.result())
            except Exception as exc:  # noqa: BLE001
                results.append({
                    "host": futures[future], "status": "error", "a": [], "aaaa": [],
                    "cname": [], "mx": [], "ns": [], "txt": [], "soa": [],
                    "error": f"{type(exc).__name__}: {exc}",
                })
            done += 1
            if done % 100 == 0 or done == total:
                log(f"  [{done}/{total}] resueltos...")

    results.sort(key=lambda r: r["host"])
    by_status: Dict[str, int] = {}
    for rec in results:
        by_status[rec["status"]] = by_status.get(rec["status"], 0) + 1

    with open(out_dir / "results.jsonl", "w", encoding="utf-8", newline="\n") as fh:
        for rec in results:
            fh.write(json.dumps(rec, ensure_ascii=False) + "\n")

    with open(out_dir / "results.tsv", "w", encoding="utf-8", newline="\n") as fh:
        fh.write("host\tstatus\ta\taaaa\tcname\tmx\tns\ttxt\tsoa\terror\n")
        for rec in results:
            fh.write("\t".join([
                rec["host"], rec["status"],
                ";".join(rec["a"]), ";".join(rec["aaaa"]),
                ";".join(rec["cname"]), ";".join(rec["mx"]),
                ";".join(rec["ns"]), ";".join(rec["txt"]),
                ";".join(rec["soa"]), str(rec.get("error") or "").replace("\t", " "),
            ]) + "\n")

    resolved = [r["host"] for r in results if r["status"] == "resolved"]
    exists = [r["host"] for r in results if r["status"] in ("resolved", "exists")]
    unresolved = [r["host"] for r in results if r["status"] not in ("resolved", "exists")]

    (out_dir / "resolved.txt").write_text(
        "\n".join(resolved) + ("\n" if resolved else ""), encoding="utf-8"
    )
    (out_dir / "exists.txt").write_text(
        "\n".join(exists) + ("\n" if exists else ""), encoding="utf-8"
    )
    (out_dir / "unresolved.txt").write_text(
        "\n".join(unresolved) + ("\n" if unresolved else ""), encoding="utf-8"
    )

    summary = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "input": os.path.abspath(args.input),
        "hosts": len(hosts),
        "types": args.types,
        "nameservers": args.nameservers or ["system"],
        "threads": args.threads,
        "rate": args.rate,
        "timeout": args.timeout,
        "lifetime": args.lifetime,
        "status": by_status,
        "resolved": len(resolved),
        "exists": len(exists),
        "unresolved": len(unresolved),
        "duration_sec": round(time.time() - started, 2),
        "outputs": {
            "results_jsonl": str(out_dir / "results.jsonl"),
            "results_tsv": str(out_dir / "results.tsv"),
            "resolved": str(out_dir / "resolved.txt"),
            "exists": str(out_dir / "exists.txt"),
            "unresolved": str(out_dir / "unresolved.txt"),
            "skipped": str(out_dir / "skipped.txt"),
        },
    }
    (out_dir / "summary.json").write_text(
        json.dumps(summary, indent=2, ensure_ascii=False), encoding="utf-8"
    )

    log(f"\n[OK] Resueltos:   {len(resolved)}")
    log(f"[OK] Existen:     {len(exists)}")
    log(f"[OK] Sin resolver:{len(unresolved)}")
    log(f"[OK] Resultados:  {out_dir}")
    log(f"     - {out_dir / 'resolved.txt'}")
    log(f"     - {out_dir / 'results.tsv'}")
    log(f"     - {out_dir / 'summary.json'}")
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except KeyboardInterrupt:
        log("\n[!] Interrumpido.")
        raise SystemExit(130)
