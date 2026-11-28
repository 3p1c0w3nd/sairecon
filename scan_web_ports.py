#!/usr/bin/env python3
"""
scan_web_ports.py — descubre y valida servicios HTTP/HTTPS en dominios/subdominios.

Pipeline:
  1. naabu  -> descubre puertos TCP abiertos (solo puertos web/browser-facing).
  2. httpx  -> valida qué puertos hablan HTTP/HTTPS y captura status, título,
               servidor, tecnología, redirects, CNAME e IP.

¿Naabu o httpx?
  - naabu sirve para descubrir puertos; no sabe si el puerto es HTTP.
  - httpx sirve para validar/fingerprint HTTP; no descubre puertos por sí solo.
  - La combinación es la correcta para este caso.

Ejemplos:
  python scan_web_ports.py dominios.txt
  python scan_web_ports.py dominios.txt --dry-run
  python scan_web_ports.py dominios.txt --rate 50 --http-rate 5 --threads 2
  python scan_web_ports.py dominios.txt --ports 80,443,8080,8443
  python scan_web_ports.py dominios.txt --httpx-only --ports 80,443,8080,8443
  python scan_web_ports.py dominios.txt --no-scope

Salidas (por defecto en web-ports_<fecha>/):
  hosts-effective.txt    hosts que se van a escanear
  open-ports.jsonl       salida JSON de naabu (host/puerto/IP)
  open-ports.txt         host:puerto, ordenado
  web-services.jsonl     salida JSON de httpx
  web-services.tsv       url, status, título, servidor, tecnologías
  web-services.txt       resumen legible
  skipped.txt            líneas ignoradas (wildcards, inválidas, fuera de alcance)
  summary.json           contadores y configuración
"""
from __future__ import annotations

import argparse
import ipaddress
import json
import os
import re
import shutil
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterable, List, Optional, Sequence, Set, Tuple

DEFAULT_PORTS = [
    80, 443,
    3000, 5000, 5601,
    7001, 7002,
    8000, 8008, 8080, 8081, 8082, 8086, 8088, 8090,
    8181, 8200, 8282, 8443, 8500, 8880, 8888,
    9000, 9001, 9043, 9080, 9090, 9091, 9200, 9443,
    10000, 10443, 15672, 18080, 28080,
]

HOST_RE = re.compile(
    r"^(?=.{1,253}$)(?!-)[a-z0-9-]{1,63}(?<!-)"
    r"(\.(?!-)[a-z0-9-]{1,63}(?<!-))*\.[a-z]{2,63}$"
)
SCHEME_RE = re.compile(r"^[a-zA-Z][a-zA-Z0-9+.-]*://")


def log(msg: str = "") -> None:
    print(msg, flush=True)


def clean_host(raw: str) -> Tuple[Optional[str], Optional[str]]:
    """Return (host, skip_reason)."""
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
        end = value.find("]")
        if end == -1:
            return None, "IPv6 inválida"
        value = value[1:end]
    elif value.count(":") == 1:
        value = value.split(":")[0]

    value = value.strip().strip(".").lower()
    if not value:
        return None, "vacío"

    if value.startswith("*."):
        return None, "wildcard (usa una lista de subdominios concretos)"
    if value == "localhost":
        return None, "localhost no es un dominio escaneable"

    try:
        ipaddress.ip_address(value)
        return value, None
    except ValueError:
        pass

    if HOST_RE.match(value):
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


def parse_ports(value: str) -> List[int]:
    ports: Set[int] = set()
    for chunk in value.split(","):
        chunk = chunk.strip()
        if not chunk:
            continue
        if "-" in chunk:
            a, b = chunk.split("-", 1)
            start, end = int(a), int(b)
            if start > end:
                start, end = end, start
            ports.update(range(start, end + 1))
        else:
            ports.add(int(chunk))
    bad = [p for p in ports if p < 1 or p > 65535]
    if bad:
        raise ValueError(f"puertos fuera de rango: {bad}")
    return sorted(ports)


def run_cmd(cmd: List[str], input_text: Optional[str], timeout: int) -> Tuple[int, str, str, bool]:
    log("  $ " + subprocess.list2cmdline(cmd))
    start = time.time()
    try:
        proc = subprocess.run(
            cmd,
            input=input_text,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
        )
        return proc.returncode, proc.stdout or "", proc.stderr or "", False
    except subprocess.TimeoutExpired as exc:
        out = exc.stdout or ""
        err = exc.stderr or ""
        if isinstance(out, bytes):
            out = out.decode("utf-8", errors="replace")
        if isinstance(err, bytes):
            err = err.decode("utf-8", errors="replace")
        log(f"  [!] timeout después de {timeout}s ({time.time()-start:.1f}s)")
        return -1, out, err + f"\nTimeout after {timeout}s", True
    except FileNotFoundError:
        return 127, "", f"Ejecutable no encontrado: {cmd[0]}", False
    except Exception as exc:  # noqa: BLE001
        return -1, "", str(exc), False


def parse_naabu(stdout: str) -> List[dict]:
    records: List[dict] = []
    seen: Set[Tuple[str, int]] = set()
    for line in stdout.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            rec = json.loads(line)
        except json.JSONDecodeError:
            continue
        host = str(rec.get("host") or rec.get("ip") or "").strip()
        port = rec.get("port")
        if not host or port is None:
            continue
        try:
            port = int(port)
        except (TypeError, ValueError):
            continue
        key = (host, port)
        if key in seen:
            continue
        seen.add(key)
        records.append({
            "host": host,
            "port": port,
            "ip": rec.get("ip") or "",
        })
    return records


def parse_httpx(stdout: str) -> List[dict]:
    records: List[dict] = []
    seen: Set[str] = set()
    for line in stdout.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            rec = json.loads(line)
        except json.JSONDecodeError:
            continue
        url = str(rec.get("url") or rec.get("input") or "").strip()
        if not url or url in seen:
            continue
        seen.add(url)
        tech = rec.get("tech") or []
        if isinstance(tech, str):
            tech = [tech]
        records.append({
            "url": url,
            "status": rec.get("status_code"),
            "title": rec.get("title") or "",
            "server": rec.get("webserver") or rec.get("web_server") or "",
            "tech": tech,
            "location": rec.get("location") or "",
            "host": rec.get("host") or "",
            "port": rec.get("port") or "",
            "scheme": rec.get("scheme") or "",
            "ip": rec.get("host_ip") or rec.get("ip") or "",
            "cname": rec.get("cname") or "",
        })
    return records


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Descubre puertos web y valida servicios HTTP/HTTPS con naabu + httpx.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=__doc__,
    )
    parser.add_argument("input", nargs="?", default="dominios.txt",
                        help="Archivo con un dominio/subdominio por línea (default: dominios.txt)")
    parser.add_argument("-o", "--output-dir", default=None,
                        help="Directorio de salida (default: web-ports_<fecha>)")
    parser.add_argument("--ports", default=",".join(str(p) for p in DEFAULT_PORTS),
                        help="Puertos web a escanear, separados por coma o rangos (default: lista web común)")
    parser.add_argument("--rate", type=int, default=100,
                        help="naabu: paquetes por segundo (default: 100)")
    parser.add_argument("--threads", type=int, default=2,
                        help="naabu: concurrencia interna (default: 2)")
    parser.add_argument("--http-rate", type=int, default=5,
                        help="httpx: peticiones HTTP por segundo (default: 5)")
    parser.add_argument("--http-threads", type=int, default=2,
                        help="httpx: hilos concurrentes (default: 2)")
    parser.add_argument("--timeout", type=int, default=10,
                        help="timeout por petición/socket en segundos (default: 10)")
    parser.add_argument("--scheme", choices=["both", "http", "https"], default="both",
                        help="Esquemas HTTP a probar (default: both)")
    parser.add_argument("--max-hosts", type=int, default=500,
                        help="Máximo de hosts a procesar (default: 500; 0 = sin límite)")
    parser.add_argument("--scope-file", default=None,
                        help="Archivo out-of-scope (default: ./outofscope.txt si existe)")
    parser.add_argument("--no-scope", action="store_true",
                        help="No aplicar filtro de alcance")
    parser.add_argument("--httpx-only", action="store_true",
                        help="No ejecutar naabu; probar HTTP directamente en los puertos indicados")
    parser.add_argument("--dry-run", action="store_true",
                        help="Mostrar el plan y salir sin enviar tráfico")
    args = parser.parse_args()

    if not os.path.isfile(args.input):
        log(f"[ERROR] No existe el archivo: {args.input}")
        return 2

    try:
        ports = parse_ports(args.ports)
    except Exception as exc:  # noqa: BLE001
        log(f"[ERROR] Lista de puertos inválida: {exc}")
        return 2
    if not ports:
        log("[ERROR] No hay puertos para escanear.")
        return 2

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
    out_dir = Path(args.output_dir or f"web-ports_{stamp}").resolve()
    naabu = shutil.which("naabu")
    httpx = shutil.which("httpx")

    log("=" * 64)
    log(" scan_web_ports — naabu + httpx")
    log("=" * 64)
    log(f"Hosts:        {len(hosts)}")
    log(f"Puertos:      {len(ports)} ({ports[0]}..{ports[-1]})")
    log(f"Salida:       {out_dir}")
    log(f"Scope:        {scope_path or 'desactivado'}")
    log(f"naabu:        {naabu or 'NO ENCONTRADO'}")
    log(f"httpx:        {httpx or 'NO ENCONTRADO'}")
    log(f"Rate:         naabu={args.rate} pps, httpx={args.http_rate} req/s")
    log(f"Concurrencia: naabu={args.threads}, httpx={args.http_threads}")
    log(f"Timeout:      {args.timeout}s")
    log(f"Esquemas:     {args.scheme}")

    if not httpx:
        log("[ERROR] httpx no está instalado o no está en PATH.")
        log("        Instálalo con: sairecon install -y")
        return 2
    if not args.httpx_only and not naabu:
        log("[ERROR] naabu no está instalado o no está en PATH.")
        log("        Instálalo con: sairecon install -y")
        log("        O usa --httpx-only para probar HTTP sin descubrir puertos.")
        return 2

    scheme_list = [args.scheme] if args.scheme in ("http", "https") else ["http", "https"]
    mode = "httpx-only" if args.httpx_only else "naabu+httpx"
    naabu_cmd = [
        naabu or "naabu", "-silent", "-json",
        "-p", ",".join(str(p) for p in ports),
        "-rate", str(max(1, args.rate)),
        "-c", str(max(1, args.threads)),
        "-retries", "1",
    ]
    httpx_cmd = [
        httpx, "-silent", "-json",
        "-status-code", "-title", "-tech-detect", "-web-server",
        "-location", "-cname", "-ip", "-follow-redirects", "-no-color",
        "-rl", str(max(1, args.http_rate)),
        "-t", str(max(1, args.http_threads)),
        "-timeout", str(max(1, args.timeout)),
    ]

    if args.dry_run:
        log("\n[DRY RUN] No se enviará tráfico.")
        if args.httpx_only:
            log("  naabu: omitido (--httpx-only)")
        else:
            log("  Comando naabu:")
            log("    " + subprocess.list2cmdline(naabu_cmd) + "  < hosts")
        log("  Comando httpx:")
        log(f"  Hosts: {', '.join(hosts[:20])}{' ...' if len(hosts) > 20 else ''}")
        return 0

    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / "hosts-effective.txt").write_text("\n".join(hosts) + "\n", encoding="utf-8")
    (out_dir / "skipped.txt").write_text(
        "\n".join(f"{raw}\t{reason}" for raw, reason in skipped) + ("\n" if skipped else ""),
        encoding="utf-8",
    )

    started = time.time()
    open_ports: List[dict] = []
    naabu_timeout = min(7200, max(300, len(hosts) * len(ports) // max(1, args.rate) + 120))

    if args.httpx_only:
        log("\n[1/2] naabu omitido (--httpx-only); se probarán los puertos directamente.")
        open_ports = [{"host": h, "port": p, "ip": ""} for h in hosts for p in ports]
    else:
        log(f"\n[1/2] naabu: {len(hosts)} hosts × {len(ports)} puertos (timeout={naabu_timeout}s)")
        rc, stdout, stderr, timed_out = run_cmd(naabu_cmd, "\n".join(hosts), naabu_timeout)
        (out_dir / "open-ports.jsonl").write_text(stdout, encoding="utf-8")
        open_ports = parse_naabu(stdout)
        if stderr.strip():
            (out_dir / "naabu.stderr.txt").write_text(stderr, encoding="utf-8")
        if rc != 0 and not open_ports:
            log(f"[!] naabu terminó con código {rc}. Revisa {out_dir / 'naabu.stderr.txt'}")
        log(f"      puertos abiertos: {len(open_ports)}")

    # Deduplicate and sort
    unique_ports: List[dict] = []
    seen_ports: Set[Tuple[str, int]] = set()
    for rec in open_ports:
        key = (rec["host"], int(rec["port"]))
        if key not in seen_ports:
            seen_ports.add(key)
            unique_ports.append(rec)
    unique_ports.sort(key=lambda r: (r["host"], int(r["port"])))

    ports_file = out_dir / ("candidate-ports.txt" if args.httpx_only else "open-ports.txt")
    ports_file.write_text(
        "\n".join(f"{r['host']}:{r['port']}" for r in unique_ports) + ("\n" if unique_ports else ""),
        encoding="utf-8",
    )

    if not unique_ports:
        log("\n[OK] No se encontraron puertos abiertos.")
        summary = {
            "generated_at": datetime.now(timezone.utc).isoformat(),
            "mode": mode,
            "hosts": len(hosts),
            "ports_scanned": len(ports),
            "open_ports": 0 if not args.httpx_only else None,
            "candidate_host_ports": 0 if args.httpx_only else None,
            "web_services": 0,
            "duration_sec": round(time.time() - started, 2),
            "config": vars(args),
        }
        (out_dir / "summary.json").write_text(json.dumps(summary, indent=2, ensure_ascii=False), encoding="utf-8")
        return 0

    urls: List[str] = []
    for rec in unique_ports:
        host = rec["host"]
        port = int(rec["port"])
        host_part = f"[{host}]" if ":" in host else host
        for scheme in scheme_list:
            urls.append(f"{scheme}://{host_part}:{port}")
    urls = list(dict.fromkeys(urls))

    log(f"\n[2/2] httpx: validando {len(urls)} URLs HTTP/HTTPS")
    httpx_timeout = min(7200, max(300, len(urls) * 2))
    rc, stdout, stderr, timed_out = run_cmd(httpx_cmd, "\n".join(urls), httpx_timeout)
    (out_dir / "web-services.jsonl").write_text(stdout, encoding="utf-8")
    if stderr.strip():
        (out_dir / "httpx.stderr.txt").write_text(stderr, encoding="utf-8")
    services = parse_httpx(stdout)
    if rc != 0 and not services:
        log(f"[!] httpx terminó con código {rc}. Revisa {out_dir / 'httpx.stderr.txt'}")

    services.sort(key=lambda r: (r.get("status") is None, r.get("status"), r["url"]))
    with open(out_dir / "web-services.tsv", "w", encoding="utf-8", newline="\n") as fh:
        fh.write("url\tstatus\ttitle\tserver\ttech\tlocation\n")
        for rec in services:
            fh.write("\t".join([
                rec["url"],
                str(rec.get("status") or ""),
                str(rec.get("title") or "").replace("\t", " "),
                str(rec.get("server") or ""),
                ",".join(rec.get("tech") or []),
                str(rec.get("location") or ""),
            ]) + "\n")

    with open(out_dir / "web-services.txt", "w", encoding="utf-8", newline="\n") as fh:
        for rec in services:
            tech = ",".join(rec.get("tech") or [])
            fh.write(
                f"{rec['url']} [{rec.get('status')}] {rec.get('title','')}"
                + (f" | {rec['server']}" if rec.get("server") else "")
                + (f" | {tech}" if tech else "")
                + "\n"
            )

    by_status: dict = {}
    for rec in services:
        key = str(rec.get("status"))
        by_status[key] = by_status.get(key, 0) + 1

    summary = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "mode": mode,
        "hosts": len(hosts),
        "ports_scanned": len(ports),
        "open_ports": len(unique_ports) if not args.httpx_only else None,
        "candidate_host_ports": len(unique_ports) if args.httpx_only else None,
        "web_services": len(services),
        "by_status": by_status,
        "duration_sec": round(time.time() - started, 2),
        "config": vars(args),
        "outputs": {
            "hosts": str(out_dir / "hosts-effective.txt"),
            "ports": str(ports_file),
            "web_services_txt": str(out_dir / "web-services.txt"),
            "web_services_tsv": str(out_dir / "web-services.tsv"),
        },
    }
    (out_dir / "summary.json").write_text(json.dumps(summary, indent=2, ensure_ascii=False), encoding="utf-8")

    if args.httpx_only:
        log(f"\n[OK] Puertos probados: {len(unique_ports)}")
    else:
        log(f"\n[OK] Puertos abiertos: {len(unique_ports)}")
    log(f"[OK] Servicios HTTP/HTTPS: {len(services)}")
    log(f"[OK] Resultados en: {out_dir}")
    log(f"     - {out_dir / 'web-services.txt'}")
    log(f"     - {out_dir / 'web-services.tsv'}")
    log(f"     - {ports_file}")
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except KeyboardInterrupt:
        log("\n[!] Interrumpido.")
        raise SystemExit(130)
