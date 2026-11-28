"""
SaiRecon CLI — `sairecon scan <target>`, `sairecon install`, `sairecon doctor`.
Works on Linux (Kali/Ubuntu/Debian), macOS, and Windows (Python 3.9+).

Network controls:
  --rate          global HTTP requests/second (default 5)
  --tool-threads  external tool concurrency (default 2)
  --max-hosts     cap host-level modules (default 200)
  --out-of-scope  domains that must never be touched (default: outofscope.txt)
"""
from __future__ import annotations

import argparse
import os
import sys
from typing import Callable, List, Optional

from rich.console import Console
from rich.table import Table

from sairecon.config import (
    BANNER, MODULE_ORDER, REQUIRED_TOOLS, OPTIONAL_TOOLS, VERSION,
    DEFAULT_OUTPUT_DIR, DEFAULT_CONCURRENCY, DEFAULT_RATE, DEFAULT_TOOL_THREADS,
    DEFAULT_MAX_HOSTS, DEFAULT_PORT_SCAN_LIMIT, IS_WINDOWS, _ICON,
    CLR_MODULE, CLR_OK, CLR_FAIL, CLR_SKIP, CLR_WARN, CLR_INFO, CLR_DIM,
    CLR_PHASE, CLR_TARGET, CLR_BANNER,
    SYM_RUNNING, SYM_OK, SYM_FAIL, SYM_SKIP, SYM_ARROW,
    phase_sep,
)
from sairecon.utils import (
    find_default_out_of_scope_file,
    is_out_of_scope,
    load_out_of_scope,
    make_scan_output_dir,
    parse_target,
    tool_exists,
)

console = Console()


# ---------------------------------------------------------------------------
# Shared log callback — passed to ReconOrchestrator for per-module messages
# ---------------------------------------------------------------------------

def _make_log_cb() -> Callable:
    def log_cb(module: str, message: str) -> None:
        msg_lower = message.lower()
        if "skipped" in msg_lower or "skip" in msg_lower:
            sym = f"[{CLR_SKIP}]{SYM_SKIP}[/{CLR_SKIP}]"
        elif any(x in msg_lower for x in ("error", "failed", "fail", "exception")):
            sym = f"[{CLR_FAIL}]{SYM_FAIL}[/{CLR_FAIL}]"
        elif any(x in msg_lower for x in ("done", "found", "complete", "ok", "completed")):
            sym = f"[{CLR_OK}]{SYM_OK}[/{CLR_OK}]"
        else:
            sym = f"[{CLR_INFO}]{SYM_RUNNING}[/{CLR_INFO}]"
        console.print(f"  {sym} [[{CLR_MODULE}]{module}[/{CLR_MODULE}]] {message}")
    return log_cb


def _scope_file(args: argparse.Namespace) -> Optional[str]:
    if getattr(args, "no_out_of_scope", False):
        return None
    return getattr(args, "out_of_scope", None) or find_default_out_of_scope_file()


def _modules_from_args(args: argparse.Namespace) -> Optional[List[str]]:
    modules = None
    if args.modules:
        modules = [m.strip() for m in args.modules.split(",") if m.strip()]
    if args.skip_modules:
        skip = {m.strip() for m in args.skip_modules.split(",") if m.strip()}
        base = modules or MODULE_ORDER
        modules = [m for m in base if m not in skip]
    return modules


# ---------------------------------------------------------------------------
def cmd_scan(args: argparse.Namespace) -> None:
    try:
        target = parse_target(args.target)
    except ValueError as e:
        console.print(f"[{CLR_FAIL}]Invalid target:[/{CLR_FAIL}] {e}")
        sys.exit(1)

    oos_path = _scope_file(args)
    oos_patterns = load_out_of_scope(oos_path) if oos_path else []
    if oos_path and oos_patterns:
        for candidate in (target.raw, target.apex_domain):
            if is_out_of_scope(candidate, oos_patterns):
                console.print(
                    f"\n[{CLR_FAIL}]Target is OUT OF SCOPE:[/{CLR_FAIL}] {candidate}\n"
                    f"[{CLR_DIM}]Matched by {oos_path}. Edit outofscope.txt or pass "
                    f"--no-out-of-scope to override.[/{CLR_DIM}]"
                )
                sys.exit(2)

    modules_to_run = _modules_from_args(args)

    # Authorisation gate (skipped for dry-run)
    if not args.yes and not args.dry_run:
        console.print(f"\n[{CLR_TARGET}]Target:[/{CLR_TARGET}]   {target.raw}")
        console.print(
            f"[{CLR_TARGET}]Scope:[/{CLR_TARGET}]    "
            f"{'Full wildcard recon' if target.is_wildcard else 'Single host'}"
        )
        console.print(
            f"\n[{CLR_WARN}]IMPORTANT:[/{CLR_WARN}] Only scan domains you are "
            "explicitly authorised to test (active bug-bounty scope, your own "
            "assets, or a written pentest contract).\n"
        )
        try:
            confirm = input("Type 'yes' to confirm authorisation and proceed: ").strip().lower()
        except (EOFError, KeyboardInterrupt):
            confirm = ""
        if confirm != "yes":
            console.print(f"[{CLR_WARN}]Scan aborted.[/{CLR_WARN}]")
            sys.exit(0)

    base_output = args.output or DEFAULT_OUTPUT_DIR
    output_dir = make_scan_output_dir(base_output, target.raw)

    # --- Banner + scan header ---
    console.print(f"[{CLR_BANNER}]{BANNER}[/{CLR_BANNER}]")
    console.print(f"[{CLR_BANNER}]{_ICON} SaiRecon v{VERSION}[/{CLR_BANNER}]\n")
    console.print(phase_sep("SCAN CONFIGURATION"))
    console.print(f"  [{CLR_INFO}]Target:[/{CLR_INFO}]        [{CLR_TARGET}]{target.raw}[/{CLR_TARGET}]")
    console.print(f"  [{CLR_INFO}]Output:[/{CLR_INFO}]        [{CLR_DIM}]{output_dir}[/{CLR_DIM}]")
    console.print(f"  [{CLR_INFO}]Host threads:[/{CLR_INFO}]  [{CLR_DIM}]{args.concurrency}[/{CLR_DIM}]")
    console.print(f"  [{CLR_INFO}]Tool threads:[/{CLR_INFO}]  [{CLR_DIM}]{args.threads}[/{CLR_DIM}]")
    console.print(f"  [{CLR_INFO}]Rate limit:[/{CLR_INFO}]    [{CLR_DIM}]{args.rate} req/s[/{CLR_DIM}]")
    console.print(f"  [{CLR_INFO}]Max hosts:[/{CLR_INFO}]     [{CLR_DIM}]{args.max_hosts}[/{CLR_DIM}]")
    if oos_path:
        console.print(
            f"  [{CLR_INFO}]Out of scope:[/{CLR_INFO}]  [{CLR_DIM}]{oos_path} "
            f"({len(oos_patterns)} domain(s))[/{CLR_DIM}]"
        )
    elif args.no_out_of_scope:
        console.print(f"  [{CLR_WARN}]Out of scope:  disabled (--no-out-of-scope)[/{CLR_WARN}]")
    else:
        console.print(f"  [{CLR_DIM}]Out of scope:  no outofscope.txt found[/{CLR_DIM}]")

    if args.dry_run:
        console.print(phase_sep("DRY RUN"))
        console.print("  No network requests will be made.\n")
        chosen = modules_to_run or MODULE_ORDER
        console.print(f"  [{CLR_INFO}]Modules:[/{CLR_INFO}] {', '.join(chosen)}")
        if oos_patterns:
            preview = ", ".join(oos_patterns[:12])
            more = " ..." if len(oos_patterns) > 12 else ""
            console.print(f"  [{CLR_INFO}]Scope exclusions:[/{CLR_INFO}] {preview}{more}")
        console.print(f"\n[{CLR_OK}]  {SYM_OK} Dry run completed.[/{CLR_OK}]\n")
        sys.exit(0)

    # Optional dependency bootstrap
    if args.install_missing:
        from sairecon.installer import missing_tools, run_install
        missing = missing_tools()
        if missing:
            console.print(phase_sep("INSTALL MISSING TOOLS"))
            console.print(f"  Missing: {', '.join(missing)}")
            res = run_install()
            console.print(f"  Python deps: {res['python']} | Go tools: {res['go']}")
            if res["missing_after"]:
                console.print(
                    f"  [{CLR_WARN}]Still missing: {', '.join(res['missing_after'])}[/{CLR_WARN}]"
                )
        else:
            console.print(f"  [{CLR_OK}]{SYM_OK} All required tools already present.[/{CLR_OK}]")

    from sairecon.core.orchestrator import ReconOrchestrator

    result = ReconOrchestrator(
        target=target,
        modules_to_run=modules_to_run,
        output_dir=output_dir,
        concurrency=args.concurrency,
        log_callback=_make_log_cb(),
        rate=args.rate,
        tool_threads=args.threads,
        out_of_scope=oos_patterns,
        max_hosts=args.max_hosts,
        port_scan_limit=args.port_scan_limit,
    ).run()

    # --- Reports ---
    clean_target = target.raw.lstrip("*").lstrip(".")
    prefix = "wildcard_" if target.raw.startswith("*") else ""
    file_stem = f"{prefix}{clean_target}"

    from sairecon.report.exporter import export_json, export_markdown
    from sairecon.report.renderer import render_html

    fmt = (args.format or "all").lower()

    json_path = os.path.join(output_dir, f"{file_stem}.json")
    html_path = os.path.join(output_dir, f"{file_stem}.html")
    md_path   = os.path.join(output_dir, f"{file_stem}.md")

    console.print(phase_sep("REPORTS"))
    if fmt in ("json", "all"):
        p = export_json(result, json_path)
        if p:
            console.print(f"  [{CLR_OK}]{SYM_OK}[/{CLR_OK}] JSON      [{CLR_DIM}]{p}[/{CLR_DIM}]")
        else:
            console.print(f"  [{CLR_FAIL}]{SYM_FAIL}[/{CLR_FAIL}] JSON export failed")
    if fmt in ("html", "all"):
        p = render_html(result, html_path)
        if p:
            console.print(f"  [{CLR_OK}]{SYM_OK}[/{CLR_OK}] HTML      [{CLR_DIM}]{p}[/{CLR_DIM}]")
        else:
            console.print(f"  [{CLR_FAIL}]{SYM_FAIL}[/{CLR_FAIL}] HTML export failed")
    if fmt in ("markdown", "md", "all"):
        p = export_markdown(result, md_path)
        if p:
            console.print(f"  [{CLR_OK}]{SYM_OK}[/{CLR_OK}] Markdown  [{CLR_DIM}]{p}[/{CLR_DIM}]")
        else:
            console.print(f"  [{CLR_FAIL}]{SYM_FAIL}[/{CLR_FAIL}] Markdown export failed")

    # --- Summary table ---
    findings = result.get("findings", [])
    sev = {"critical": 0, "high": 0, "medium": 0, "low": 0}
    for f in findings:
        s = f.get("severity")
        if s in sev:
            sev[s] += 1

    modules_status = result.get("modules_status", {})
    ok_count   = sum(1 for s in modules_status.values() if s == "ok")
    fail_count = sum(1 for s in modules_status.values() if s == "failed")
    skip_count = sum(1 for s in modules_status.values() if s == "skipped")

    console.print(phase_sep("SCAN COMPLETE"))

    table = Table(
        show_header=True,
        header_style="bold orange1",
        border_style="grey50",
        show_lines=False,
    )
    table.add_column("Metric",  style="dim",     min_width=22)
    table.add_column("Value",   justify="right", min_width=14)

    table.add_row("Target",         f"[{CLR_TARGET}]{target.raw}[/{CLR_TARGET}]")
    table.add_row("Duration",       f"[{CLR_DIM}]{result.get('duration_sec')}s[/{CLR_DIM}]")
    table.add_row("Rate limit",     f"{result.get('rate_limit')} req/s")
    table.add_row("Resolved hosts", str(len(result.get("resolved_hosts", []))))
    table.add_row("Live hosts",     str(len(result.get("live_hosts", []))))
    table.add_row("Total findings", f"[bold]{len(findings)}[/bold]")
    table.add_row("[red]Critical[/red]",                          str(sev["critical"]))
    table.add_row("[orange3]High[/orange3]",                      str(sev["high"]))
    table.add_row("[yellow]Medium[/yellow]",                      str(sev["medium"]))
    table.add_row("[blue]Low[/blue]",                             str(sev["low"]))
    table.add_row(f"[{CLR_OK}]Modules OK[/{CLR_OK}]",            str(ok_count))
    table.add_row(f"[{CLR_FAIL}]Modules Failed[/{CLR_FAIL}]",    str(fail_count))
    table.add_row(f"[{CLR_SKIP}]Modules Skipped[/{CLR_SKIP}]",   str(skip_count))
    table.add_row("Output folder",  f"[{CLR_DIM}]{output_dir}[/{CLR_DIM}]")
    console.print(table)

    if fail_count:
        console.print(
            f"\n[{CLR_WARN}]  {SYM_RUNNING} {fail_count} module(s) reported errors "
            f"— check findings for details.[/{CLR_WARN}]"
        )
    console.print(f"\n[{CLR_OK}]  {SYM_OK} Scan finished.[/{CLR_OK}]\n")


# ---------------------------------------------------------------------------
def cmd_install(args: argparse.Namespace) -> None:
    from sairecon.installer import (
        install_hints,
        missing_tools,
        run_install,
    )

    console.print(f"[{CLR_BANNER}]{BANNER}[/{CLR_BANNER}]")
    console.print(f"[{CLR_BANNER}]{_ICON} SaiRecon v{VERSION}[/{CLR_BANNER}]  —  install\n")

    missing = missing_tools()
    console.print(phase_sep("DEPENDENCY STATUS"))
    if missing:
        console.print(f"  Missing: [{CLR_WARN}]{', '.join(missing)}[/{CLR_WARN}]")
    else:
        console.print(f"  [{CLR_OK}]{SYM_OK} All required tools are present.[/{CLR_OK}]")

    hints = install_hints()
    if hints:
        console.print(f"\n[{CLR_DIM}]Manual/system packages:[/{CLR_DIM}]")
        console.print(hints)

    if args.check:
        console.print(f"\n[{CLR_INFO}]Check only — run `sairecon install` to install.[/{CLR_INFO}]\n")
        return

    if not args.yes:
        try:
            answer = input("\nInstall Python libraries and Go tools now? [y/N] ").strip().lower()
        except (EOFError, KeyboardInterrupt):
            answer = ""
        if answer not in ("y", "yes"):
            console.print(f"[{CLR_WARN}]Installation cancelled.[/{CLR_WARN}]")
            return

    console.print(phase_sep("INSTALLING"))
    result = run_install(python_only=args.python, go_only=args.go)

    console.print(f"  Python deps: {result['python']}")
    console.print(f"  Go tools:    {result['go']}")

    if result["python"] == "failed":
        console.print(f"\n[{CLR_FAIL}]Python install output:[/{CLR_FAIL}]")
        console.print((result.get("python_log") or "")[-2000:])
    if result["go"] == "failed":
        console.print(f"\n[{CLR_FAIL}]Go install output:[/{CLR_FAIL}]")
        console.print((result.get("go_log") or "")[-2000:])

    remaining = result["missing_after"]
    if remaining:
        console.print(f"\n[{CLR_WARN}]Still missing: {', '.join(remaining)}[/{CLR_WARN}]")
        hints = install_hints()
        if hints:
            console.print("Manual/system packages:")
            console.print(hints)
        console.print(
            f"\n[{CLR_DIM}]On Windows, make sure %USERPROFILE%\\go\\bin is on PATH, "
            f"then reopen the terminal.[/{CLR_DIM}]"
        )
    else:
        console.print(f"\n[{CLR_OK}]{SYM_OK} Installation complete.[/{CLR_OK}]")
    console.print()


# ---------------------------------------------------------------------------
def cmd_doctor(_args: argparse.Namespace) -> None:
    console.print(f"[{CLR_BANNER}]{BANNER}[/{CLR_BANNER}]")
    console.print(f"[{CLR_BANNER}]{_ICON} SaiRecon v{VERSION}[/{CLR_BANNER}]  —  doctor\n")

    platform_key = "install_windows" if IS_WINDOWS else "install_linux"

    console.print(phase_sep("EXTERNAL TOOL STATUS"))

    table = Table(
        show_header=True,
        header_style="bold orange1",
        border_style="grey50",
        show_lines=False,
    )
    table.add_column("Tool",         style="bold", min_width=20)
    table.add_column("Status",       justify="center", min_width=12)
    table.add_column("Used by",      style="dim",  min_width=20)
    table.add_column("Install hint", style="dim",  overflow="fold")

    missing_required = []
    for tool, info in REQUIRED_TOOLS.items():
        present  = tool_exists(tool)
        optional = tool in OPTIONAL_TOOLS
        if present:
            status = f"[{CLR_OK}]{SYM_OK} found[/{CLR_OK}]"
        elif optional:
            status = f"[{CLR_SKIP}]{SYM_SKIP} optional[/{CLR_SKIP}]"
        else:
            status = f"[{CLR_FAIL}]{SYM_FAIL} missing[/{CLR_FAIL}]"
            missing_required.append(tool)
        table.add_row(tool, status, info.get("used_by", ""), info.get(platform_key, ""))

    console.print(table)

    if missing_required:
        console.print(f"\n[{CLR_FAIL}]Missing required tools:[/{CLR_FAIL}] {', '.join(missing_required)}")
        console.print("Run [bold]sairecon install[/bold] to install Python/Go dependencies automatically.")
    else:
        console.print(f"\n[{CLR_OK}]{SYM_OK} All required tools present![/{CLR_OK}]")

    # Out-of-scope file
    console.print(phase_sep("OUT-OF-SCOPE FILE"))
    oos_path = find_default_out_of_scope_file()
    if oos_path:
        patterns = load_out_of_scope(oos_path)
        console.print(f"  [{CLR_OK}]{SYM_OK}[/{CLR_OK}] {oos_path}  "
                      f"({len(patterns)} domain(s))")
        if patterns:
            console.print(f"  [{CLR_DIM}]{', '.join(patterns[:10])}"
                          f"{' ...' if len(patterns) > 10 else ''}[/{CLR_DIM}]")
    else:
        console.print(f"  [{CLR_SKIP}]{SYM_SKIP}[/{CLR_SKIP}] No outofscope.txt found "
                      f"(optional; create one next to the project)")

    # Python deps
    console.print(phase_sep("PYTHON DEPENDENCIES"))
    py_deps = {
        "requests":     "requests",
        "dnspython":    "dns",
        "python-whois": "whois",
        "jinja2":       "jinja2",
        "rich":         "rich",
        "mmh3":         "mmh3",
    }
    for pkg, imp in py_deps.items():
        try:
            __import__(imp)
            console.print(f"  [{CLR_OK}]{SYM_OK}[/{CLR_OK}] {pkg}")
        except ImportError:
            console.print(f"  [{CLR_FAIL}]{SYM_FAIL}[/{CLR_FAIL}] {pkg}  "
                          f"[{CLR_DIM}]{SYM_ARROW}  pip install {pkg}[/{CLR_DIM}]")

    console.print()


# ---------------------------------------------------------------------------
def main() -> None:
    parser = argparse.ArgumentParser(
        prog="sairecon",
        description=f"SaiRecon v{VERSION} — full recon pipeline, no attack code.",
    )
    sub = parser.add_subparsers(dest="command")

    p_scan = sub.add_parser("scan", help="Run a full recon scan.")
    p_scan.add_argument("target",
                        help="Target: *.example.com  or  example.com  or  sub.example.com")
    p_scan.add_argument("--modules",
                        help=f"Comma-separated modules to run (default: all {len(MODULE_ORDER)}).")
    p_scan.add_argument("--skip-modules",
                        help="Comma-separated modules to skip.")
    p_scan.add_argument("--format",
                        choices=["json", "html", "markdown", "md", "all"],
                        default="all",
                        help="Report format (default: all — html + json + markdown).")
    p_scan.add_argument("-o", "--output",
                        help="Base output directory (default: ./sairecon_output).")
    p_scan.add_argument("-y", "--yes", action="store_true",
                        help="Skip authorisation prompt (CI mode).")
    p_scan.add_argument("--concurrency", type=int, default=DEFAULT_CONCURRENCY,
                        help=f"Host-level Python thread pool (default: {DEFAULT_CONCURRENCY}).")
    p_scan.add_argument("--rate", type=float, default=DEFAULT_RATE,
                        help=f"Global HTTP requests/second (default: {DEFAULT_RATE}). "
                             f"Use 0 to disable (not recommended).")
    p_scan.add_argument("--tool-threads", "--threads", dest="threads", type=int,
                        default=DEFAULT_TOOL_THREADS,
                        help=f"External tool concurrency (default: {DEFAULT_TOOL_THREADS}).")
    p_scan.add_argument("--max-hosts", type=int, default=DEFAULT_MAX_HOSTS,
                        help=f"Cap host-level modules (default: {DEFAULT_MAX_HOSTS}, 0 = no cap).")
    p_scan.add_argument("--port-scan-limit", type=int, default=DEFAULT_PORT_SCAN_LIMIT,
                        help=f"Cap naabu targets (default: {DEFAULT_PORT_SCAN_LIMIT}).")
    p_scan.add_argument("--out-of-scope", metavar="FILE",
                        help="Out-of-scope domains file (default: ./outofscope.txt).")
    p_scan.add_argument("--no-out-of-scope", action="store_true",
                        help="Disable out-of-scope filtering (dangerous).")
    p_scan.add_argument("--dry-run", action="store_true",
                        help="Show the plan and exit without touching the network.")
    p_scan.add_argument("--install-missing", action="store_true",
                        help="Install missing Python/Go dependencies before scanning.")

    p_install = sub.add_parser("install", help="Install Python deps and Go recon tools.")
    p_install.add_argument("--check", action="store_true",
                           help="Only report what is missing; install nothing.")
    p_install.add_argument("-y", "--yes", action="store_true",
                           help="Install without asking for confirmation.")
    p_install.add_argument("--python", action="store_true", help="Install Python deps only.")
    p_install.add_argument("--go", action="store_true", help="Install Go tools only.")

    sub.add_parser("doctor", help="Check external tool and dependency status.")

    args = parser.parse_args()
    if args.command == "scan":
        cmd_scan(args)
    elif args.command == "install":
        cmd_install(args)
    elif args.command == "doctor":
        cmd_doctor(args)
    else:
        parser.print_help()
        sys.exit(1)


if __name__ == "__main__":
    main()
