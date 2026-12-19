"""CLI entrypoint for X-Ray Vision: `xray run`, `xray attach`, `xray ui`, `xray report`."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

# Support running directly via `python src/cli.py`.
if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from rich.console import Console
from rich.table import Table

from src.collector import EventCollector, is_ebpf_available
from src.controller import ProcessController
from src.db import DEFAULT_DB_PATH, FlightRecorderDB
from src.rules import RuleEngine
from src.server import run_server

console = Console()

SEV_STYLE = {
    "INFO": "green",
    "WARNING": "yellow",
    "CRITICAL": "bold red",
}


def _stream_cli_session(
    command: str | None,
    target_pid: int | None,
    profile: str,
    auto_freeze: bool,
    mock: bool,
    db_path: str | None,
) -> int:
    db = FlightRecorderDB(db_path or DEFAULT_DB_PATH)
    rules = RuleEngine(profile=profile)
    controller = ProcessController()
    ebpf_ok, ebpf_reason = is_ebpf_available()
    use_mock = mock or not ebpf_ok

    session = db.create_session(
        command=command or f"attach:{target_pid}",
        target_pid=target_pid,
        profile=profile,
        mode="mock" if use_mock else "ebpf",
        auto_freeze=auto_freeze,
    )
    sid = session["id"]
    console.print(
        f"[bold cyan]X-Ray Vision[/] session [bold]{sid}[/] started "
        f"(mode=[bold]{session['mode']}[/], profile=[bold]{profile}[/], auto_freeze={auto_freeze})"
    )
    if not ebpf_ok and not mock:
        console.print(f"[dim]Fallback notice: {ebpf_reason}. Using deterministic mock telemetry.[/]")

    def _on_event(session_id: str, event: dict[str, Any]) -> None:
        db.add_event(session_id, event)
        sev = event["severity"]
        style = SEV_STYLE.get(sev, "white")
        console.print(
            f"[{style}]{sev:<8}[/] "
            f"pid={event['pid']} ({event['comm']}) "
            f"[cyan]{event['syscall']:<14}[/] "
            f"{event['target']} "
            f"[dim]{event['reason']}[/]"
        )

    def _on_freeze(session_id: str, event: dict[str, Any]) -> None:
        pid = int(event["pid"])
        console.print(f"[bold red]AUTO-FREEZE[/] paused PID {pid}: {event['reason']}")
        if sys.stdin.isatty():
            choice = input("Choose action: [r]esume / [k]ill (default resume): ").strip().lower()
        else:
            choice = "r"
        if choice == "k":
            controller.kill(pid)
            console.print(f"[red]Killed PID {pid}[/]")
        else:
            collector.allow_pid(pid)
            controller.resume(pid)
            console.print(f"[green]Resumed PID {pid}[/]")

    def _on_complete(session_id: str, status: str) -> None:
        summary = db.get_session_summary(session_id)
        db.update_session(session_id, status=status, risk_level=summary["risk_level"])

    collector = EventCollector(
        session_id=sid,
        command=command,
        target_pid=target_pid,
        rule_engine=rules,
        controller=controller,
        on_event=_on_event,
        on_freeze=_on_freeze,
        on_complete=_on_complete,
        mock=use_mock,
        auto_freeze=auto_freeze,
        step_delay=0.12 if use_mock else 0.0,
    )
    collector.start()
    try:
        while collector.is_running():
            collector.join(timeout=0.25)
    except KeyboardInterrupt:
        console.print("\n[yellow]Stopping collector...[/]")
        collector.stop()
        collector.join(timeout=2.0)

    summary = db.get_session_summary(sid)
    console.print(
        f"\nSession [bold]{sid}[/] finished · Risk: [bold]{summary['risk_level']}[/] · "
        f"Events: {summary['total_events']} · Critical: {summary['critical_alerts']} · "
        f"Files: {summary['files_accessed']} · Processes: {summary['processes_spawned']} · "
        f"Network: {summary['network_connections']}"
    )
    console.print(f"[dim]Export report with: xray report {sid} --format html --output report-{sid}.html[/]")
    return 0


def _cmd_report(args: argparse.Namespace) -> int:
    db = FlightRecorderDB(args.db or DEFAULT_DB_PATH)
    if args.list or not args.session_id:
        sessions = db.list_sessions()
        if not sessions:
            console.print("[dim]No recorded sessions found.[/]")
            return 0
        table = Table(title="X-Ray Vision Recorded Sessions")
        table.add_column("Session ID", style="bold cyan")
        table.add_column("Command")
        table.add_column("Profile")
        table.add_column("Mode")
        table.add_column("Risk")
        table.add_column("Events", justify="right")
        table.add_column("Critical", justify="right")
        for s in sessions:
            table.add_row(
                s["id"],
                s["command"],
                s["profile"],
                s["mode"],
                s["risk_level"],
                str(s["event_count"]),
                str(s["critical_count"]),
            )
        console.print(table)
        return 0

    if args.format == "json":
        bundle = db.export_json(args.session_id)
        if not bundle:
            console.print(f"[red]Session '{args.session_id}' not found.[/]")
            return 1
        content = json.dumps(bundle, indent=2)
    else:
        content = db.export_html(args.session_id)
        if not content:
            console.print(f"[red]Session '{args.session_id}' not found.[/]")
            return 1

    if args.output:
        out_path = Path(args.output)
        out_path.write_text(content, encoding="utf-8")
        console.print(f"[green]Report written to {out_path}[/]")
    else:
        print(content)
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="xray",
        description="X-Ray Vision — eBPF Live Flight Recorder & Process Monitor",
    )
    sub = parser.add_subparsers(dest="subcommand", required=True)

    p_run = sub.add_parser("run", help="Launch and trace a target command")
    p_run.add_argument("cmd", nargs="+", help="Command to execute and trace")
    p_run.add_argument("--profile", default="strict", choices=["strict", "dev", "ransomware_watch"])
    p_run.add_argument("--auto-freeze", action="store_true", help="Pause offending PIDs on CRITICAL alerts")
    p_run.add_argument("--mock", action="store_true", help="Force deterministic mock telemetry mode")
    p_run.add_argument("--db", default=None, help="Path to SQLite database file")

    p_attach = sub.add_parser("attach", help="Attach and trace an existing PID")
    p_attach.add_argument("--pid", type=int, required=True, help="Target process ID")
    p_attach.add_argument("--profile", default="strict", choices=["strict", "dev", "ransomware_watch"])
    p_attach.add_argument("--auto-freeze", action="store_true", help="Pause offending PIDs on CRITICAL alerts")
    p_attach.add_argument("--mock", action="store_true", help="Force deterministic mock telemetry mode")
    p_attach.add_argument("--db", default=None, help="Path to SQLite database file")

    p_ui = sub.add_parser("ui", help="Launch the editorial web dashboard")
    p_ui.add_argument("--host", default="127.0.0.1")
    p_ui.add_argument("--port", type=int, default=5050)
    p_ui.add_argument("--mock", action="store_true", help="Force deterministic mock telemetry mode")
    p_ui.add_argument("--db", default=None, help="Path to SQLite database file")

    p_report = sub.add_parser("report", help="List sessions or export a forensic report")
    p_report.add_argument("session_id", nargs="?", help="Session ID to export")
    p_report.add_argument("--format", default="html", choices=["html", "json"])
    p_report.add_argument("--output", default=None, help="Output file path")
    p_report.add_argument("--list", action="store_true", help="List recorded sessions")
    p_report.add_argument("--db", default=None, help="Path to SQLite database file")

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.subcommand == "run":
        return _stream_cli_session(
            command=" ".join(args.cmd),
            target_pid=None,
            profile=args.profile,
            auto_freeze=args.auto_freeze,
            mock=args.mock,
            db_path=args.db,
        )
    if args.subcommand == "attach":
        return _stream_cli_session(
            command=None,
            target_pid=args.pid,
            profile=args.profile,
            auto_freeze=args.auto_freeze,
            mock=args.mock,
            db_path=args.db,
        )
    if args.subcommand == "ui":
        run_server(
            host=args.host,
            port=args.port,
            mock_mode=True if args.mock else None,
            db_path=args.db,
        )
        return 0
    if args.subcommand == "report":
        return _cmd_report(args)
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
