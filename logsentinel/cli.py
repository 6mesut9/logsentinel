"""LogSentinel CLI — ingest logs, view alerts, and start the server."""

from pathlib import Path

import httpx
import typer
import uvicorn
from rich import box
from rich.console import Console
from rich.progress import Progress, SpinnerColumn, TextColumn
from rich.table import Table

app = typer.Typer(
    name="logsentinel",
    help="LogSentinel — Real-Time Security Log Analysis & Threat Detection",
    add_completion=False,
)
console = Console()

SEV_COLORS = {
    "CRITICAL": "bold red",
    "HIGH": "orange3",
    "MEDIUM": "yellow",
    "LOW": "green",
}


@app.command()
def ingest(
    log_file: Path = typer.Argument(..., help="Path to auth.log or web access log"),
    server: str = typer.Option("http://localhost:8000", envvar="LOGSENTINEL_SERVER"),
):
    """Ingest a log file and trigger threat detection."""
    if not log_file.exists():
        console.print(f"[red]File not found:[/red] {log_file}")
        raise typer.Exit(1)

    with Progress(SpinnerColumn(), TextColumn("{task.description}"), console=console) as p:
        task = p.add_task(f"Uploading {log_file.name} …", total=None)
        with open(log_file, "rb") as fh:
            resp = httpx.post(
                f"{server}/api/ingest",
                files={"file": (log_file.name, fh, "text/plain")},
                timeout=120,
            )
        p.remove_task(task)

    if resp.status_code != 200:
        console.print(f"[red]Server error {resp.status_code}:[/red] {resp.text}")
        raise typer.Exit(1)

    r = resp.json()
    t = Table(box=box.ROUNDED, show_header=False, title="Ingest Results")
    t.add_column(style="cyan")
    t.add_column(style="bold")
    t.add_row("Lines total", str(r["lines_total"]))
    t.add_row("Lines parsed", str(r["lines_parsed"]))
    t.add_row("Lines skipped", str(r["lines_skipped"]))
    t.add_row("[yellow]Rule alerts[/yellow]", f"[yellow]{r['rule_alerts']}[/yellow]")
    t.add_row("[magenta]ML anomalies[/magenta]", f"[magenta]{r['ml_anomalies']}[/magenta]")
    console.print()
    console.print(t)


@app.command()
def alerts(
    severity: str = typer.Option(None, help="Filter: LOW/MEDIUM/HIGH/CRITICAL"),
    ml_only: bool = typer.Option(False, "--ml", help="Show ML alerts only"),
    limit: int = typer.Option(25),
    server: str = typer.Option("http://localhost:8000", envvar="LOGSENTINEL_SERVER"),
):
    """List active security alerts."""
    params: dict = {"limit": limit, "dismissed": False}
    if severity:
        params["severity"] = severity
    if ml_only:
        params["is_ml"] = True

    resp = httpx.get(f"{server}/api/alerts", params=params, timeout=30)
    data = resp.json()

    t = Table(
        title=f"Active Alerts  ({data['total']} total)",
        box=box.ROUNDED,
        show_lines=False,
    )
    t.add_column("ID", width=5, style="dim")
    t.add_column("Sev", width=9)
    t.add_column("IP", width=16, style="cyan")
    t.add_column("Rule", width=32)
    t.add_column("MITRE", width=14)
    t.add_column("Time", width=20)

    for a in data["alerts"]:
        sev = a["severity"] or "?"
        color = SEV_COLORS.get(sev, "white")
        ml_tag = " [magenta][ML][/magenta]" if a["is_ml_alert"] else ""
        mitre = a.get("mitre_technique") or "-"
        time_str = (a["created_at"] or "")[:19].replace("T", " ")
        t.add_row(
            str(a["id"]),
            f"[{color}]{sev}[/{color}]",
            a["source_ip"] or "N/A",
            a["rule_name"] + ml_tag,
            mitre,
            time_str,
        )

    console.print(t)


@app.command()
def stats(
    server: str = typer.Option("http://localhost:8000", envvar="LOGSENTINEL_SERVER"),
):
    """Show dashboard statistics."""
    resp = httpx.get(f"{server}/api/stats", timeout=30)
    s = resp.json()

    t = Table(box=box.ROUNDED, show_header=False, title="Dashboard Stats")
    t.add_column(style="cyan")
    t.add_column(style="bold")
    t.add_row("Total logs ingested", str(s["total_logs_ingested"]))
    t.add_row("Active alerts", str(s["active_alerts"]))
    t.add_row("Alerts (last 24h)", str(s["alerts_last_24h"]))
    t.add_row("[red]Critical alerts[/red]", f"[red]{s['critical_alerts']}[/red]")
    t.add_row("[magenta]ML anomalies[/magenta]", f"[magenta]{s['ml_alerts']}[/magenta]")
    console.print(t)

    if s["top_attackers"]:
        ta = Table(box=box.SIMPLE, title="Top Attackers")
        ta.add_column("IP", style="cyan")
        ta.add_column("Alerts", style="bold red", justify="right")
        for entry in s["top_attackers"]:
            ta.add_row(entry["ip"], str(entry["count"]))
        console.print(ta)


@app.command()
def serve(
    host: str = typer.Option("0.0.0.0"),
    port: int = typer.Option(8000),
    reload: bool = typer.Option(False, "--reload"),
):
    """Start the LogSentinel API + dashboard server."""
    console.print(f"[green]LogSentinel running on http://{host}:{port}[/green]")
    uvicorn.run("logsentinel.api.main:app", host=host, port=port, reload=reload)


if __name__ == "__main__":
    app()
