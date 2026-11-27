"""bacscan CLI — auth-check | discover | harvest | test | report | run.

Phases write to a per-run SQLite db (runs/<ts>/run.db) so they can run
separately and resume. `run` chains discover→harvest→test→report.
"""
from __future__ import annotations

import asyncio
import json

import typer
from rich.console import Console
from rich.table import Table

from .authcheck import analyse, run_auth_check
from .config import load_config

app = typer.Typer(add_completion=False, help="Broken Access Control (A01:2025) scanner.")
console = Console()


@app.command("auth-check")
def auth_check(config: str = typer.Option(..., "-c", "--config", help="scan.yaml path")):
    """Verify every identity authenticates, is distinct, and anon is anonymous."""
    cfg = load_config(config)
    checks = asyncio.run(run_auth_check(cfg))
    table = Table(title="auth-check")
    table.add_column("role"); table.add_column("anon"); table.add_column("logged in")
    table.add_column("principal"); table.add_column("whoami"); table.add_column("error")
    for c in checks:
        table.add_row(c.name, "yes" if c.is_anon else "", "✓" if c.logged_in else "✗",
                      str(c.principal or "—"), str(c.whoami_status or "—"), c.error or "")
    console.print(table)
    ok, problems = analyse(checks)
    if ok:
        console.print("[green]auth-check passed[/green]")
    else:
        for p in problems:
            console.print(f"[red]✗[/red] {p}")
        raise typer.Exit(code=1)


@app.command("detect")
def detect_cmd(text: str = typer.Argument(..., help="raw request or curl command")):
    """Print a scan.yaml auth block detected from a pasted request."""
    from .auth.detect import detect
    result = detect(text)
    console.print_json(json.dumps(result))


@app.command("discover")
def discover(config: str = typer.Option(..., "-c", "--config")):
    """Crawl + import to map the API surface (per role)."""
    from .pipeline import run_discover
    cfg = load_config(config)
    db = asyncio.run(run_discover(cfg))
    console.print(f"[green]discover complete[/green] → {db}")


@app.command("harvest")
def harvest(config: str = typer.Option(..., "-c", "--config")):
    """Build the ValueGraph: which IDs each identity owns."""
    from .pipeline import run_harvest
    cfg = load_config(config)
    n = run_harvest(cfg)
    console.print(f"[green]harvest complete[/green] → {n} values")


@app.command("test")
def test_cmd(config: str = typer.Option(..., "-c", "--config"),
             allow_mutations: bool = typer.Option(False, "--allow-mutations")):
    """Rebuild + replay cross-identity requests; score candidates."""
    from .pipeline import run_test
    cfg = load_config(config)
    if allow_mutations:
        cfg.mutations.enabled = True
    n = run_test(cfg)
    console.print(f"[green]test complete[/green] → {n} candidate findings")


@app.command("report")
def report(config: str = typer.Option(None, "-c", "--config"),
           fmt: str = typer.Option("md", "--format", help="md|json"),
           min_score: float = typer.Option(0.0, "--min-score")):
    """Emit findings from the latest run."""
    from .report.render import render_report
    out = render_report(fmt=fmt, min_score=min_score)
    # raw stdout (no Rich reflow) so piped JSON/markdown stays byte-exact
    typer.echo(out)


@app.command("graph")
def graph(output: str = typer.Option("bolascan-graph.html", "-o", "--output"),
          min_score: float = typer.Option(0.3, "--min-score")):
    """Emit a BloodHound-style interactive attack-path graph (HTML)."""
    from .report.graph import render_graph_html
    html = render_graph_html(min_score)
    with open(output, "w") as fh:
        fh.write(html)
    console.print(f"[green]attack-path graph written[/green] → {output}")


@app.command("run")
def run(config: str = typer.Option(..., "-c", "--config"),
        allow_mutations: bool = typer.Option(False, "--allow-mutations")):
    """Full pipeline: auth-check → discover → harvest → test → report."""
    cfg = load_config(config)
    checks = asyncio.run(run_auth_check(cfg))
    ok, problems = analyse(checks)
    if not ok:
        for p in problems:
            console.print(f"[red]✗[/red] {p}")
        raise typer.Exit(code=1)
    if allow_mutations:
        cfg.mutations.enabled = True
    from .pipeline import run_discover, run_harvest, run_test
    asyncio.run(run_discover(cfg))
    run_harvest(cfg)
    run_test(cfg)
    from .report.render import render_report
    console.print(render_report(fmt="md", min_score=0.3))


if __name__ == "__main__":
    app()
