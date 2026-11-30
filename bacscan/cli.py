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
from .store import Store, select_run

app = typer.Typer(add_completion=False, help="Broken Access Control (A01:2025) scanner.")
console = Console()

_RUN = typer.Option(None, "--run", help="run dir (or run.db) to use; default = most recent")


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
def harvest(config: str = typer.Option(..., "-c", "--config"), run: str = _RUN):
    """Build the ValueGraph: which IDs each identity owns."""
    from .pipeline import run_harvest
    select_run(run)
    cfg = load_config(config)
    n = run_harvest(cfg)
    console.print(f"[green]harvest complete[/green] → {n} values")


@app.command("test")
def test_cmd(config: str = typer.Option(..., "-c", "--config"),
             allow_mutations: bool = typer.Option(False, "--allow-mutations"),
             run: str = _RUN):
    """Rebuild + replay cross-identity requests; score candidates."""
    from .pipeline import run_test
    select_run(run)
    cfg = load_config(config)
    if allow_mutations:
        cfg.mutations.enabled = True
    n = run_test(cfg)
    console.print(f"[green]test complete[/green] → {n} candidate findings")


@app.command("report")
def report(config: str = typer.Option(None, "-c", "--config"),
           fmt: str = typer.Option("md", "--format", help="md|json"),
           min_score: float = typer.Option(0.0, "--min-score"),
           run: str = _RUN):
    """Emit findings from the latest run."""
    from .report.render import render_report
    select_run(run)
    target = load_config(config).target if config else None
    out = render_report(fmt=fmt, min_score=min_score, target=target)
    # raw stdout (no Rich reflow) so piped JSON/markdown stays byte-exact
    typer.echo(out)


@app.command("graph")
def graph(output: str = typer.Option("bolascan-graph.html", "-o", "--output"),
          min_score: float = typer.Option(0.3, "--min-score"),
          config: str = typer.Option(None, "-c", "--config"),
          run: str = _RUN):
    """Emit a BloodHound-style interactive attack-path graph (HTML)."""
    from .report.graph import render_graph_html
    select_run(run)
    target = load_config(config).target if config else None
    html = render_graph_html(min_score, target=target)
    with open(output, "w") as fh:
        fh.write(html)
    console.print(f"[green]attack-path graph written[/green] → {output}")


@app.command("cleanup")
def cleanup(config: str = typer.Option(..., "-c", "--config"), run: str = _RUN,
            yes: bool = typer.Option(False, "--yes", help="don't prompt")):
    """Replay the undo for every unrestored mutation from an interrupted run."""
    import asyncio, json as _json
    from .auth.base import Request
    from .auth.factory import build_identity
    select_run(run)
    cfg = load_config(config)
    store = Store.latest(target=cfg.target)
    pending = store.mutations(("pending", "failed", "orphaned"))
    if not pending:
        console.print("[green]nothing to clean up[/green]"); return
    console.print(f"[yellow]{len(pending)} mutation(s) to undo[/yellow]")
    for m in pending:
        console.print(f"  [{m['state']}] {m['kind']} by {m['role']}: {m['detail']}")
    if not yes and not typer.confirm("replay these undos now?"):
        raise typer.Exit(1)
    idents = {r.name: build_identity(r, cfg.target, cfg.rate.timeout) for r in cfg.roles}

    async def _go():
        failures = 0
        for m in pending:
            undo = _json.loads(m["undo"] or "{}")
            ident = idents.get(m["role"])
            if not ident or not undo.get("url"):
                store.journal_end(m["id"], "orphaned", "no undo request/identity")
                console.print(f"[red]cannot auto-undo[/red] #{m['id']} ({m['detail']})")
                failures += 1
                continue
            await ident.ensure_ready()
            req = Request(undo["method"], undo["url"])
            if undo.get("body") is not None:
                req.json = undo["body"]
            try:
                resp = await ident.send(req)
                ok = resp.status < 300 or resp.status in (404, 410)
                store.journal_end(m["id"], "done" if ok else "failed",
                                  f"undo -> {resp.status}")
                console.print(("[green]✓[/green]" if ok else "[red]✗[/red]")
                              + f" #{m['id']} -> {resp.status}")
                failures += 0 if ok else 1
            except Exception as e:
                store.journal_end(m["id"], "failed", f"undo errored: {e}")
                failures += 1
        await asyncio.gather(*(i.aclose() for i in idents.values()))
        return failures
    failures = asyncio.run(_go())
    if failures:
        console.print(f"[red]{failures} undo(s) failed — verify target state manually[/red]")
        raise typer.Exit(2)
    console.print("[green]cleanup complete[/green]")


@app.command("show")
def show(fingerprint: str = typer.Argument(..., help="finding fingerprint (bac-...)"),
         config: str = typer.Option(None, "-c", "--config"), run: str = _RUN):
    """Print the stored evidence (attacker/victim/control/anon) for one finding, so
    the verifier skill can refute it without re-sending traffic."""
    import json as _json
    select_run(run)
    target = load_config(config).target if config else None
    store = Store.latest(target=target)
    f = store.db.execute("SELECT * FROM findings WHERE fingerprint=?", (fingerprint,)).fetchone()
    if not f:
        console.print(f"[red]no finding {fingerprint}[/red]"); raise typer.Exit(1)
    detail = _json.loads(f["detail"] or "{}")
    console.print_json(_json.dumps({"finding": dict(f), "detail": detail}))
    aid = detail.get("attempt_id")
    if aid:
        at = store.db.execute("SELECT * FROM attempts WHERE id=?", (aid,)).fetchone()
        if at:
            console.print("\n[bold]attacker response (truncated):[/bold]")
            console.print((at["resp_body"] or "")[:4000])


@app.command("run")
def run(config: str = typer.Option(..., "-c", "--config"),
        allow_mutations: bool = typer.Option(False, "--allow-mutations")):
    """Full pipeline: auth-check → discover → harvest → test → report."""
    cfg = load_config(config)
    if allow_mutations:
        cfg.mutations.enabled = True
    from .pipeline import run_full
    checks, problems = asyncio.run(run_full(cfg))
    if problems:
        for p in problems:
            console.print(f"[red]✗[/red] {p}")
        raise typer.Exit(code=1)
    from .report.render import render_report
    console.print(render_report(fmt="md", min_score=0.3, target=cfg.target))
    from .store import Store
    lost = Store.latest(target=cfg.target).get_meta("session_lost")
    if lost:
        console.print(f"[red]✗[/red] session lost mid-scan ({lost}): results are incomplete")
        raise typer.Exit(code=2)


if __name__ == "__main__":
    app()
