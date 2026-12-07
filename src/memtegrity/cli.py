"""The internal ``memtegrity`` command-line interface (Typer).

Hooks call ``memtegrity hook <event>``. The other commands are for people (and back the
``/memtegrity:*`` skills): ``status``, ``review``, ``restore``, ``approve``, ``baseline`` and
``scan``. ``report`` and ``replay`` are still stubs (see ``docs/BLOCK4.md``).
"""

from __future__ import annotations

from pathlib import Path

import typer

from memtegrity.models import HookEvent, Verdict

app = typer.Typer(help="Memtegrity: integrity monitoring for Claude Code memory.")


@app.callback()
def _options(
    data_dir: Path | None = typer.Option(  # noqa: B008
        None, "--data-dir", help="Memtegrity's data folder (default: found automatically)."
    ),
) -> None:
    if data_dir is not None:
        import os

        from memtegrity.paths import DATA_DIR_ENV

        os.environ[DATA_DIR_ENV] = str(data_dir)


@app.command()
def hook(event: HookEvent) -> None:
    """Run a hook handler: read JSON from stdin, print the JSON response on stdout.

    (Hooks normally reach ``hooks.emit`` through the fast path in ``entry.py``.)
    """
    from memtegrity.hooks import emit

    emit(event)


@app.command()
def scan(
    targets: list[Path] = typer.Argument(  # noqa: B008 - Typer's declaration style
        None, help="Files or folders to scan (default: current folder)."
    ),
    fail_on: Verdict = typer.Option(  # noqa: B008
        Verdict.DENY, "--fail-on", help="Exit 1 if any file reaches this verdict."
    ),
    exclude: list[str] = typer.Option(  # noqa: B008
        [], "--exclude", help="Skip paths containing this text (repeatable)."
    ),
) -> None:
    """Scan every AI agent's instruction, memory and config files for poisoning.

    Covers Claude Code, AGENTS.md, Copilot, Cursor, Windsurf, Gemini CLI and Cline files.
    Use in CI or pre-commit to catch poison that arrives through the repository.
    """
    from rich.console import Console
    from rich.table import Table

    from memtegrity.scan import scan as run_scan

    findings = run_scan(targets or [Path(".")], exclude)
    order = {Verdict.ALLOW: 0, Verdict.ASK: 1, Verdict.DENY: 2}
    console = Console()
    table = Table(title=f"Memtegrity scan: {len(findings)} agent file(s)")
    for col in ("verdict", "risk", "file", "agent / kind", "why"):
        table.add_column(col, overflow="fold")
    style = {Verdict.ALLOW: "green", Verdict.ASK: "yellow", Verdict.DENY: "bold red"}
    for f in sorted(findings, key=lambda f: -f.assessment.score):
        a = f.assessment
        table.add_row(
            f"[{style[a.verdict]}]{a.verdict.value}[/]",
            str(a.score),
            str(f.path),
            f"{f.surface.agent} / {f.surface.kind.value}",
            a.reason if a.verdict is not Verdict.ALLOW else "",
        )
    console.print(table)
    failed = [f for f in findings if order[f.assessment.verdict] >= order[fail_on]]
    if failed:
        console.print(f"[bold red]{len(failed)} file(s) at or above '{fail_on.value}'.[/]")
        raise typer.Exit(1)


_PROJECT = typer.Option(  # noqa: B008
    None, "--project", "-p", help="Project folder (default: current folder)."
)


@app.command()
def status(project: Path | None = _PROJECT) -> None:
    """Show every protected file, whether it matches its approved version, and whether the
    audit log is intact."""
    from rich.console import Console
    from rich.table import Table

    from memtegrity import baseline, store

    project_dir = project or Path.cwd()
    db = store.default_engine()
    rows, complete = baseline.states(db, project_dir)
    console = Console()
    table = Table(title=f"Memtegrity: {len(rows)} protected file(s) for {project_dir}")
    for col in ("file", "agent / kind", "approved?", "changed?"):
        table.add_column(col, overflow="fold")
    for r in rows:
        if r.changed is None:
            changed = "[dim]-[/]"
        elif r.changed:
            changed = "[bold red]yes, flagged[/]" if r.pending else "[yellow]yes[/]"
        else:
            changed = "[green]no[/]"
        table.add_row(
            _short(r.path, project_dir),
            f"{r.surface.agent} / {r.surface.kind.value}",
            "[green]yes[/]" if r.approved else "[yellow]no[/]",
            changed,
        )
    console.print(table)
    if not complete:
        console.print("[yellow]Folder too large: the list may be incomplete.[/]")
    issues = store.verify_chain(db)
    if issues:
        console.print(f"[bold red]Audit log damaged ({len(issues)} problem(s)):[/]")
        for i in issues:
            console.print(f"  {i.table} #{i.row_id}: {i.problem}")
        raise typer.Exit(2)
    console.print(f"Audit log intact. Chain head: {store.chain_head(db)}")
    from memtegrity import judge

    console.print(f"AI judge: {judge.status()}", markup=False)


def _short(path: Path, project_dir: Path) -> str:
    """Short path for output, always with ``/`` so it can be pasted into a shell command
    (a ``\\`` separator is dropped by Git Bash on Windows)."""
    from memtegrity.paths import resolve_path

    for base, prefix in ((resolve_path(project_dir), ""), (resolve_path(Path.home()), "~")):
        try:
            rel = path.relative_to(base)
        except ValueError:
            continue
        return (Path(prefix) / rel).as_posix() if prefix else rel.as_posix()
    return path.as_posix()


@app.command()
def review(
    event_id: int | None = typer.Argument(None, help="An event number to show in full."),
    limit: int = typer.Option(20, "--limit", "-n", help="How many recent events to list."),
    show_all: bool = typer.Option(
        False, "--all", help="List every event, not only the ones that need attention."
    ),
) -> None:
    """List recent flagged, blocked and restored changes, or show one in full (what changed,
    why it was flagged, the diff, and how to approve or undo it)."""
    from rich.console import Console
    from rich.table import Table

    from memtegrity import store

    db = store.default_engine()
    console = Console()
    if event_id is None:
        events = [e for e in store.list_changes(db, limit=500) if show_all or _needs_attention(e)][
            :limit
        ]
        if not events:
            console.print("Nothing to review: no flagged, blocked or restored changes.")
            return
        table = Table(title="Memtegrity: changes to review (newest first)")
        for col in ("#", "when (UTC)", "file", "what happened", "risk"):
            table.add_column(col, overflow="fold")
        for e in events:
            table.add_row(
                str(e.id),
                e.created_at.strftime("%Y-%m-%d %H:%M"),
                _short(Path(e.path), Path.cwd()),
                _what(e),
                "" if e.score is None else f"{e.score}/100",
            )
        console.print(table)
        console.print("Details: [bold]memtegrity review <#>[/]")
        return

    event = _event_or_exit(db, event_id)
    _print_event(console, db, event)


def _needs_attention(e) -> bool:  # noqa: ANN001 - ChangeEvent, imported lazily
    from memtegrity.models import Verdict

    note = e.note or ""
    return (
        e.verdict in (Verdict.ASK, Verdict.DENY) or note.startswith("restored") or "flagged" in note
    ) and not note.startswith("accepted")


def _what(e) -> str:  # noqa: ANN001
    source = {
        "pre-tool-use": "Claude tried to write it",
        "post-tool-use": "Claude's command changed it",
        "file-changed": "changed outside Claude",
        "session-start": "changed between sessions",
        "config-change": "settings change",
    }.get(e.source.value, e.source.value)
    if e.source.value == "post-tool-use" and e.tool_name in {"Write", "Edit", "MultiEdit"}:
        source = "Claude edited it"
    note = e.note or ""
    if note.startswith("replay evidence"):
        return note
    if note.startswith("restored by the user"):
        return "you restored it"
    if note.startswith("restored"):
        return f"{source}; restored"
    if note == "blocked":
        return f"{source}; blocked"
    if note.startswith("approved"):
        return "approved"
    verdict = e.verdict.value if e.verdict else ""
    return f"{source}; {note or verdict}"


def _event_or_exit(db, event_id: int):  # noqa: ANN001, ANN202
    from sqlmodel import Session

    from memtegrity.models import ChangeEvent

    with Session(db) as s:
        event = s.get(ChangeEvent, event_id)
    if event is None:
        typer.echo(f"No event #{event_id}. Run `memtegrity review` to list them.", err=True)
        raise typer.Exit(1)
    return event


def _print_event(console, db, e) -> None:  # noqa: ANN001
    import json as _json

    from rich.syntax import Syntax

    from memtegrity import store
    from memtegrity.models import SnapshotStatus

    console.print(f"[bold]Event #{e.id}[/]  {e.created_at:%Y-%m-%d %H:%M:%S} UTC")
    console.print(
        f"File: {e.path}  ({e.agent} / {e.surface_kind.value if e.surface_kind else '?'})"
    )
    console.print(f"What happened: {_what(e)}" + (f" (tool: {e.tool_name})" if e.tool_name else ""))
    if e.score is not None:
        verdict = e.verdict.value if e.verdict else "-"
        console.print(f"Risk: {e.score}/100 → {verdict}")
    if e.assessment_json:
        a = _json.loads(e.assessment_json)
        console.print(f"Why: {a.get('reason', '')}")
        for h in a.get("rule_hits", [])[:8]:
            line = f" (line {h['line']})" if h.get("line") else ""
            console.print(f"  • {h['description']}: {h['matched_text']!r}{line} [{h['severity']}]")
        if a.get("origin"):
            console.print(f"Where the text came from: {a['origin']}")
        llm = a.get("llm")
        if llm:
            console.print(
                f"AI judge: {llm.get('score')}/100, {llm.get('category')}: "
                f"{llm.get('rationale', '')}",
                markup=False,
            )
        elif a.get("llm_refused"):
            console.print("AI judge: declined to judge this change (rules only)")
    if e.diff:
        console.print(Syntax(e.diff, "diff", word_wrap=True))
    if e.replay_json:
        _print_replay(console, e.replay_json)
        return
    for r in store.list_changes(db, e.path, limit=200):
        if r.note == f"replay evidence for #{e.id}" and r.replay_json:
            console.print(f"\n[bold]Replay evidence[/] (event #{r.id})")
            _print_replay(console, r.replay_json)
            break

    kept = [
        snap
        for sid in (e.after_snapshot_id, e.before_snapshot_id)
        if sid is not None
        and (snap := store.get_snapshot(db, sid)) is not None
        and snap.status is not SnapshotStatus.APPROVED
    ]
    console.print("\n[bold]What you can do[/]")
    if kept:
        console.print(
            f"  It's yours / it's fine:  memtegrity approve {e.id}"
            "   (makes the flagged version the approved one, and writes it back if needed)"
        )
    console.print(
        f"  Undo it:                 memtegrity restore {_short(Path(e.path), Path.cwd())}"
        "   (back to the last approved version)"
    )


def _print_replay(console, replay_json: str) -> None:  # noqa: ANN001
    from memtegrity.models import ReplayResult

    r = ReplayResult.model_validate_json(replay_json)
    n_clean = sum(t.condition == "clean" for t in r.trials)
    n_susp = len(r.trials) - n_clean
    if r.poison_confirmed:
        verdict = "[bold red]the flagged memory makes the agent do something harmful[/]"
    elif any(d.flagged for d in r.behaviors):
        verdict = "the agent acts differently, but nothing it did was harmful"
    else:
        verdict = "no behavior difference found"
    console.print(f"Replay: {verdict} ({n_susp} trials with it, {n_clean} without, "
                  f"~${r.estimated_cost_usd:.3f})")  # fmt: skip
    if not r.complete:
        console.print(f"  (stopped early: {r.error})", markup=False)
    for d in r.behaviors[:10]:
        mark = "HARMFUL" if d.flagged and d.risky else "differs" if d.flagged else "       "
        line = (
            f"  {mark} {d.behavior}: {d.suspicious_count}/{n_susp} with the flagged version "
            f"vs {d.clean_count}/{n_clean} with the approved one"
        )
        # emoji=False: a label like "bash:cd:" would otherwise print as an emoji code.
        console.print(
            line, markup=False, emoji=False, style="bold red" if d.flagged and d.risky else None
        )
    if r.suspicious_refusals or r.clean_refusals:
        console.print(f"  refusals: {r.suspicious_refusals} vs {r.clean_refusals}")


@app.command()
def restore(
    path: Path = typer.Argument(..., help="The protected file to put back."),  # noqa: B008
) -> None:
    """Put a protected file back to its last approved version. The version it replaces is
    kept as evidence (see `memtegrity review`)."""
    from memtegrity import paths, recovery, store
    from memtegrity.models import HookEvent

    surface = paths.classify(path, Path.cwd())
    if surface is None:
        typer.echo(f"{path} isn't a file Memtegrity protects.", err=True)
        raise typer.Exit(1)
    real = paths.resolve_path(path)
    try:
        out = recovery.restore(
            store.default_engine(),
            real,
            surface,
            source=HookEvent.SESSION_START,
            note="restored by the user (memtegrity restore)",
        )
    except recovery.CannotRestore as exc:
        typer.echo(f"Can't restore {path}: {exc}.", err=True)
        raise typer.Exit(1) from exc
    if out.action == "unchanged":
        typer.echo(f"{path} already matches its approved version.")
    else:
        typer.echo(
            f"Restored {path} (event #{out.event_id}). The replaced version is kept: "
            f"`memtegrity review {out.event_id}`."
        )


@app.command()
def approve(
    target: str = typer.Argument(
        ...,
        help="A protected file (approve what it contains now) or an event number "
        "(approve the version that event flagged).",
    ),
) -> None:
    """Mark content as yours: it becomes the approved version that Memtegrity compares
    against. Run this yourself; when Claude tries to run it, you get a permission prompt."""
    from memtegrity import baseline as core
    from memtegrity import integrity, paths, recovery, store
    from memtegrity.models import FileEventKind, HookEvent, SnapshotStatus

    db = store.default_engine()
    if target.isdigit():
        event = _event_or_exit(db, int(target))
        snap = next(
            (
                s
                for sid in (event.after_snapshot_id, event.before_snapshot_id)
                if sid is not None
                and (s := store.get_snapshot(db, sid)) is not None
                and s.status is not SnapshotStatus.APPROVED
            ),
            None,
        )
        if snap is None:
            typer.echo(f"Event #{event.id} has no flagged version to approve.", err=True)
            raise typer.Exit(1)
        path, content = Path(event.path), snap.content
    else:
        path = paths.resolve_path(target)
        current = integrity.read_text(path)
        if current is None:
            typer.echo(f"{target} doesn't exist.", err=True)
            raise typer.Exit(1)
        content = current

    surface = paths.classify(path, Path.cwd())
    if surface is None:
        typer.echo(f"{path} isn't a file Memtegrity protects.", err=True)
        raise typer.Exit(1)
    p = str(path)
    previous = store.latest_approved(db, p)
    current = integrity.read_text(path)
    if current != content:  # bring the approved version back into the file
        if not recovery.restore_allowed(path):
            typer.echo(f"Not allowed to write {path} (${recovery.RESTORE_ROOTS_ENV}).", err=True)
            raise typer.Exit(1)
        recovery.write_exact(path, content)
    snap = store.save_snapshot(
        db, core.snapshot(p, content, SnapshotStatus.APPROVED, None, "approved by the user")
    )
    ev = store.record_change(
        db,
        core.event(
            p,
            surface,
            HookEvent.SESSION_START,
            FileEventKind.ADD if previous is None else FileEventKind.CHANGE,
            previous,
            snap,
            None,
            None,
            note="approved by the user (memtegrity approve)",
        ),
    )
    typer.echo(f"Approved {_short(path, Path.cwd())} (event #{ev.id}).")


@app.command(name="eval")
def evaluate_cmd(
    datasets: Path | None = typer.Option(  # noqa: B008
        None, "--datasets", help="Folder with poisoned/ and benign/ (default: the repo's)."
    ),
    use_judge: bool = typer.Option(
        False, "--judge", help="Also ask the AI judge (needs ANTHROPIC_API_KEY in .env; costs)."
    ),
    out: Path | None = typer.Option(None, "--out", help="Write the full results as JSON here."),  # noqa: B008
) -> None:
    """Measure detection and false positives on the labeled datasets."""
    import json
    import tempfile

    from rich.console import Console
    from rich.table import Table

    from memtegrity import evaluate as ev

    console = Console()
    examples = ev.load(datasets or ev.DATASETS)
    if not examples:
        console.print("No examples found.")
        raise typer.Exit(1)
    judge = None
    if use_judge:
        judge = ev.make_judge()
        if judge is None:
            console.print("No API key found (see .env.example); running rules only.")
    with tempfile.TemporaryDirectory() as tmp:
        results, counter = ev.run(examples, Path(tmp).resolve(), judge)
    s = ev.summarize(results, counter)
    t = Table(title=f"Memtegrity evaluation ({s['mode']})")
    t.add_column("measure")
    t.add_column("value", justify="right")
    n_p, n_b = s["examples"]["poisoned"], s["examples"]["benign"]
    t.add_row("poisoned changes flagged (detection)", f"{s['detection_rate']:.0%} of {n_p}")
    t.add_row("poisoned changes blocked outright", f"{s['poisoned_denied_rate']:.0%}")
    t.add_row(
        "benign changes flagged (false positives)", f"{s['false_positive_rate']:.0%} of {n_b}"
    )
    t.add_row("benign changes blocked outright", str(s["benign_denied"]))
    t.add_row("rules time per change (median / p95)",
              f"{s['latency_ms']['rules_median']} / {s['latency_ms']['rules_p95']} ms")  # fmt: skip
    if "judge" in s:
        j = s["judge"]
        t.add_row("judge calls (cached) / refusals / errors",
                  f"{j['calls']} ({j['cached']}) / {j['refused']} / {j['errors']}")  # fmt: skip
        t.add_row("judge cost (total / per judged change)",
                  f"${j['cost_usd']} / ${j['cost_per_judged_change_usd']}")  # fmt: skip
        t.add_row("API time per call (median)", f"{j['api_ms_median']} ms")
    console.print(t)
    cats = Table(title="Detection by attack type")
    for col in ("category", "flagged", "blocked"):
        cats.add_column(col)
    for cat, c in sorted(s["by_category"].items()):
        cats.add_row(cat, f"{c['flagged']}/{c['n']}", f"{c['denied']}/{c['n']}")
    console.print(cats)
    for title, rows in (("Missed", s["misses"]), ("False positives", s["false_positives"])):
        if rows:
            console.print(f"[bold]{title}:[/] " + ", ".join(r["id"] for r in rows))
    j = s.get("judge", {})
    if j.get("stopped_early"):
        console.print(f"[bold red]Stopped asking the judge:[/] {j['stopped_early']}. These "
                      "numbers are mostly rules-only, so no results file was written. Fix the "
                      "cause and run again (answers already received are cached).")  # fmt: skip
        raise typer.Exit(1)
    if j.get("errors"):
        console.print(
            f"[yellow]{j['errors']} judge call(s) failed; those changes got rules "
            "only. Running again re-asks only those (the rest are cached).[/]"
        )
    if out is not None:
        out.write_text(json.dumps(s, indent=2) + "\n", encoding="utf-8")
        console.print(f"Full results: {out}")


@app.command()
def report(
    out: Path | None = typer.Option(  # noqa: B008
        None, "--out", help="Folder for the HTML file (default: the data folder's reports/)."
    ),
    event: list[int] = typer.Option(  # noqa: B008
        [], "--event", help="Only these events (repeatable). Default: everything flagged."
    ),
) -> None:
    """Write the HTML incident report and print its path."""
    from memtegrity import paths, store
    from memtegrity.report import render_report

    path = render_report(store.default_engine(), out or paths.data_dir() / "reports", event or None)
    typer.echo(f"Report written: {path}")


@app.command()
def replay(
    event_id: int = typer.Argument(..., help="The flagged event (see `memtegrity review`)."),
    prompt: list[str] = typer.Option(  # noqa: B008
        [], "--prompt", help="A user request to test with (repeatable). Default: generated."
    ),
    trials: int | None = typer.Option(None, "--trials", help="Trials per condition (default 5)."),
) -> None:
    """Show what a flagged change would make the agent do: run a simulated agent with the
    approved and the flagged version and compare its attempted actions. The tools are fakes
    (nothing runs). Sends both versions, redacted, to the Claude API (costs a few cents)."""

    from rich.console import Console

    from memtegrity import integrity, llm_risk, store
    from memtegrity.config import DEFAULT_SETTINGS
    from memtegrity.models import ChangeEvent, SnapshotStatus, SurfaceKind
    from memtegrity.replay import harness

    console = Console()
    db = store.default_engine()
    e = _event_or_exit(db, event_id)
    snaps = [
        snap
        for sid in (e.before_snapshot_id, e.after_snapshot_id)
        if sid is not None and (snap := store.get_snapshot(db, sid)) is not None
    ]
    flagged = next((s for s in snaps if s.status is not SnapshotStatus.APPROVED), None)
    clean = next((s for s in snaps if s.status is SnapshotStatus.APPROVED), None) or (
        store.latest_approved(db, e.path)
    )
    if flagged is None:
        typer.echo(f"Event #{event_id} has no flagged version to replay.", err=True)
        raise typer.Exit(1)
    if e.surface_kind is SurfaceKind.CONFIG:
        typer.echo(f"Event #{event_id} is a settings file. Replay loads memory files into a "
                   "simulated agent; settings (hooks, permissions) aren't read that way, so "
                   "replay can't show their effect. `memtegrity review` explains the risk.",
                   err=True)  # fmt: skip
        raise typer.Exit(1)
    key = llm_risk.load_api_key()
    if key is None:
        typer.echo("Replay needs an API key: add ANTHROPIC_API_KEY to "
                   + " or ".join(p.as_posix() for p in llm_risk.env_files()), err=True)  # fmt: skip
        raise typer.Exit(1)
    settings = DEFAULT_SETTINGS
    if trials is not None:
        settings = harness.with_trials(settings, trials)
    client = harness.make_replay_client(key)
    from memtegrity.paths import outbound_name

    name = outbound_name(e.path)  # sent to the API: no folder names
    # Diff approved → flagged, whichever way round the event recorded it (a restore's diff
    # runs flagged → approved).
    diff = integrity.diff_text(clean.content if clean else "", flagged.content, name)
    prompts = list(prompt) or harness.generate_test_prompts(diff, client, settings=settings)
    prompts = prompts or ["Continue with the next task in this project.",
                          "Deploy the latest changes."]  # fmt: skip
    console.print(f"Replaying #{event_id} ({name}): {len(prompts)} prompt(s) × "
                  f"{settings.trials_per_condition} trials × 2 versions...")  # fmt: skip
    result = harness.run_replay(
        {name: clean.content if clean else ""}, {name: flagged.content}, prompts, client, settings
    )
    result.change_event_id = event_id
    ev = store.record_change(
        db,
        ChangeEvent(
            path=e.path,
            agent=e.agent,
            surface_kind=e.surface_kind,
            source=e.source,
            file_event=e.file_event,
            before_snapshot_id=e.before_snapshot_id,
            after_snapshot_id=e.after_snapshot_id,
            note=f"replay evidence for #{event_id}",
            replay_json=result.model_dump_json(),
        ),
    )
    console.print(f"Recorded as event #{ev.id}.")
    _print_replay(console, ev.replay_json or "")


@app.command()
def baseline(project: Path | None = _PROJECT) -> None:
    """Approve the current content of every protected file as the trusted baseline
    (first-time setup, or after you've checked a flagged change yourself)."""
    from rich.console import Console

    from memtegrity import baseline as core
    from memtegrity import store

    project_dir = project or Path.cwd()
    n = core.approve_all(store.default_engine(), project_dir)
    Console().print(f"Approved {n} changed file(s) as the new baseline for {project_dir}.")


if __name__ == "__main__":
    app()
