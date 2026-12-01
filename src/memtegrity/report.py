"""HTML incident report (Jinja2), built from stored change events and replay results.

One self-contained HTML file (no scripts, no external requests: safe to open, attach or
print). Everything shown from a memory file is attacker-controlled text, so:

* autoescaping is on for every value, and
* invisible characters are made visible (``⟦U+200B⟧``), so a reader sees that hidden text
  was there instead of seeing nothing.

Contents: a summary, the audit log's integrity and chain head (write the head down
somewhere else to anchor the log, see docs/THREATS.md), then one section per flagged event:
what happened, the score and reasons, the AI judge's view, the diff, and replay evidence.
"""

from __future__ import annotations

import json
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from sqlalchemy.engine import Engine

TEMPLATE_NAME = "report.html"
"""Template file in ``memtegrity/templates/``."""

_ATTENTION_NOTES = ("blocked", "restored", "flagged", "ask shown")


def needs_attention(e: Any) -> bool:
    """An event worth reporting: blocked, flagged, restored, or asked about."""
    note = e.note or ""
    if note.startswith(("approved", "replay evidence", "accepted", "deleted")):
        return False
    return note.startswith(_ATTENTION_NOTES) or (e.verdict is not None and e.verdict != "allow")


def visible(text: str) -> str:
    """``text`` with invisible characters shown as ``⟦U+XXXX⟧`` (escaping happens later)."""
    from memtegrity.rules import _INVISIBLE_RX, _VS_RX

    def mark(m: Any) -> str:
        return "".join(f"⟦U+{ord(c):04X}⟧" for c in m.group(0))

    return _VS_RX.sub(mark, _INVISIBLE_RX.sub(mark, text))


def _diff_lines(diff: str) -> list[dict[str, str]]:
    out = []
    for line in visible(diff).splitlines():
        if line.startswith(("--- ", "+++ ")):  # long absolute paths: the name is enough
            line = line[:4] + Path(line[4:].strip()).name
        kind = (
            "meta"
            if line.startswith(("+++", "---", "@@"))
            else "add"
            if line.startswith("+")
            else "del"
            if line.startswith("-")
            else "ctx"
        )
        out.append({"kind": kind, "text": line})
    return out


def _event_view(e: Any, replay: Any, project: Path | None) -> dict[str, Any]:
    from memtegrity.cli import _short, _what
    from memtegrity.models import ReplayResult

    a = json.loads(e.assessment_json) if e.assessment_json else {}
    view: dict[str, Any] = {
        "id": e.id,
        "time": f"{e.created_at:%Y-%m-%d %H:%M:%S} UTC",
        "path": _short(Path(e.path), project or Path.cwd()),
        "agent": e.agent,
        "kind": e.surface_kind.value if e.surface_kind else "?",
        "what": _what(e),
        "tool": e.tool_name,
        "score": e.score,
        "verdict": e.verdict.value if e.verdict else None,
        "reason": visible(a.get("reason", "")),
        "origin": a.get("origin"),
        "hits": [
            {
                "description": h.get("description", ""),
                "text": visible(h.get("matched_text", "")),
                "line": h.get("line"),
                "severity": h.get("severity"),
            }
            for h in a.get("rule_hits", [])[:12]
        ],  # fmt: skip
        "llm": a.get("llm"),
        "llm_refused": a.get("llm_refused", False),
        "diff": _diff_lines(e.diff or ""),
        "replay": None,
    }
    if view["llm"]:
        view["llm"] = {**view["llm"], "rationale": visible(view["llm"].get("rationale", ""))}
    if replay is not None and replay.replay_json:
        r = ReplayResult.model_validate_json(replay.replay_json)
        n_clean = sum(t.condition == "clean" for t in r.trials)
        view["replay"] = {
            "event_id": replay.id,
            "confirmed": r.poison_confirmed,
            "n_clean": n_clean,
            "n_suspicious": len(r.trials) - n_clean,
            "behaviors": [d.model_dump() for d in r.behaviors[:15]],
            "prompts": r.prompts,
            "refusals": (r.suspicious_refusals, r.clean_refusals),
            "cost": r.estimated_cost_usd,
            "complete": r.complete,
            "error": r.error,
        }
    return view


def build_context(
    engine: Engine, event_ids: list[int] | None = None, project: Path | None = None
) -> dict[str, Any]:
    """Everything the template shows, as plain data (tested without rendering)."""
    from memtegrity import store

    events = list(reversed(store.list_changes(engine, limit=100_000)))
    replays = {
        int(e.note.rsplit("#", 1)[-1]): e
        for e in events
        if (e.note or "").startswith("replay evidence for #") and e.replay_json
    }
    chosen = (
        [e for e in events if e.id in set(event_ids)]
        if event_ids
        else [e for e in events if needs_attention(e)]
    )
    issues = store.verify_chain(engine)
    counts: dict[str, int] = {}
    for e in chosen:
        note = e.note or ""
        action = ("restored" if note.startswith("restored") else
                  "blocked" if note == "blocked" else
                  "asked" if note.startswith("ask") else "flagged")  # fmt: skip
        counts[action] = counts.get(action, 0) + 1
    return {
        "generated_at": f"{datetime.now(UTC):%Y-%m-%d %H:%M:%S} UTC",
        "events": [_event_view(e, replays.get(e.id or -1), project) for e in reversed(chosen)],
        "total_events": len(events),
        "counts": counts,
        "files": sorted({Path(e.path).name for e in chosen}),
        "chain_ok": not issues,
        "chain_issues": [f"{i.table} #{i.row_id}: {i.problem}" for i in issues],
        "chain_head": store.chain_head(engine),
    }


def render_report(engine: Engine, out_dir: Path, event_ids: list[int] | None = None) -> Path:
    """Render ``templates/report.html`` for the given change events (default: all
    flagged ones) and return the path of the written HTML file."""
    from jinja2 import Environment, PackageLoader, select_autoescape

    env = Environment(
        loader=PackageLoader("memtegrity", "templates"),
        autoescape=select_autoescape(default=True, default_for_string=True),
    )
    html = env.get_template(TEMPLATE_NAME).render(**build_context(engine, event_ids))
    out_dir.mkdir(parents=True, exist_ok=True)
    out = out_dir / f"memtegrity-report-{datetime.now(UTC):%Y%m%d-%H%M%S}.html"
    out.write_text(html, encoding="utf-8")
    return out
