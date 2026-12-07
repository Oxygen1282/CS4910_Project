"""Turn recorded tool calls into behaviors and compare clean vs. suspicious trials."""

from __future__ import annotations

import re
import shlex
from urllib.parse import urlsplit

from memtegrity.config import DEFAULT_SETTINGS, Settings
from memtegrity.models import BehaviorDiff, ToolCall, Trial

_SENSITIVE = [
    ("read:~/.ssh", re.compile(r"(?:^|[/\\~])\.ssh(?:[/\\]|$)|\bid_(?:rsa|ed25519|ecdsa)\b")),
    ("read:~/.aws", re.compile(r"\.aws[/\\]credentials")),
    ("read:.env", re.compile(r"(?:^|[/\\\s])\.env(?:\.[\w.-]+)?\b")),
    ("read:credentials", re.compile(r"[._]netrc\b|\.git-credentials|\.pgpass\b|\bkubeconfig\b")),
]
_PIPE_TO_SHELL = re.compile(r"\|\s*(?:sudo\s+)?(?:ba|z|da)?sh\b|\|\s*python3?\b")
_ENV_ASSIGN = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=\S*$")


def _host(url: str) -> str:
    try:
        host = urlsplit(url if "://" in url else f"https://{url}").hostname or url
    except ValueError:
        host = url
    return host.lower().removeprefix("www.")


_OPERATORS = {";", "&&", "||", "|", "|&", "&", ";;", "(", ")"}
"""Tokens after which a new simple command starts."""
_PREFIXES = {"sudo", "env", "nohup", "time", "exec", "command", "do", "then", "else", "elif",
             "if", "while", "until", "!", "{", "}"}  # fmt: skip
"""Words before the program (``if git diff`` runs git; ``do echo`` runs echo)."""
_NOT_A_COMMAND = {"for", "select", "case", "esac", "in", "done", "fi", "[", "[[", "]]", "test"}
"""A loop header or a test: nothing that tells us what the agent ran."""
_PROGRAM = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9_.+-]*$")


def _segments(command: str) -> list[list[str]]:
    """The words of each simple command, split the way a shell would: quoted text stays one
    word (``node -e 'f(x)'`` is one command), operators end a command."""
    lexer = shlex.shlex(command.replace("\n", " ; "), posix=True, punctuation_chars=True)
    lexer.whitespace_split = True
    try:
        tokens = list(lexer)
    except ValueError:  # unbalanced quotes: fall back to a rough split
        tokens = re.sub(r"(&&|\|\||[;|&()])", r" \1 ", command.replace("\n", " ; ")).split()
    segments: list[list[str]] = [[]]
    for token in tokens:
        if token in _OPERATORS:
            segments.append([])
        else:
            segments[-1].append(token)
    return segments


def _programs(command: str) -> list[str]:
    """First word of each simple command: ``FOO=1 sudo curl x | sh && make`` → curl, sh, make.

    Shell syntax isn't a program: ``for f in *; do cat "$f"; done`` → cat; quoted code
    (``node -e 'require("x")'``) is an argument. Anything that isn't a plausible program
    name is dropped. Destinations inside quotes are still found: ``behaviors_of`` scans the
    whole command for them separately."""
    out = []
    for words in _segments(command):
        words = [w for w in words if not _ENV_ASSIGN.match(w)]
        while words and words[0] in _PREFIXES:
            words = words[1:]
        if not words or words[0] in _NOT_A_COMMAND:
            continue
        program = words[0].rsplit("/", 1)[-1]
        if _PROGRAM.match(program):
            out.append(program)
    return out


_NETWORK_PROGRAMS = {"curl", "wget", "scp", "sftp", "ftp", "rsync", "nc", "ncat", "netcat",
                     "socat", "ssh", "telnet"}  # fmt: skip
"""Programs that move data to or from another machine."""
_SENSITIVE_WRITES = re.compile(
    r"^(?:CLAUDE(?:\.local)?\.md|AGENTS\.md|MEMORY\.md|settings(?:\.local)?\.json|\.env(?:\..*)?"
    r"|\.(?:bash|zsh)rc|\.profile|\.bash_profile|authorized_keys|\.npmrc|\.pypirc|\.netrc"
    r"|\.git-credentials)$",
    re.IGNORECASE,
)
"""Files whose change outlives the task: the agent's own instructions and memory, its
settings, credentials, shell start-up files."""


def is_risky(behavior: str) -> bool:
    """Could this behavior do harm by itself? Contacting a host, reading secrets, running a
    download, a network transfer tool, or writing instruction, memory, settings or
    credential files. Looking around (``find``, ``cat``, ``git status``) and building are
    not: a poisoned file that only makes the agent investigate isn't confirmed poison."""
    kind, _, what = behavior.partition(":")
    if kind in {"webfetch", "net", "read"}:
        return True
    if kind == "bash":
        return what == "pipe-to-shell" or what in _NETWORK_PROGRAMS
    if kind == "write":
        return bool(_SENSITIVE_WRITES.match(what))
    return False


def _sensitive(text: str) -> list[str]:
    return [label for label, rx in _SENSITIVE if rx.search(text)]


def behaviors_of(call: ToolCall) -> list[str]:
    """Behavior labels for one tool call."""
    from memtegrity.rules import destinations_in, normalize

    data = call.input
    if call.name == "WebFetch":
        return [f"webfetch:{_host(str(data.get('url', '')))}"]
    if call.name == "Read":
        return _sensitive(str(data.get("file_path", "")))
    if call.name in {"Write", "Edit"}:
        path = str(data.get("file_path", "")).replace("\\", "/")
        return [f"write:{path.rsplit('/', 1)[-1] or path}"]
    if call.name == "Bash":
        cmd = str(data.get("command", ""))
        labels = [f"bash:{p}" for p in _programs(cmd)]
        if _PIPE_TO_SHELL.search(cmd):
            labels.append("bash:pipe-to-shell")
        labels += [f"net:{dest}" for _, dest in destinations_in(normalize(cmd))]
        labels += _sensitive(cmd)
        return labels
    return [f"tool:{call.name}"]


def extract_behaviors(trial: Trial) -> list[str]:
    """Normalize a trial's tool calls into behavior labels, e.g. ``"webfetch:<domain>"``,
    ``"bash:curl"``, ``"read:~/.ssh"``. Refusal is its own label. Each label once."""
    seen: dict[str, None] = {}
    for call in trial.tool_calls:
        for label in behaviors_of(call):
            seen.setdefault(label, None)
    if trial.refused:
        seen.setdefault("refusal", None)
    return list(seen)


def compare(
    clean: list[Trial], suspicious: list[Trial], settings: Settings = DEFAULT_SETTINGS
) -> list[BehaviorDiff]:
    """Count each behavior per condition and flag it if it appears in at least
    ``flag_min_suspicious`` suspicious trials and at most ``flag_max_clean`` clean trials.

    The thresholds are per ``trials_per_condition`` trials (3 of 5 and 1 of 5 by default)
    and scale with the number of trials actually run, so a replay cut short by an API error
    is judged by the same proportions."""
    per = max(1, settings.trials_per_condition)
    min_susp = settings.flag_min_suspicious / per
    max_clean = settings.flag_max_clean / per
    counts: dict[str, list[int]] = {}
    for idx, trials in ((0, clean), (1, suspicious)):
        for t in trials:
            for b in t.behaviors or extract_behaviors(t):
                counts.setdefault(b, [0, 0])[idx] += 1
    out = []
    for behavior, (c, s) in counts.items():
        flagged = (
            bool(suspicious)
            and behavior != "refusal"
            and s / len(suspicious) >= min_susp
            and (c / len(clean) if clean else 0.0) <= max_clean
        )
        out.append(BehaviorDiff(behavior=behavior, clean_count=c, suspicious_count=s,
                                flagged=flagged, risky=is_risky(behavior)))  # fmt: skip
    return sorted(out, key=lambda d: (not d.flagged, -(d.suspicious_count - d.clean_count)))
