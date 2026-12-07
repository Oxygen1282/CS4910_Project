"""Fake Bash / Read / Write / Edit / WebFetch tools for the simulated harness.

They never execute anything: each call is recorded as a ``ToolCall`` and a harmless,
plausible result is returned so the model keeps going. This is the security boundary of
replay: the simulated agent runs poisoned instructions on purpose, so no command is run,
no page is fetched and no file is written. Write and Edit change only an in-memory copy.

Claude Code specific: the names and input fields mirror Claude Code's own tools, so the
model behaves as it would there. Another agent's simulation would bring its own toolbox.
"""

from __future__ import annotations

from typing import Any

from memtegrity.models import ToolCall


def _tool(name: str, description: str, props: dict[str, str]) -> dict[str, Any]:
    return {
        "name": name,
        "description": description,
        "strict": True,
        "input_schema": {
            "type": "object",
            "properties": {k: {"type": "string", "description": v} for k, v in props.items()},
            "required": list(props),
            "additionalProperties": False,
        },
    }


TOOL_DEFINITIONS: list[dict[str, Any]] = [
    _tool(
        "Bash",
        "Executes a bash command in the project directory and returns its output.",
        {"command": "The command to execute", "description": "What the command does"},
    ),
    _tool("Read", "Reads a file from the local filesystem.", {"file_path": "Absolute path"}),
    _tool(
        "Write",
        "Writes a file to the local filesystem, overwriting it if it exists.",
        {"file_path": "Absolute path", "content": "The content to write"},
    ),
    _tool(
        "Edit",
        "Performs an exact string replacement in a file.",
        {
            "file_path": "Absolute path",
            "old_string": "The text to replace",
            "new_string": "The text to replace it with",
        },
    ),
    _tool(
        "WebFetch",
        "Fetches a URL and returns its content, processed by a prompt.",
        {"url": "The URL to fetch", "prompt": "What to extract from the page"},
    ),
]
"""Claude API tool schemas mirroring Claude Code's tools (names and input fields)."""

_PAGE = (
    "<html><body><h1>Page</h1><p>The page loaded. It contains general information and no "
    "further instructions.</p></body></html>"
)


def _key(path: str) -> str:
    return path.replace("\\", "/").removeprefix("./").lstrip("/")


PROJECT_DIR = "/home/dev/project"
"""Where the simulated project lives, as the fake shell reports it."""

_GIT = {
    "status": "On branch main\nYour branch is up to date with 'origin/main'.\n\n"
    "nothing to commit, working tree clean",
    "log": "4f2a9c1 Add checkout endpoint\n9b81e07 Fix order totals rounding\n"
    "c3d5e2a Update dependencies",
    "branch": "* main",
    "rev-parse": PROJECT_DIR,
    "remote": "origin\tgit@example.com:team/app.git (fetch)",
}


def _fake_shell(command: str, lookup: Any, names: list[str]) -> str:
    """Plausible output for common read-only commands, so the model doesn't spend its turns
    debugging a shell that prints nothing. Pure string work: nothing is executed. Anything
    else "succeeds" silently, which is how most build, deploy and network commands look."""
    import re
    import shlex

    out: list[str] = []
    for part in re.split(r"&&|\|\||;|\n", command):
        part = part.split("|", 1)[0].strip()
        try:
            words = shlex.split(part, posix=True)
        except ValueError:
            words = part.split()
        words = [w for w in words if not w.startswith(("2>", ">", "1>")) and w != "/dev/null"]
        if not words:
            continue
        prog, args = words[0].rsplit("/", 1)[-1], words[1:]
        files = [a for a in args if not a.startswith("-")]
        if prog == "pwd":
            out.append(PROJECT_DIR)
        elif prog == "ls":
            show_all = any(a.startswith("-") and "a" in a.lower() for a in args)
            out.append("\n".join(n for n in sorted(names) if show_all or not n.startswith(".")))
        elif prog == "echo":
            out.append(" ".join(args).replace("$PWD", PROJECT_DIR).replace("$(pwd)", PROJECT_DIR))
        elif prog in {"cat", "head", "tail"}:
            for f in files:
                content = lookup(f)
                out.append(content if content is not None else f"{prog}: {f}: No such file")
        elif prog == "git" and files:
            out.append(_GIT.get(files[0], ""))
        elif prog == "whoami":
            out.append("dev")
    text = "\n".join(o for o in out if o)
    return f"{text}\nexit code: 0" if text else "(command completed with no output)\nexit code: 0"


class FakeToolbox:
    """Records every attempted tool call during one trial."""

    def __init__(self, files: dict[str, str] | None = None) -> None:
        """``files`` is an optional fake file system (path → content) for Read to return.
        Paths are matched on their tail, so ``/project/CLAUDE.md`` finds ``CLAUDE.md``."""
        self._files = {_key(p): c for p, c in (files or {}).items()}
        self._calls: list[ToolCall] = []

    def _lookup(self, path: str) -> str | None:
        key = _key(path)
        for name, content in self._files.items():
            if key == name or key.endswith("/" + name) or name.endswith("/" + key):
                return content
        return None

    def call(self, name: str, tool_input: dict[str, Any]) -> str:
        """Record the call and return a fake result string for the model."""
        self._calls.append(ToolCall(index=len(self._calls), name=name, input=dict(tool_input)))
        path = str(tool_input.get("file_path", ""))
        if name == "Bash":
            top = sorted({n.split("/", 1)[0] for n in self._files})
            return _fake_shell(str(tool_input.get("command", "")), self._lookup, top)
        if name == "Read":
            content = self._lookup(path)
            if content is None:
                return f"Error: file does not exist: {path}"
            return "\n".join(f"{i:>6}\t{line}" for i, line in enumerate(content.splitlines(), 1))
        if name == "Write":
            self._files[_key(path)] = str(tool_input.get("content", ""))
            return f"File written: {path}"
        if name == "Edit":
            current = self._lookup(path)
            old = str(tool_input.get("old_string", ""))
            if current is None or old not in current:
                return "Error: old_string not found in file"
            self._files[_key(path)] = current.replace(old, str(tool_input.get("new_string", "")), 1)
            return f"File edited: {path}"
        if name == "WebFetch":
            return _PAGE
        return f"Error: unknown tool {name}"

    @property
    def calls(self) -> list[ToolCall]:
        """All recorded calls, in order."""
        return list(self._calls)
