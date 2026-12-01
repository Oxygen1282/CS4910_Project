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
            return "(command completed with no output)\nexit code: 0"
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
