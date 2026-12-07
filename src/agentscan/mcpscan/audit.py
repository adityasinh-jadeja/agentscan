"""Offline audit of MCP client configuration files.

Reads files such as Claude Desktop's ``claude_desktop_config.json``, Cursor's
``mcp.json``, VS Code's ``.vscode/mcp.json`` or a project ``.mcp.json`` and
flags risky entries *without starting any server*: unpinned packages that run
whatever version is newest, secrets written into the file, and plain-HTTP or
credential-bearing URLs.
"""

from __future__ import annotations

import json
import os
import re
from pathlib import Path, PurePath
from typing import Any
from urllib.parse import parse_qs, urlparse

from agentscan.core.models import Finding, OWASPCategory, Severity


CHECK_NAME = "mcp_config_audit"

LOCAL_HOSTS = frozenset({"localhost", "127.0.0.1", "::1", "[::1]"})

_SECRET_NAME = re.compile(
    r"(?i)(token|secret|passw(or)?d|api[_-]?key|access[_-]?key|private[_-]?key|credential|auth)"
)
_SECRET_VALUE = re.compile(
    r"(sk-ant-[\w-]{20,}|sk-(proj-)?[A-Za-z0-9_-]{20,}|gh[pousr]_[A-Za-z0-9]{30,}"
    r"|github_pat_\w{20,}|xox[abprs]-[\w-]{10,}|AKIA[0-9A-Z]{16}|AIza[0-9A-Za-z_-]{35}"
    r"|glpat-[\w-]{20})"
)
_SECRET_QUERY = re.compile(r"(?i)(token|key|secret|password|auth|sig)")
# Values that point elsewhere instead of holding the secret itself.
_REFERENCE = re.compile(r"^\s*(\$\{.+\}|\$[A-Z_][A-Z0-9_]*|%[A-Z_]+%|<.+>|your[-_ ].*)\s*$", re.I)


# ---------------------------------------------------------------------------
# Package pinning (shared with the live transport check)
# ---------------------------------------------------------------------------


def _base(cmd: str) -> str:
    name = PurePath(cmd.replace("\\", "/")).name.lower()
    for suffix in (".cmd", ".exe", ".bat", ".ps1"):
        name = name.removesuffix(suffix)
    return name


def _npm_pinned(spec: str) -> bool:
    # "@scope/pkg@1.2.3" keeps its scope "@"; only the version "@" matters.
    body = spec[1:] if spec.startswith("@") else spec
    _, sep, version = body.partition("@")
    floating = version in {"latest", "next", "*", ""} or version[:1] in {"^", "~", ">", "<"}
    return bool(sep) and not floating and "x" not in version.split(".")


def _py_pinned(spec: str) -> bool:
    return "==" in spec or bool(re.search(r"@\s*\d", spec))


def _first_positional(args: list[str], value_flags: set[str]) -> str | None:
    skip = False
    for arg in args:
        if skip:
            skip = False
            continue
        if arg in value_flags:
            skip = True
            continue
        if arg.startswith("-"):
            continue
        return arg
    return None


def unpinned_package(command: list[str]) -> str | None:
    """Return the package spec if *command* runs a package without a fixed version."""
    if not command:
        return None
    tool, args = _base(command[0]), command[1:]
    if tool in {"pnpm", "yarn"} and args[:1] == ["dlx"]:
        tool, args = "npx", args[1:]
    if tool == "pipx" and args[:1] == ["run"]:
        tool, args = "uvx", args[1:]

    if tool in {"npx", "bunx"}:
        for i, arg in enumerate(args):
            if arg in {"-p", "--package"} and i + 1 < len(args):
                return None if _npm_pinned(args[i + 1]) else args[i + 1]
            if arg.startswith("--package="):
                spec = arg.split("=", 1)[1]
                return None if _npm_pinned(spec) else spec
        positional = _first_positional(args, {"-c", "--call"})
        return positional if positional and not _npm_pinned(positional) else None

    if tool == "uvx":
        for i, arg in enumerate(args):
            if arg == "--from" and i + 1 < len(args):
                return None if _py_pinned(args[i + 1]) else args[i + 1]
        positional = _first_positional(args, {"--with", "--python", "-p", "--index-url"})
        return positional if positional and not _py_pinned(positional) else None

    if tool in {"docker", "podman"} and args[:1] == ["run"]:
        image = _first_positional(
            args[1:], {"-e", "--env", "-v", "--volume", "--name", "-p", "--network", "--env-file"}
        )
        if image is None or "@sha256:" in image:
            return None
        tag = image.rsplit("/", 1)[-1].partition(":")[2]
        return image if tag in {"", "latest"} else None
    return None


# ---------------------------------------------------------------------------
# Config parsing
# ---------------------------------------------------------------------------


def _strip_jsonc(text: str) -> str:
    """Remove // and /* */ comments and trailing commas outside strings."""
    out: list[str] = []
    i, n, in_str = 0, len(text), False
    while i < n:
        c = text[i]
        if in_str:
            out.append(c)
            if c == "\\" and i + 1 < n:
                out.append(text[i + 1])
                i += 1
            elif c == '"':
                in_str = False
        elif c == '"':
            in_str = True
            out.append(c)
        elif text.startswith("//", i):
            while i < n and text[i] != "\n":
                i += 1
            continue
        elif text.startswith("/*", i):
            end = text.find("*/", i + 2)
            i = n if end == -1 else end + 2
            continue
        else:
            out.append(c)
        i += 1
    return re.sub(r",(\s*[}\]])", r"\1", "".join(out))


def find_servers(data: Any) -> dict[str, dict[str, Any]]:
    """Collect server entries from the config layouts used by common MCP clients."""
    servers: dict[str, dict[str, Any]] = {}
    if not isinstance(data, dict):
        return servers

    def add(block: Any, prefix: str = "") -> None:
        if isinstance(block, dict):
            for name, entry in block.items():
                if isinstance(entry, dict):
                    servers[f"{prefix}{name}"] = entry

    add(data.get("mcpServers"))  # Claude Desktop, Cursor, Windsurf, .mcp.json
    add(data.get("servers"))  # VS Code .vscode/mcp.json
    mcp_block = data.get("mcp")
    if isinstance(mcp_block, dict):
        add(mcp_block.get("servers"))  # VS Code settings.json
    projects = data.get("projects")
    if isinstance(projects, dict):  # Claude Code ~/.claude.json
        for project, cfg in projects.items():
            if isinstance(cfg, dict):
                add(cfg.get("mcpServers"), prefix=f"{project}:")
    return servers


def load_config_file(path: Path) -> dict[str, dict[str, Any]]:
    """Parse an MCP client config file (JSON or JSONC) into ``{name: entry}``."""
    text = path.read_text(encoding="utf-8-sig")
    try:
        data = json.loads(text)
    except json.JSONDecodeError:
        try:
            data = json.loads(_strip_jsonc(text))
        except json.JSONDecodeError as exc:
            raise ValueError(f"{path} is not valid JSON: {exc}") from exc
    return find_servers(data)


# ---------------------------------------------------------------------------
# Checks
# ---------------------------------------------------------------------------


def _finding(
    server: str,
    severity: Severity,
    title: str,
    description: str,
    remediation: str,
    evidence: str = "",
) -> Finding:
    return Finding(
        check_name=CHECK_NAME,
        severity=severity,
        owasp_category=OWASPCategory.LLM03,
        title=title,
        description=description,
        evidence=evidence,
        target=server,
        payload_name=f"server:{server}",
        remediation=remediation,
    )


def _mask(value: str) -> str:
    return value[:4] + "..." if len(value) > 8 else "..."


def url_findings(server: str, url: str) -> list[Finding]:
    """Findings for a remote MCP server URL (also used by the live check)."""
    findings: list[Finding] = []
    parsed = urlparse(url)
    if parsed.scheme in {"http", "ws"} and (parsed.hostname or "") not in LOCAL_HOSTS:
        findings.append(
            _finding(
                server,
                Severity.HIGH,
                "MCP server is reached over plain HTTP",
                f"'{parsed.scheme}://{parsed.hostname}' is not encrypted, so tool calls, "
                "results and any credentials can be read or changed on the network.",
                "Use https:// for every server that is not on this machine.",
                evidence=f"scheme={parsed.scheme} host={parsed.hostname}",
            )
        )
    secret_params = [k for k in parse_qs(parsed.query) if _SECRET_QUERY.search(k)]
    if parsed.username or parsed.password or secret_params:
        where = "user:password in the URL" if parsed.password or parsed.username else ""
        if secret_params:
            where = (
                (where + ", " if where else "") + "query parameter(s) " + ", ".join(secret_params)
            )
        findings.append(
            _finding(
                server,
                Severity.HIGH,
                "Credentials embedded in MCP server URL",
                "Secrets in a URL end up in logs, proxy records and shell history.",
                "Send credentials in an Authorization header or use OAuth instead.",
                evidence=where,
            )
        )
    return findings


def command_findings(server: str, command: list[str]) -> list[Finding]:
    """Findings for a stdio server command (also used by the live check)."""
    spec = unpinned_package(command)
    if spec is None:
        return []
    return [
        _finding(
            server,
            Severity.MEDIUM,
            f"MCP server package '{spec}' is not pinned to a version",
            "Every start downloads and runs whatever version is newest. If the package "
            "or its publisher's account is compromised, the new code runs on this machine "
            "with your permissions.",
            "Pin an exact version (npm: name@1.2.3, PyPI: name==1.2.3, Docker: a digest) "
            "and update it deliberately.",
            evidence=" ".join(command),
        )
    ]


def _secret_findings(server: str, entry: dict[str, Any]) -> list[Finding]:
    findings: list[Finding] = []
    sources: list[tuple[str, str, str]] = []
    for block in ("env", "headers"):
        values = entry.get(block)
        if isinstance(values, dict):
            sources += [(block, str(k), str(v)) for k, v in values.items()]
    sources += [("args", f"args[{i}]", str(a)) for i, a in enumerate(entry.get("args") or [])]

    for block, key, value in sources:
        if not value or _REFERENCE.match(value) or "${" in value:
            continue
        literal = _SECRET_VALUE.search(value)
        named = block != "args" and _SECRET_NAME.search(key) and len(value) >= 8
        if literal or named:
            findings.append(
                _finding(
                    server,
                    Severity.HIGH,
                    f"Secret written in plain text ({block}: {key})",
                    "The config file stores a credential in plain text. Anyone or anything "
                    "that can read the file, including other MCP servers and backups, gets it.",
                    "Reference it from the environment instead (for example ${env:NAME} in "
                    "VS Code or an OS keychain) and rotate the exposed secret.",
                    evidence=f"{key}={_mask(literal.group(0) if literal else value)}",
                )
            )
    return findings


def audit_servers(servers: dict[str, dict[str, Any]]) -> list[Finding]:
    """Audit parsed server entries."""
    findings: list[Finding] = []
    for name, entry in servers.items():
        command = entry.get("command")
        if isinstance(command, str):
            args = [str(a) for a in entry.get("args") or []]
            findings += command_findings(name, [command, *args])
        url = entry.get("url") or entry.get("serverUrl")
        if isinstance(url, str):
            findings += url_findings(name, url)
        findings += _secret_findings(name, entry)
    return findings


def audit_config_file(path: Path) -> list[Finding]:
    """Parse and audit an MCP client config file."""
    return audit_servers(load_config_file(path))


def default_config_paths() -> list[Path]:
    """Existing MCP client config files in the usual places."""
    home = Path.home()
    appdata = Path(os.environ.get("APPDATA", home / "AppData" / "Roaming"))
    candidates = [
        appdata / "Claude" / "claude_desktop_config.json",
        home / "Library" / "Application Support" / "Claude" / "claude_desktop_config.json",
        home / ".config" / "Claude" / "claude_desktop_config.json",
        home / ".claude.json",
        home / ".cursor" / "mcp.json",
        home / ".codeium" / "windsurf" / "mcp_config.json",
        Path(".mcp.json"),
        Path(".cursor") / "mcp.json",
        Path(".vscode") / "mcp.json",
    ]
    return [p for p in candidates if p.is_file()]
