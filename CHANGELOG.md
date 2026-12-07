# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- Initial project structure and build system.
- Core scanner engine with check registry and runner.
- Pydantic v2 data models for scan configuration and results.
- CLI interface powered by Typer with `scan`, `list-checks`, and `init` commands.
- HTML and JSON report generation via Jinja2 templates.
- Built-in security checks for chat endpoints.
- YAML-based payload pack system for extensible test payloads.
- Docker support with multi-stage build.
- GitHub Actions CI/CD pipelines for testing and releases.
- Comprehensive documentation and contributing guide.

- MCP server scanning over stdio, Streamable HTTP and SSE with the official SDK.
- The four `mcp_*` checks now run, and scan parameter descriptions, prompts, resources and
  server instructions as well as tool descriptions.
- `agentscan mcp pin` and an `agentscan.lock` lockfile for detecting rug pulls between scans.
- `mcp_tool_shadowing` check and `agentscan mcp shadow`: duplicate names, lookalike names and
  cross-server references between MCP servers used together.
- `agentscan mcp audit` for offline checks of Claude, Cursor, VS Code and Windsurf MCP configs.
- A runnable vulnerable MCP lab server, with integration tests against it.
- `scan --target` is optional when the config has one target.

### Changed

- Policy rules use `fail_on` instead of `max_severity`, and replace the global threshold.
- `scan` writes the reports listed under `reporting` in the config, if that section exists.
- Progress and messages go to stderr.

### Fixed

- Every injection payload now gets its own canary, and quoting the attack is not a match.
- Checks whose requests fail are errors instead of passes.
- `custom_http` targets receive valid JSON for any message.
- HTML reports escape the target's responses.
- `mcp_rug_pull` no longer reconnects the connection the other checks are using.
- The `mcp` dependency is pinned below 2.0, whose renamed API broke type checking in CI.
- `--baseline`, `--verbose`, `payloads.custom_dirs` and `payloads.exclude` now work.
