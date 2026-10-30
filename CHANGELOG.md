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
- Built-in security checks for prompt injection, tool poisoning, and MCP rug-pull attacks.
- YAML-based payload pack system for extensible test payloads.
- Docker support with multi-stage build.
- GitHub Actions CI/CD pipelines for testing and releases.
- Comprehensive documentation and contributing guide.
