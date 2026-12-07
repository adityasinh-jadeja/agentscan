# Contributing to AgentScan

Thank you for your interest in contributing to AgentScan! This guide will help
you get set up and familiar with our development workflow.

## Table of Contents

- [Development Setup](#development-setup)
- [Code Style](#code-style)
- [Running Tests](#running-tests)
- [Adding a New Check](#adding-a-new-check)
- [Adding Payload Packs](#adding-payload-packs)
- [Pull Request Process](#pull-request-process)
- [Issue Reporting](#issue-reporting)

---

## Development Setup

1. **Clone the repository:**

   ```bash
   git clone https://github.com/adityasinh-jadeja/agentscan.git
   cd agentscan
   ```

2. **Create and activate a virtual environment:**

   ```bash
   python -m venv .venv
   source .venv/bin/activate   # Linux / macOS
   .venv\Scripts\activate      # Windows
   ```

3. **Install in editable mode with dev dependencies:**

   ```bash
   make install
   # or: pip install -e ".[dev]"
   ```

4. **Install pre-commit hooks:**

   ```bash
   pre-commit install
   ```

You're all set! The `agentscan` CLI is now available in your shell.

## Code Style

We enforce consistent code style through automated tooling:

| Tool   | Purpose                     | Config location  |
|--------|-----------------------------|------------------|
| **Ruff**  | Linting & import sorting  | `pyproject.toml` |
| **Ruff**  | Code formatting            | `pyproject.toml` |
| **Mypy**  | Static type checking       | `pyproject.toml` |

### Key conventions

- **All Python files** must start with a module docstring and
  `from __future__ import annotations`.
- Use **type hints** on all function signatures and variables where helpful.
- Use **`enum.StrEnum`** (Python 3.11+) instead of string literals for fixed
  value sets.
- Use **Pydantic v2** syntax (`model_config`, `field_validator`, etc.).
- Follow the [Google Python Style Guide](https://google.github.io/styleguide/pyguide.html)
  for docstrings.

### Running linters manually

```bash
make lint      # check without modifying files
make format    # auto-fix and reformat
```

## Running Tests

```bash
# Run the full test suite with coverage
make test

# Run a specific test file
pytest tests/test_models.py

# Run tests matching a keyword
pytest -k "test_prompt_injection"

# Skip slow / integration tests
pytest -m "not slow and not integration"
```

We aim for **≥ 80% code coverage**. Please add tests for any new functionality.

## Adding a New Check

Security checks live under `src/agentscan/checks/`. To create a new check:

1. Create a new module in `src/agentscan/checks/` (e.g., `my_check.py`).
2. Subclass `BaseCheck` and implement the required interface.
3. Register the check via the `@register_check` decorator.
4. Add tests in `tests/` covering pass, fail, and edge cases.
5. Document the check in `docs/checks/`.

See existing checks like `prompt_injection.py` for a working example.

## Adding Payload Packs

Payload packs are YAML files under `src/agentscan/payloads/`. Each pack
contains test payloads grouped by attack category.

To add a new pack:

1. Create a YAML file following the schema defined in the payload models.
2. Place it in the appropriate subdirectory under `payloads/`.
3. Ensure each payload has a clear description and expected behavior annotation.
4. Add tests verifying the payloads load and validate correctly.

See existing packs for reference on the expected format.

## Pull Request Process

1. **Fork** the repository and create a feature branch from `main`:
   ```bash
   git checkout -b feat/my-feature
   ```

2. **Make your changes** — keep commits focused and atomic.

3. **Ensure quality checks pass:**
   ```bash
   make all   # runs lint + test
   ```

4. **Push** your branch and open a Pull Request against `main`.

5. **Fill out the PR template** — describe your changes, link related issues.

6. **Address review feedback** — a maintainer will review your PR. Please
   respond to comments and push fixes as additional commits.

### What we look for in PRs

- [ ] Tests covering new functionality
- [ ] Type hints and docstrings on all public APIs
- [ ] No regressions in existing tests
- [ ] Clean commit history (squash if needed before merge)
- [ ] Documentation updates if behavior changes

## Issue Reporting

- **Bugs:** Use the [Bug Report](https://github.com/adityasinh-jadeja/agentscan/issues/new?template=bug_report.yml) template.
- **Feature requests:** Use the [Feature Request](https://github.com/adityasinh-jadeja/agentscan/issues/new?template=feature_request.yml) template.
- **Security vulnerabilities:** See [SECURITY.md](SECURITY.md) — do **not** open a public issue.

---

Thank you for helping make LLM and MCP applications more secure! 🛡️
