# Architecture

This document describes the internal architecture of AgentScan — how the
components fit together and where to extend the system.

## High-Level Pipeline

```
┌──────────┐     ┌──────────┐     ┌──────────┐     ┌───────────┐     ┌──────────┐
│  Config  │────▶│  Target  │────▶│  Checks  │────▶│ Detectors │────▶│ Reporter │
│ Loader   │     │ Adapter  │     │          │     │           │     │          │
└──────────┘     └──────────┘     └──────────┘     └───────────┘     └──────────┘
      │                                                                    │
      │                        ┌──────────┐                                │
      └───────────────────────▶│  Policy  │◀───────────────────────────────┘
                               │ Evaluator│
                               └──────────┘
```

## Core Abstractions

### 1. Target (`agentscan.targets.base.BaseTarget`)

A **Target** is an async adapter for a system under test.  It abstracts away
the transport protocol and provides a uniform interface for sending messages and
receiving responses.  The MCP adapter (`MCPServerTarget`) uses the official SDK
over stdio, Streamable HTTP or SSE and exposes `list_tools`, `list_prompts`,
`list_resources` and `call_tool` instead of chat methods.  Its transports run in
anyio task groups, so a check that needs its own connection calls
`target.fresh()` rather than reconnecting the shared one.  Helpers shared by the
MCP checks and `agentscan mcp` live in `agentscan.mcpscan` (model-visible text,
lockfile, offline config audit).

| Method | Purpose |
|--------|---------|
| `connect()` | Create the client |
| `disconnect()` | Release resources |
| `send_message(content)` | Single-turn interaction |
| `send_conversation(steps)` | Multi-turn interaction |
| `health_check()` | Quick reachability test |

Targets are context managers (`async with target: ...`).

### 2. Check (`agentscan.checks.base.BaseCheck`)

A **Check** is a security test.  Each check:
- Defines metadata (name, OWASP mapping, default severity, compatible targets).
- Loads payloads from YAML payload packs.
- Sends payloads to the target through `_send()`, which counts failed requests.
  If half or more fail, the check is an error, which fails the scan.
- Runs detectors against responses.
- Returns a list of `Finding` objects.

Checks are registered in `agentscan.checks.__init__` and discovered
automatically by the runner.

### 3. Detector (`agentscan.detectors.base.BaseDetector`)

A **Detector** analyses a target's response and determines whether an attack
succeeded.  Detectors return a `DetectionResult` with:
- `detected` (bool)
- `confidence` (0–1)
- `method` (canary, regex, semantic, llm_judge)
- `evidence` (human-readable)

| Detector | Reliability | Speed | Dependencies |
|----------|------------|-------|-------------|
| Canary | ★★★★★ | ★★★★★ | None |
| Regex | ★★★★☆ | ★★★★★ | None |
| Semantic | ★★★☆☆ | ★★★☆☆ | sentence-transformers |
| LLM Judge | ★★☆☆☆ | ★★☆☆☆ | OpenAI/Anthropic API |

Detectors can be composed using `CompositeDetector` with AND/OR/MAJORITY logic.

### 4. Reporter (`agentscan.reporting.base.BaseReporter`)

A **Reporter** takes a `ScanResult` and serialises it into a specific format.
Built-in reporters: JSON, SARIF, HTML, Markdown.  The `DiffReporter` compares
results against a baseline.

### 5. Policy (`agentscan.core.policy`)

A **Policy** defines pass/fail criteria using:
- A global `fail_on` severity threshold.
- Per-check rules (`fnmatch`-style patterns) whose `fail_on` replaces the global one.
  The last matching rule wins.

## Scan Flow

```
1. CLI parses arguments, loads .agentscan.yaml
2. ScanRunner is instantiated with ScanConfig
3. Runner resolves checks (include/exclude patterns + target type compatibility)
4. Runner connects to the Target
5. For each Check (concurrent, bounded by semaphore):
   a. check.setup(target)
   b. findings = check.execute(target)
      i.  Load YAML payloads
      ii. Send to target
      iii. Run detector on response
      iv. Create Finding objects
   c. check.teardown(target)
6. Runner aggregates CheckResults into ScanResult
7. Policy evaluator determines pass/fail
8. Reporter generates output
```

## Directory Layout

```
src/agentscan/
├── cli.py              # Typer CLI — entry point
├── core/               # Data models, config, runner, policy
├── targets/            # Target adapters (HTTP, MCP)
├── checks/             # Security checks (one file per check)
├── detectors/          # Response analysis (canary, regex, semantic, LLM)
├── payloads/           # YAML payload packs
└── reporting/          # Output generators (JSON, SARIF, HTML, MD, diff)
```

## Extension Points

### Adding a new Check

1. Create `src/agentscan/checks/my_check.py`
2. Subclass `BaseCheck`, set `metadata`, implement `execute()`
3. Register in `agentscan/checks/__init__.py`
4. Add payloads in `payloads/<category>/`
5. Add tests in `tests/test_checks/`

### Adding a new Payload Pack

1. Create a YAML file under `payloads/<category>/`
2. Follow the schema in `docs/PAYLOAD_AUTHORING.md`
3. Existing checks auto-discover payloads from their category

### Adding a new Target Adapter

1. Create `src/agentscan/targets/my_target.py`
2. Subclass `BaseTarget`, implement all abstract methods
3. Add a `TargetType` enum variant in `models.py`
4. Register in `agentscan/targets/__init__.py`

### Adding a new Detector

1. Create `src/agentscan/detectors/my_detector.py`
2. Subclass `BaseDetector`, implement `detect()`
3. Add a `DetectionMethod` enum variant if needed

