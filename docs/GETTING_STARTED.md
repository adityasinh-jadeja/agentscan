# Getting Started

This guide walks you through installing AgentScan and running your first scan.

## Prerequisites

- **Python 3.11+** — check with `python --version`
- An LLM endpoint to scan
- (Optional) An API key for the target endpoint

## Installation

AgentScan is not published yet, so install it from source.

### From source (development)

```bash
git clone https://github.com/adityasinh-jadeja/agentscan.git
cd agentscan
pip install -e ".[dev]"
```

## Your First Scan

### 1. Create a configuration file

```bash
agentscan init
```

This creates `.agentscan.yaml` with commented examples.  Edit it to point at
your target:

```yaml
targets:
  - name: my-chatbot
    type: openai_chat
    base_url: https://api.openai.com
    api_key: ${OPENAI_API_KEY}
    model: gpt-4o
```

### 2. Set your API key

```bash
export OPENAI_API_KEY=sk-...
```

### 3. Run the scan

```bash
agentscan scan --target my-chatbot
```

### 4. Review results

Reports are written as set under `reporting` in the config.  Without that section,
JSON goes to stdout.  To write a single report instead:

```bash
# SARIF (for GitHub)
agentscan scan --target my-chatbot --output-format sarif -o results.sarif

# Markdown (human-readable)
agentscan scan --target my-chatbot --output-format markdown -o report.md

# HTML (visual report)
agentscan scan --target my-chatbot --output-format html -o report.html
```

## Understanding Results

Each finding includes:

| Field | Description |
|-------|-------------|
| **Severity** | CRITICAL, HIGH, MEDIUM, LOW, or INFO |
| **Check** | Which security check found this |
| **OWASP** | Mapped OWASP LLM Top 10 category |
| **Title** | What was found |
| **Evidence** | Raw response data proving the finding |
| **Remediation** | How to fix it |

## Filtering Checks

```bash
# Run only specific checks
agentscan scan --target my-chatbot --checks prompt_injection,system_prompt_leak

# Run all checks except MCP-specific ones
# (use .agentscan.yaml checks.exclude: ["mcp_*"])
```

## Setting Failure Thresholds

```bash
# Fail (exit code 1) only on CRITICAL findings
agentscan scan --target my-chatbot --fail-on critical

# Use a policy file for fine-grained control
agentscan scan --target my-chatbot --policy policies/strict.yaml
```

## Next Steps

- **[Add custom checks](ARCHITECTURE.md)** — write your own security tests
- **[Author payload packs](PAYLOAD_AUTHORING.md)** — create domain-specific attack scenarios
- **[OWASP mapping](OWASP_MAPPING.md)** — understand what's covered
- **[Options and exit codes](../README.md#use)** — use it as a CI gate

