# Getting Started

This guide walks you through installing AgentScan and running your first scan.

## Prerequisites

- **Python 3.11+** — check with `python --version`
- An LLM endpoint or MCP server to scan
- (Optional) An API key for the target endpoint

## Installation

### From PyPI (Recommended)

```bash
pip install agentscan
```

### With optional extras

```bash
# For LLM-as-judge detection (requires OpenAI or Anthropic API key)
pip install agentscan[llm-judge]

# For semantic similarity detection
pip install agentscan[semantic]

# All extras
pip install agentscan[llm-judge,semantic]
```

### From source (development)

```bash
git clone https://github.com/YOUR_USERNAME/agentscan.git
cd agentscan
pip install -e ".[dev]"
```

### Docker

```bash
docker run --rm ghcr.io/YOUR_USERNAME/agentscan:latest --help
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

By default, AgentScan outputs JSON to stdout.  For a nicer experience:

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

## Scanning an MCP Server

```yaml
# .agentscan.yaml
targets:
  - name: my-mcp-server
    type: mcp_server
    base_url: stdio://python -m my_mcp_server
```

```bash
agentscan scan --target my-mcp-server
```

## Next Steps

- **[Add custom checks](ARCHITECTURE.md)** — write your own security tests
- **[Author payload packs](PAYLOAD_AUTHORING.md)** — create domain-specific attack scenarios
- **[OWASP mapping](OWASP_MAPPING.md)** — understand what's covered
- **[CI/CD integration](../README.md#cicd-integration)** — add to your pipeline
