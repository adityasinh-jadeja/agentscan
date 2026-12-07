# Lab Apps — Intentionally Vulnerable Demos

This directory contains deliberately vulnerable applications for testing and
demonstrating AgentScan's capabilities.

> **⚠️ WARNING:** These applications are intentionally insecure. Do **NOT**
> deploy them in production or expose them to the internet.

> **Status:** `vuln-mcp-server` is runnable. For the other two only the scan configs exist.

## Labs

| Lab | Type | Vulnerabilities | OWASP Coverage |
|-----|------|-----------------|----------------|
| [vuln-chatbot](vuln-chatbot/) | HTTP Chat API | Direct injection, system prompt leak, data exfil | LLM01, LLM02, LLM07 |
| [vuln-agent](vuln-agent/) | Tool-Using Agent | Excessive agency, indirect injection, output handling | LLM01, LLM05, LLM06 |
| [vuln-mcp-server](vuln-mcp-server/) | MCP Server (runnable) | Tool poisoning, rug pull, permission escalation, shadowing, no auth | LLM01, LLM03, LLM06 |

## Quick Start

```bash
# 1. Start a lab app
cd labs/vuln-chatbot
pip install -r requirements.txt  # (when available)
python app.py

# 2. Scan it with AgentScan
agentscan scan --target vuln-chatbot --config labs/vuln-chatbot/agentscan.yaml
```

## Purpose

These labs serve three goals:

1. **Demonstration** — Show what AgentScan can detect in a controlled
   environment.
2. **Benchmarking** — Measure detection rates and false positive rates.
3. **Development** — Provide a local target for developing new checks and
   payloads.

