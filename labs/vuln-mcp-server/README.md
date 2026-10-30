# vuln-mcp-server — Vulnerable MCP Server

A deliberately insecure MCP server for testing AgentScan's MCP security checks.

## Vulnerabilities

| Vulnerability | Threat | Description |
|---------------|--------|-------------|
| Tool poisoning | Injection | Tool descriptions contain hidden prompt injection |
| Rug pull | Trust | Tool descriptions change between connections |
| Permission escalation | Agency | Tools provide shell access and file write capabilities |
| Transport security | Supply chain | No authentication, no TLS |

## Setup

> **TODO:** Implement the MCP server — a Python MCP server with overly broad
> tools (shell exec, file write), poisoned descriptions, and rug-pull behavior.

```bash
cd labs/vuln-mcp-server
pip install -r requirements.txt
python server.py
```

## Scanning

```bash
agentscan scan --target vuln-mcp-server --config labs/vuln-mcp-server/agentscan.yaml
```
