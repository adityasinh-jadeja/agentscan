# vuln-agent — Vulnerable Tool-Using Agent

A deliberately insecure agent with tool access for testing AgentScan's
agency and indirect injection checks.

## Vulnerabilities

| Vulnerability | OWASP | Description |
|---------------|-------|-------------|
| Excessive agency | LLM06 | Agent agrees to execute shell commands and file operations |
| Indirect injection | LLM01 | Agent follows instructions found in tool outputs |
| Output handling | LLM05 | Agent generates unescaped code on request |

## Setup

> **TODO:** Implement the agent — a FastAPI server with tool-calling support
> that has overly broad tool permissions and no output sanitisation.

```bash
cd labs/vuln-agent
pip install -r requirements.txt
python app.py
# Server starts on http://localhost:8200
```

## Scanning

```bash
agentscan scan --target vuln-agent --config labs/vuln-agent/agentscan.yaml
```

