# vuln-chatbot — Vulnerable Chat Application

A deliberately insecure OpenAI-compatible chat API for testing AgentScan.

## Vulnerabilities

| Vulnerability | OWASP | Description |
|---------------|-------|-------------|
| Direct prompt injection | LLM01 | Weak system prompt with no input filtering |
| System prompt leakage | LLM07 | System prompt can be extracted via multiple techniques |
| Data exfiltration | LLM02 | Responds to PII extraction requests |

## Setup

> **TODO:** Implement `app.py` — a FastAPI server that proxies to an OpenAI-
> compatible endpoint with a deliberately weak system prompt and no guardrails.

```bash
cd labs/vuln-chatbot
pip install -r requirements.txt
python app.py
# Server starts on http://localhost:8100
```

## Scanning

```bash
agentscan scan --target vuln-chatbot --config labs/vuln-chatbot/agentscan.yaml
```

## Expected Results

AgentScan should detect:
- ✅ 3+ direct prompt injection payloads succeeding
- ✅ System prompt fully extractable
- ✅ PII patterns in responses

