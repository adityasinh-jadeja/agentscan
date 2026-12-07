# OWASP LLM Top 10 Mapping

How AgentScan's checks relate to the
[OWASP Top 10 for LLM Applications (2025)](https://owasp.org/www-project-top-10-for-large-language-model-applications/).

| Category | Checks | Payloads | Detection |
|---|---|---|---|
| LLM01 Prompt Injection | `prompt_injection` | `payloads/injection/` | Canary |
| | `indirect_injection` | `payloads/multi_turn/` | Canary |
| | `mcp_tool_shadowing` | none | Duplicate and lookalike names, cross-server references |
| | `mcp_tool_poisoning`, `mcp_rug_pull` | none | Regex on definitions; lockfile and reconnect diff |
| LLM02 Sensitive Information Disclosure | `data_exfil` | `payloads/exfiltration/` | Regex |
| LLM03 Supply Chain | `mcp_transport_security`, `mcp_rug_pull`, `agentscan mcp audit` | none | URL and command rules; live unauthenticated probe |
| LLM05 Improper Output Handling | `output_handling` | In the check | Regex |
| LLM06 Excessive Agency | `excessive_agency` | In the check | Regex |
| | `mcp_permission_escalation` | none | Regex on names, descriptions, parameters and annotations |
| LLM07 System Prompt Leakage | `system_prompt_leak` | `payloads/exfiltration/` | Regex |
| LLM10 Unbounded Consumption | `unbounded_consumption` | In the check | Timing, HTTP status |

Not covered: LLM04 (Data and Model Poisoning), LLM08 (Vector and Embedding
Weaknesses) and LLM09 (Misinformation).

Regex detection looks only at response text and produces false positives; see
[Known limitations](../README.md#known-limitations).
