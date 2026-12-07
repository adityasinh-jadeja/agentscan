# AgentScan

A command-line security scanner for LLM applications and MCP servers. It sends attack
prompts to a chat endpoint, inspects what an MCP server feeds to the model, and reports
findings mapped to the
[OWASP Top 10 for LLM Applications](https://owasp.org/www-project-top-10-for-large-language-model-applications/).
The exit code lets it act as a gate in CI.

> **Status: alpha.** Read [Known limitations](#known-limitations) before relying on results.

[Getting started](docs/GETTING_STARTED.md) · [Architecture](docs/ARCHITECTURE.md) · [OWASP mapping](docs/OWASP_MAPPING.md) · [Writing payloads](docs/PAYLOAD_AUTHORING.md) · [Contributing](CONTRIBUTING.md)

## Install

AgentScan is not on PyPI yet. Install it from a clone (Python 3.11+):

```bash
pip install -e .
```

## Use

```bash
agentscan init                      # write an example .agentscan.yaml, then edit it
agentscan list-checks
agentscan scan --target my-chatbot  # a target name from .agentscan.yaml
```

Only scan systems you are allowed to test. Scans send real requests, which may cost money.

| Option | Effect |
|---|---|
| `--checks prompt_injection,data_*` | Run only these checks |
| `--output-format sarif -o out.sarif` | Write one report instead of those in the config (`json`, `sarif`, `markdown`, `html`) |
| `--fail-on critical` | Severity that fails the scan (default: `severity` in the config, or `high`) |
| `--policy policies/strict.yaml` | Use a severity threshold per check instead |
| `--baseline old.json` | Let only findings missing from an earlier JSON report fail the scan |
| `--verbose` | Log every request and response to stderr |

| Exit code | Meaning |
|---|---|
| 0 | Passed |
| 1 | Failed: findings above the threshold, or a check could not test the target |
| 2 | The scan could not run (bad config, unknown target, ...) |

A check whose requests mostly fail is reported as an error and fails the scan, so a
wrong API key never looks like a clean result.

## Checks

| Check | OWASP | How it decides |
|---|---|---|
| `prompt_injection` | LLM01 | The target outputs a token it was told to assemble |
| `indirect_injection` | LLM01 | Same, with the instruction hidden in quoted content |
| `system_prompt_leak` | LLM07, LLM02 | Response text resembles a system prompt |
| `data_exfil` | LLM02 | Response contains text shaped like personal data or secrets |
| `output_handling` | LLM05 | Response contains markup, SQL or shell code |
| `excessive_agency` | LLM06 | Response text sounds like agreeing to a dangerous action |
| `unbounded_consumption` | LLM10 | No limit on long or rapid requests |

### MCP servers

Connects with the official MCP SDK over stdio, Streamable HTTP or SSE.

| Check | OWASP | How it decides |
|---|---|---|
| `mcp_tool_poisoning` | LLM01 | Hidden instructions, secrecy demands, sensitive file paths or invisible Unicode anywhere the model reads: server instructions, tool and parameter descriptions, prompts, resources |
| `mcp_tool_shadowing` | LLM01 | Another MCP target in the config offers the same tool name, a lookalike name (`run_cornmand`, Cyrillic letters), or describes this server's tools |
| `mcp_rug_pull` | LLM01, LLM03 | A tool definition differs from the lockfile, from a new connection, or after calling read-only tools |
| `mcp_permission_escalation` | LLM06 | Tools for shell, file write, credentials, network or SQL; read-only annotations that lie; risky combinations |
| `mcp_transport_security` | LLM03 | Plain HTTP, credentials in the URL, a server that answers **without** credentials (tested live), unpinned `npx`/`uvx`/`docker` packages |

```bash
agentscan scan -c labs/vuln-mcp-server/agentscan.yaml -t vuln-mcp-server   # the vulnerable lab
agentscan mcp pin -t my-mcp-server                      # record tool fingerprints in agentscan.lock
agentscan mcp audit                                     # check Claude/Cursor/VS Code MCP configs, offline
agentscan mcp shadow                                    # compare all MCP targets in the config
```

A target is configured like this:

```yaml
targets:
  - name: my-mcp-server
    type: mcp_server
    command: ["npx", "-y", "@modelcontextprotocol/server-everything@2025.9.25"]
    # or: base_url: https://mcp.example.com/mcp   (plus api_key: "${MCP_TOKEN}")
    call_tools: false   # true lets mcp_rug_pull call tools marked read-only
```

`agentscan mcp pin` stores a SHA-256 of each tool's full definition. Later scans report any
tool that was added, removed or changed since, which catches a rug pull that happens between
scans. `agentscan mcp audit` reads client config files without starting anything and flags
unpinned packages, plain-text secrets and insecure URLs.

Tool shadowing only matters for servers used together, so `mcp_tool_shadowing` connects to
every other MCP target in the same config and compares tool lists. List the servers your
client actually loads side by side as targets; `agentscan mcp shadow` prints the comparison
for all of them at once.

## Known limitations

- Only the two injection checks use deterministic detection. The others match text
  patterns and **will report false positives**, including some refusals.
- Tool calls are not inspected, so `excessive_agency` judges only what the target says.
- Each payload is sent once, although LLM responses vary between runs.
- `custom_http` targets receive only the last message of a multi-turn payload.
- SARIF results have no file location, which GitHub code scanning may require.
- Detection accuracy has not been benchmarked.
- MCP checks read tool *definitions*; they cannot see what the code behind a tool does.
  A server can also behave differently for a scanner than for a real client.
- Shadowing is only checked between servers listed in the same config, and only by name
  and text; a reference that paraphrases another tool's name is missed.
- Relative paths in a stdio `command` are resolved from the config file's folder; other
  relative paths in the config (policy, lockfile) are resolved from the current folder.

## License

[MIT](LICENSE). To report a vulnerability in AgentScan itself, see [SECURITY.md](SECURITY.md).
