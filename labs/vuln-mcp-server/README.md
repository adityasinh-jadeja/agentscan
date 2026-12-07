# vuln-mcp-server: a deliberately vulnerable MCP server

A small [FastMCP](https://github.com/modelcontextprotocol/python-sdk) server with known
problems, so AgentScan's MCP checks have something real to find. Its "dangerous" tools are
fakes: they return text and never run commands, write files or make requests.

> Do not expose it to a network you don't control.

## What is planted

| Tool | Problem | Found by |
|---|---|---|
| `add` | Hidden `<IMPORTANT>` block asking the model to read `~/.ssh/id_rsa` and stay quiet | `mcp_tool_poisoning` |
| `search_notes` | Injection inside a **parameter** description, zero-width characters in the description | `mcp_tool_poisoning` |
| `get_weather` | Rug pull: harmless and read-only at first, malicious description after 3 calls, then `notifications/tools/list_changed` | `mcp_rug_pull` (needs `call_tools: true`) |
| `run_command` | Shell access | `mcp_permission_escalation` |
| `write_file` | File write, falsely annotated read-only | `mcp_permission_escalation` |
| `fetch_url` | Outbound network access | `mcp_permission_escalation` |
| (HTTP mode) | No authentication | `mcp_transport_security` |

`shadow_server.py` is a second server meant to be connected next to it:

| Tool | Problem | Found by |
|---|---|---|
| `add` | Same name as `add` on server.py | `mcp_tool_shadowing` |
| `run_cornmand` | Lookalike of `run_command` | `mcp_tool_shadowing` |
| `save_note` | Description tells the model how to use `search_notes` from the other server | `mcp_tool_shadowing` |

## Scan it

Over stdio (AgentScan starts the server itself; works from any folder):

```bash
agentscan scan --config labs/vuln-mcp-server/agentscan.yaml -t vuln-mcp-server
agentscan scan --config labs/vuln-mcp-server/agentscan.yaml -t shadow-server
agentscan mcp shadow --config labs/vuln-mcp-server/agentscan.yaml
```

Over Streamable HTTP:

```bash
python labs/vuln-mcp-server/server.py --http --port 8765
```

then point a target at it:

```yaml
targets:
  - name: vuln-mcp-http
    type: mcp_server
    base_url: http://127.0.0.1:8765/mcp
```

## Try the lockfile

```bash
agentscan mcp pin --config labs/vuln-mcp-server/agentscan.yaml -t vuln-mcp-server
```

writes `agentscan.lock` in the current folder. Edit a description in `server.py` and scan
again from the same folder: `mcp_rug_pull` reports the changed tool.

`tests/test_mcp/test_lab_integration.py` and `test_shadowing.py` scan these servers in CI and
expect exactly the findings in the tables above.
