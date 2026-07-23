# Using this server with Claude

## Claude Code
```bash
claude mcp add compliance-router -- python -m compliance_router.server
```
Then ask Claude Code, for example:
"Use the compliance-router tools to screen this support ticket and tell me
which model tier it should be routed to."

## Claude Desktop
Add to `claude_desktop_config.json`:
```json
{
  "mcpServers": {
    "compliance-router": {
      "command": "python",
      "args": ["-m", "compliance_router.server"]
    }
  }
}
```
The server exposes three tools: `screen_text`, `route_request`, and
`get_audit_log`.
