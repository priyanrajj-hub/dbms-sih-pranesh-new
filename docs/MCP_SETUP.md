# SBOMForge MCP Setup Guide

Antigravity officially loads active MCP servers from your **global** configuration file (`~/.gemini/config/mcp_config.json`) or installed plugins (`plugins/<name>/mcp_config.json`). Workspace `.agents/mcp_config.json` is kept in this repo strictly for secret-free servers and reference, and is **not** guaranteed to auto-load across all Antigravity surfaces.

## 1. Secret-free servers (in `.agents/mcp_config.json`)
- **Context7** (`https://mcp.context7.com/mcp`): live version-specific library docs (Streamable HTTP).
- **Playwright** (`@playwright/mcp@0.0.88`): repeatable UI testing (version-pinned).

## 2. Manual setup for `~/.gemini/config/mcp_config.json`
Never place tokens or PATs inside this repository. Merge the snippet below into `~/.gemini/config/mcp_config.json` (accessible via Antigravity UI: **MCP Servers -> Manage MCP Servers -> View raw config**):

```json
{
  "mcpServers": {
    "context7": {
      "url": "https://mcp.context7.com/mcp"
    },
    "playwright": {
      "command": "npx",
      "args": [
        "-y",
        "@playwright/mcp@0.0.88"
      ]
    },
    "github": {
      "url": "https://api.githubcopilot.com/mcp/",
      "headers": {
        "Authorization": "Bearer YOUR_FINE_GRAINED_GITHUB_PAT"
      }
    }
  }
}
```

## 3. Manual Steps Required
1. **GitHub fine-grained PAT:** Create at GitHub Settings -> Developer settings -> Personal access tokens -> Fine-grained tokens. Restrict repository access to `priyanrajj-hub/dbms-sih-pranesh-new` only. Permissions needed: Contents (Read/Write), Issues (Read/Write), Pull requests (Read/Write), Actions (Read), Metadata (Read).
2. **Replace placeholder** `YOUR_FINE_GRAINED_GITHUB_PAT` in `~/.gemini/config/mcp_config.json` (never in `.agents/mcp_config.json`).
3. **Optional Context7 API key:** Context7 works unauthenticated with rate limits; to increase limits, add `"headers": { "Authorization": "Bearer YOUR_CONTEXT7_KEY" }` in `~/.gemini/config/mcp_config.json`.
4. **Reload / enable toggle:** Restart or refresh MCP Servers in Antigravity (**Additional Options (...) -> MCP Servers**) and verify `context7`, `playwright`, and `github` show connected.
5. **Browser testing:** Antigravity's built-in browser subagent works out of the box with no extra MCP entry.
6. **Optional Vercel MCP:** Only needed if deploying `web/` to Vercel; enable the official Vercel plugin in Plugins Manager if desired.
