// Prints ready-to-paste setup for the desktop-analyser MCP server in each client, with this
// checkout's absolute paths filled in. Run: npm run mcp:config (in desktop/).

import path from "node:path";
import { fileURLToPath } from "node:url";

const here = path.dirname(fileURLToPath(import.meta.url));
const slash = (p: string) => p.replace(/\\/g, "/");
const tsx = slash(path.resolve(here, "../node_modules/tsx/dist/cli.mjs"));
const server = slash(path.resolve(here, "server.ts"));
const entry = { command: "node", args: [tsx, server] };
const json = (v: unknown) => JSON.stringify(v, null, 2);

console.log(`Desktop Analyser MCP server: read-only tools for your own AI client.

Claude Code (Claude subscription)
  In this repo it's already registered by .mcp.json: start \`claude\` at the repo root and approve "desktop-analyser".
  Anywhere else:
    claude mcp add desktop-analyser -- node "${tsx}" "${server}"

Codex (ChatGPT subscription)
    codex mcp add desktop-analyser -- node "${tsx}" "${server}"
  or add to ~/.codex/config.toml:
    [mcp_servers.desktop-analyser]
    command = "node"
    args = [${JSON.stringify(tsx)}, ${JSON.stringify(server)}]
    startup_timeout_sec = 60

Claude Desktop: claude_desktop_config.json (Settings > Developer > Edit Config)
${json({ mcpServers: { "desktop-analyser": entry } })}

LM Studio (local models such as GLM or Qwen): mcp.json (Program > Install > Edit mcp.json)
${json({ mcpServers: { "desktop-analyser": entry } })}

Then ask: "Review this PC for intrusions and anomalies" (Claude clients also offer the security_review prompt).
`);
