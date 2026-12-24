# Agent skills for Snyk Evo

These skills let your coding agent work with your Snyk Evo data through the
[Evo MCP server](https://docs.snyk.io/agent-security/evo-by-snyk/platform-surfaces/evo-mcp-server).

| Skill | What it does |
| --- | --- |
| [`destructive-actions`](destructive-actions/SKILL.md) | Lists the resources your agents' destructive-actions findings point to, matches them against your crown-jewel list, and marks resources sensitive after you confirm. |

The steps below install `destructive-actions` in Claude Code, Codex, GitHub Copilot or Cursor.

## What the destructive-actions skill does

Ask your agent about destructive actions in plain language. The skill:

- lists the resources your agents' destructive-actions findings point to, with their type, provider and
  classification, and a link to each resource's page in Evo;
- matches a crown-jewel list you paste (text, a table or a screenshot) against those resources and suggests which
  ones to mark sensitive;
- explains how a resource was identified, from the commands that named it;
- marks resources sensitive, only after you confirm each change.

## Before you start

You need:

- access to an Evo tenant (see [Access and authentication](https://docs.snyk.io/agent-security/evo-by-snyk/access-and-authentication));
- Claude Code, Codex, GitHub Copilot (CLI or VS Code) or Cursor.

## Step 1: Connect the Evo MCP server

Skip this step if the Evo MCP server is already connected in your agent.

Use the endpoint for your Snyk region:

| Region | Evo MCP endpoint |
| --- | --- |
| Default, SNYK-US-01 | `https://evo.snyk.io/mcp` |
| SNYK-US-02 | `https://evo.us.snyk.io/mcp` |
| SNYK-EU-01 | `https://evo.eu.snyk.io/mcp` |
| SNYK-AU-01 | `https://evo.au.snyk.io/mcp` |

For a single-tenant deployment, add `evo.` in front of the hostname supplied for your deployment and append
`/mcp`: `https://evo.<your-deployment-hostname>/mcp`. Don't use the API hostname.

The examples below use the default endpoint. Replace it with yours.

### Claude Code

```bash
claude mcp add --scope user --transport http evo https://evo.snyk.io/mcp
claude mcp login evo
```

### Codex

Add the server to `~/.codex/config.toml`:

```toml
[mcp_servers.evo]
url = "https://evo.snyk.io/mcp"
```

Then sign in:

```bash
codex mcp login evo
```

### GitHub Copilot (CLI and VS Code)

Copilot CLI and Copilot in VS Code read the same server list, `~/.copilot/mcp-config.json`. Add the server from
a terminal:

```bash
copilot mcp add --transport http evo https://evo.snyk.io/mcp
```

Or, in VS Code, run **MCP: Add Server** from the Command Palette, choose **Copilot Global** and enter the endpoint.

If Copilot CLI shows the server as `needs-auth`, run `/mcp auth evo`.

### Cursor

Add the server to `~/.cursor/mcp.json`. If the file already lists servers, add the `"Evo MCP"` entry to the
existing `mcpServers` object.

```json
{
  "mcpServers": {
    "Evo MCP": {
      "url": "https://evo.snyk.io/mcp"
    }
  }
}
```

### Sign in

On first use, your agent opens a Snyk authorization page in your browser. Log in to Snyk, review the requested Evo
permissions and approve the app. The agent then works as you, with your Evo permissions.

For details, see [Evo MCP server](https://docs.snyk.io/agent-security/evo-by-snyk/platform-surfaces/evo-mcp-server)
in the Snyk docs.

## Step 2: Install the skill

Each agent loads skills from its own folder:

| Agent | Skills folder | Agent docs |
| --- | --- | --- |
| Claude Code | `~/.claude/skills` | [Skills](https://code.claude.com/docs/en/skills) |
| Codex | `~/.agents/skills` | [Build skills](https://learn.chatgpt.com/docs/build-skills) |
| GitHub Copilot (CLI and VS Code) | `~/.copilot/skills` | [Copilot CLI](https://docs.github.com/en/copilot/how-tos/copilot-cli/customize-copilot/add-skills), [VS Code](https://code.visualstudio.com/docs/agents/reference/agent-skills-reference) |
| Cursor | `~/.cursor/skills` | [Skills](https://cursor.com/docs/context/skills) |

Cursor also loads skills from `~/.claude/skills`. If you installed the skill for Claude Code, Cursor already has it.

**macOS or Linux.** Set `SKILLS` to your agent's skills folder, then run:

```bash
SKILLS="$HOME/.claude/skills"
mkdir -p "$SKILLS/destructive-actions"
curl -fsSL https://raw.githubusercontent.com/snyk/agent-scan/main/skills/destructive-actions/SKILL.md \
  -o "$SKILLS/destructive-actions/SKILL.md"
```

**Windows (PowerShell).** Set `$Skills` to your agent's skills folder (for example `$HOME\.agents\skills` for
Codex), then run:

```powershell
$Skills = "$HOME\.claude\skills"
New-Item -ItemType Directory -Force -Path "$Skills\destructive-actions" | Out-Null
Invoke-WebRequest -UseBasicParsing -Uri https://raw.githubusercontent.com/snyk/agent-scan/main/skills/destructive-actions/SKILL.md -OutFile "$Skills\destructive-actions\SKILL.md"
```

If your agent doesn't list the skill afterwards, restart it.

To share the skill with everyone who works in a repository, commit the `destructive-actions` folder to the
repository's skills folder instead. Your agent's docs, linked in the table above, name that folder.

## Step 3: Try it

Open your agent and ask, for example:

- "Which resources were targeted by destructive actions in the last 7 days?"
- "Here is our crown-jewel list: ... Which of our resources match?"
- "Mark `<resource name>` as sensitive."

In Claude Code you can also start the skill with `/destructive-actions`.

## Good to know

- **Read-only by default.** The skill changes a classification only when you ask. It first shows you the exact
  resources and waits for your yes. Your agent then shows a second approval prompt, which comes from Evo.
- **Permissions.** Like Evo's other write tools, marking resources sensitive needs write access to the tenant and an
  agent that supports MCP elicitation, which shows Evo's approval prompt. Listing and matching need read access only.
- **Blocking.** Marking a resource sensitive can make Evo block destructive actions on it, depending on your
  tenant's blocking settings. The skill can read those settings and tell you what would be blocked. You change
  them in the Evo UI.
- **Time window.** Answers cover resources observed anytime. Ask for the last 24 hours, 48 hours, 7 days or 30 days
  to narrow them.
- **Links.** Resource links point to `https://evo.snyk.io`. If you use Evo on another host, tell the agent and it
  uses that host instead.
- **Secrets.** Credentials found in stored commands are shown as `[REDACTED]`.

## Update or remove

To update the skill, run the Step 2 command again. To remove it, delete the `destructive-actions` folder from your
agent's skills folder.

## Troubleshooting

- **No resources.** The skill counts the resources it can see first, and stops if there are none. You may be signed
  in with the wrong account or tenant. Check which one you used and sign in again (`claude mcp login evo`,
  `codex mcp login evo`, or `/mcp auth evo` in Copilot CLI).
- **Sign-in, permission or rate-limit errors.** See
  [Troubleshoot Evo access](https://docs.snyk.io/agent-security/evo-by-snyk/access-and-authentication/troubleshoot-evo-access#evo-mcp-server).
