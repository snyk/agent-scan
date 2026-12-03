# Agent Guard hook surface detection

A hook's **client** identifies the harness and its **surface** identifies where it ran. The Python discovery sender and the standalone Bash and PowerShell hooks classify the relevant environment markers locally. Runtime hooks and discovery send a fixed label in `X-Agent-Surface`. Marker names, values, and paths stay local.

When a supported marker is present but its value does not match a known surface, the sender reports `unrecognized`. When the markers are absent, the sender omits the header. This distinguishes an unknown marker value from a runtime without a usable signal. Installation events also omit the header.

The live observations below were collected on macOS, except for the Claude Code print-mode capture labeled Docker. The diagrams show the classification rules across platforms. The tables distinguish hook captures, runtime observations, and test fixtures.

## Claude Code

Client `claude-code`. Local marker `CLAUDE_CODE_ENTRYPOINT`.

| Environment | Marker | Sent label | Source |
| --- | --- | --- | --- |
| Interactive CLI | `CLAUDE_CODE_ENTRYPOINT=cli` | `cli` | macOS hook |
| Noninteractive CLI in print mode | `CLAUDE_CODE_ENTRYPOINT=sdk-cli` | `cli` | Docker hook |
| Claude Desktop | `CLAUDE_CODE_ENTRYPOINT=claude-desktop` | `desktop` | macOS hook |
| VS Code | `CLAUDE_CODE_ENTRYPOINT=claude-vscode` | `vscode` | macOS hook |

```mermaid
flowchart LR
    E{CLAUDE_CODE_ENTRYPOINT}
    E -->|cli or sdk-cli| C["cli"]
    E -->|claude-desktop| D["desktop"]
    E -->|claude-vscode| V["vscode"]
    E -->|unset| M["Omit header"]
    E -->|any other value| U["unrecognized"]
```

The `sdk-cli` marker also appears in noninteractive `claude --print` runs, so both CLI modes use the `cli` label.

## Codex

Client `codex`. Local marker `CODEX_INTERNAL_ORIGINATOR_OVERRIDE`. This optional internal override can be supplied by a caller. The classification is based on values observed in hook captures.

| Environment | Marker | Sent label | Source |
| --- | --- | --- | --- |
| Interactive CLI and `codex exec` | Unset | Header omitted | macOS hook |
| Codex Desktop | `Codex Desktop` | `desktop` | macOS hook |
| VS Code | `codex_vscode` | `vscode` | macOS hook |

```mermaid
flowchart LR
    E{CODEX_INTERNAL_ORIGINATOR_OVERRIDE}
    E -->|Codex Desktop| D["desktop"]
    E -->|codex_vscode| V["vscode"]
    E -->|unset| M["Omit header"]
    E -->|any other value| U["unrecognized"]
```

## Cursor

Client `cursor`. Local markers `CURSOR_INVOKED_AS`, `CURSOR_CLI_MODE`, `CURSOR_CLI` and `CURSOR_AGENT_SOCKET`.
A nonempty `CURSOR_AGENT_SOCKET` identifies Cursor Cloud. An empty socket is treated as absent.
The Cloud Agent marker takes precedence over the CLI and Desktop markers.

| Environment | Marker | Sent label | Source |
| --- | --- | --- | --- |
| Cloud Agent | Nonempty `CURSOR_AGENT_SOCKET` | `cloud` | [Cursor documentation](https://cursor.com/docs/cloud-agent/identity#mint-a-token) and classification test fixture |
| CLI | `CURSOR_INVOKED_AS=agent` or `cursor-agent` | `cli` | Classification test fixtures |
| Desktop | `CURSOR_INVOKED_AS` unset and `CURSOR_CLI_MODE=local` | `desktop` | Classification test fixture |

```mermaid
flowchart LR
    S{CURSOR_AGENT_SOCKET nonempty?}
    S -->|yes| CL["cloud"]
    S -->|no| I{CURSOR_INVOKED_AS}
    I -->|agent or cursor-agent| C["cli"]
    I -->|set to another value| U["unrecognized"]
    I -->|unset| M{CURSOR_CLI_MODE}
    M -->|local| D["desktop"]
    M -->|set to another value| U
    M -->|unset| P{CURSOR_CLI present?}
    P -->|yes| U
    P -->|no| A["Omit header"]
```

## GitHub Copilot

Client `github-copilot`. Local markers `AI_AGENT` and `COPILOT_CLI`.

| Environment | Marker | Sent label | Source |
| --- | --- | --- | --- |
| Standalone CLI | `AI_AGENT` unset and `COPILOT_CLI=1` | `cli` | macOS hook |
| Desktop | `AI_AGENT=github_copilot_app_agent` | `desktop` | macOS hook with `COPILOT_CLI=1` also present |
| VS Code | `AI_AGENT=github_copilot_vscode_agent` | `vscode` | macOS runtime process. Successful hook confirmation pending. |

The Desktop marker is sufficient on its own. Known Copilot host markers take precedence over CLI markers. A request without `AI_AGENT` and with `COPILOT_CLI=1` is `cli`. For other combinations, a `github_copilot_` prefix or a nonempty `COPILOT_CLI` identifies the `copilot` family. If either marker exists without identifying Copilot, the label is `unrecognized`. When both markers are absent, the sender omits the header.

```mermaid
flowchart LR
    A{"Known AI_AGENT host?"}
    A -->|VS Code| V["vscode"]
    A -->|Desktop| D["desktop"]
    A -->|no| E{"AI_AGENT unset and COPILOT_CLI equals 1?"}
    E -->|yes| C["cli"]
    E -->|no| F{"github_copilot_ prefix or nonempty COPILOT_CLI?"}
    F -->|yes| G["copilot"]
    F -->|no| P{"Either marker present?"}
    P -->|yes| U["unrecognized"]
    P -->|no| M["Omit header"]
```
