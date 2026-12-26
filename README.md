<div align="center">

<picture>
  <img alt="agy-mcp — Your Windows & Antigravity CLI bridge for MCP" src="assets/banner.svg" width="100%">
</picture>

<br />

[Quick Start](#quick-start) • [Architecture](#architecture) • [Features](#features) • [60 MCP Tools](#60-mcp-tools) • [Agent Setup Prompt](#agent-guided-setup-prompt) • [Multi-Account](#multi-account-scaling-optional) • [Security](#security--kill-switch)

<br />

[![Windows CI](https://github.com/abhishek-godara/agy-mcp/actions/workflows/ci.yml/badge.svg)](https://github.com/abhishek-godara/agy-mcp/actions/workflows/ci.yml)
[![Release](https://img.shields.io/badge/release-v3.0.0-brightgreen.svg)](https://github.com/abhishek-godara/agy-mcp/releases)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![MCP Tools](https://img.shields.io/badge/MCP%20tools-60-6366f1.svg)](#60-mcp-tools)
[![Node.js](https://img.shields.io/badge/node-%3E%3D20-339933.svg)](https://nodejs.org/)
[![Platform](https://img.shields.io/badge/platform-Windows%2011-0078D6.svg)](#requirements)

</div>

> [!CAUTION]
> **Responsible & Local-Only Use:** `agy-mcp` bridges MCP clients directly to your Windows desktop, shell, filesystem, and Antigravity CLI sessions. Run it only on machines you own, protect your tunnel and `.env` credentials, and use the built-in physical kill switch (`kill-switch.ps1`) whenever you want to halt remote execution immediately.

**`agy-mcp`** is a TypeScript Model Context Protocol (MCP) server that connects both **local stdio MCP clients** (Claude Desktop, Cursor, VS Code, Gemini CLI, Codex) and **remote Streamable HTTP + OAuth 2.1 clients** (such as Gemini Web) directly to your Windows 11 workstation and **Antigravity CLI (`agy`)**.

It works out of the box with a **single Windows account (`AGY_PROFILE_COUNT=1`)** on either a single monitor or multi-monitor setup, and scales cleanly to **multiple parallel Antigravity CLI accounts** via WSL when you want multi-agent orchestration.

---

## Architecture

```mermaid
flowchart LR
    Client["Gemini Web / Remote MCP Client"]
    Auth["OAuth 2.1 + PKCE<br/>&amp; Client Access Control"]
    Bridge["agy-mcp Server<br/>(Node.js / TypeScript)"]
    CLI["Antigravity CLI<br/>Live Terminals &amp; Async Jobs"]
    GUI["Windows GUI Engine<br/>UIA + Sub-10ms CDP"]
    Win["Windows Host<br/>Files, Git, Shell, Kill Switch"]

    Client <-->|Streamable HTTP / HTTPS| Auth
    Auth <--> Bridge
    Bridge <--> CLI
    Bridge <--> GUI
    Bridge <--> Win
```

---

## Features

| Capability | What `agy-mcp` Does |
| --- | --- |
| **Live Antigravity CLI Control** | Launch persistent visible `agy` terminals, send prompts or live slash commands (`/effort`, `/model`, `/plan`, `/swarm`, `/compact`), and run async `agy -p` jobs with real-time status & cancellation. |
| **Fast Windows GUI Automation** | Control native Win32/WPF/Qt apps via Windows UI Automation (UIA) and Chromium/Electron apps (Chrome, Edge, VS Code, Antigravity) via sub-10ms Chrome DevTools Protocol (CDP), plus multi-step `agy_gui_batch` workflows. |
| **Safe Desktop & Filesystem Control** | Bounded file reads/writes, PowerShell/CMD execution with timeouts, clipboard access, window snapping/tiling, and process management — with `C:\Windows`, `Program Files`, and credential directories blocked. |
| **Git & Worktree Orchestration** | Create projects, inspect status/diffs, switch branches, and spin up isolated Git worktrees inside your allowed workspace root. |
| **Antigravity Config Management** | Manage `agy` settings, models, skills, rules, lifecycle hooks, custom agents, and nested MCP servers directly through tools. |
| **Defense-in-Depth Security** | OAuth 2.1 + PKCE, per-client folder restrictions, local audit logs, and an emergency physical kill switch (`kill-switch.ps1`) that remote agents cannot override. |

---

## Requirements

- **OS:** Windows 11 (single-monitor and multi-monitor supported)
- **Runtime:** [Node.js 20+](https://nodejs.org/) (`>=20.0.0`)
- **CLI:** [Antigravity CLI (`agy`)](https://antigravity.google/) installed and authenticated on Windows
- **Optional (for remote Gemini Web access):** [Tailscale Funnel](https://tailscale.com/kb/1223/funnel) or another HTTPS reverse proxy pointing to the local MCP port

---

## Quick Start

### Option A: Local MCP Clients via `npx` (Zero-Clone, Recommended)

Run the built-in setup command to detect and configure **Claude Desktop, Cursor, VS Code, Gemini CLI, and Codex** automatically (creates timestamped backups before modifying existing files):

```powershell
npx -y agy-mcp setup
```

Want to preview the generated configurations without touching any files?

```powershell
npx -y agy-mcp setup --dry-run
```

Or paste the minimal stdio snippet into your MCP client config manually:

```json
{
  "mcpServers": {
    "agy-mcp": {
      "command": "npx",
      "args": ["-y", "agy-mcp"]
    }
  }
}
```

When launched via `npx -y agy-mcp` (or `agy-mcp serve --transport stdio`), the server:
- Runs over **stdio** with `stdout` reserved exclusively for MCP JSON-RPC frames and structured logs on `stderr`.
- Automatically enables local single-user admin access without OAuth tokens.
- Stores runtime data and audit logs in `%LOCALAPPDATA%\agy-mcp` when `DATA_DIR` / `AUDIT_LOG_DIR` are unset.
- Compiles the native Windows GUI helper (`agy-gui-helper.exe`) into the user data directory on demand if not already present.

### Option B: Remote HTTP + OAuth 2.1 Bridge (Gemini Web / Multi-Client)

To run the remote Streamable HTTP server with OAuth 2.1 + PKCE and per-client ACLs:

```powershell
npx -y agy-mcp serve --transport http
```

Or clone the repository to use the PowerShell launcher and tunnel scripts:

```powershell
git clone https://github.com/abhishek-godara/agy-mcp.git
cd agy-mcp
npm install
npm test
Copy-Item .env.example .env
```

Edit `.env` and set your workspace root and single-account default:

```env
ALLOWED_WORKSPACE_ROOT=D:\projects
AGY_PROFILE_COUNT=1
```

Start the HTTP bridge:

```powershell
.\start-bridge.ps1
```

> [!TIP]
> **Using CDP acceleration?** Launch Antigravity with remote debugging enabled via `.\launch-antigravity-cdp.ps1` for sub-10ms DOM inspection and prompt submission.

Point your Streamable HTTP MCP client (such as Gemini Web custom MCP connectors) to your HTTPS bridge endpoint (e.g. `https://<your-tunnel-host>/mcp`) and complete the OAuth 2.1 + PKCE consent prompt.

---

## Agent-Guided Setup Prompt

Want your coding agent (**Antigravity CLI**, **Claude Code**, **Cursor**, or **Codex**) to inspect your Windows machine, check prerequisites, and walk you through either single-account or multi-account WSL setup automatically?

<details>
<summary><strong>Click to expand the copy-paste setup prompt</strong></summary>

```text
You are helping me set up `agy-mcp` (https://github.com/abhishek-godara/agy-mcp) on my Windows machine.

Before making any changes, inspect my environment and report back concisely:
1. Check Windows version, Node.js version (need >= 20), PowerShell version, Git, and whether `agy --version` works.
2. Check how many monitors I have and whether I want single-account Windows (`AGY_PROFILE_COUNT=1`) or multi-account scaling via WSL (`scripts/setup-wsl-agy-users.ps1`).
3. Inspect `.env.example`, `start-bridge.ps1`, and `package.json` in this repository.
4. Check if Tailscale (or another HTTPS tunnel) is available if I want to connect Gemini Web remotely.

After running those read-only checks, present a short checklist of what is already ready vs. what needs attention, recommend the cleanest setup path for my machine, and ask for my confirmation before modifying `.env`, installing dependencies, or configuring WSL users.
```

</details>

---

## 60 MCP Tools

<details>
<summary><strong>Antigravity CLI &amp; Orchestration (10 tools)</strong></summary>

| Tool | Purpose |
| --- | --- |
| `health_check` | Check `agy` CLI version, active/queued jobs, workspace root, and config paths |
| `agy_cli_info` | Query live `agy` version, models, agents, saved conversations, terminals, and display screens |
| `agy_cli_launch_terminal` | Open or reuse a persistent visible `agy` terminal window per profile slot |
| `agy_cli_prompt_terminal` | Send prompts, live slash commands (`/effort`, `/model`, `/plan`, `/swarm`), or hotkeys |
| `agy_cli_pool` | Coordinate multiple Antigravity CLI account slots |
| `agy_cli_access_control` | Manage client roles, folder restrictions, enforcement mode, and audit logs |
| `start_agent_task` | Launch an async non-interactive `agy -p` job inside `ALLOWED_WORKSPACE_ROOT` |
| `get_task_status` | Poll status, duration, log tail, summary, and exit code for an async job |
| `list_tasks` | List running, queued, and recent async jobs |
| `cancel_task` | Terminate a queued or running async job and its process tree |

</details>

<details>
<summary><strong>Windows GUI Automation — UIA &amp; CDP (13 tools)</strong></summary>

| Tool | Purpose |
| --- | --- |
| `agy_gui_list_windows` | List visible top-level windows and multi-monitor display geometry |
| `agy_gui_focus_window` | Focus, restore, maximize, minimize, or move/resize any target window |
| `agy_gui_screenshot` | Capture a live window or full multi-monitor desktop screenshot |
| `agy_gui_inspect_ui` | Inspect interactive UI controls via compact UIA tree or CDP DOM |
| `agy_gui_ui_action` | Invoke, toggle, select, expand/collapse, focus, set text, or click a UIA control |
| `agy_gui_find_and_act` | Scroll, locate, and act on a UI element in a single local call |
| `agy_gui_mouse` | Click, double-click, right-click, move, drag, or scroll inside a window or desktop |
| `agy_gui_keyboard` | Type Unicode text, paste multi-line text, or press hotkey chords |
| `agy_gui_send_prompt` | Send a prompt into Antigravity or any chat/input box via CDP or native paste |
| `agy_gui_open_and_prompt` | Navigate to a target/URL, wait for input readiness, and submit a prompt in one call |
| `agy_gui_wait_and_capture` | Wait for UI progress and capture a fresh screenshot + optional UI summary |
| `agy_gui_batch` | Execute 1–25 sequential GUI steps inside a single local call |
| `agy_gui_cdp` | Sub-10ms Chrome DevTools Protocol control for Chromium/Electron apps |

</details>

<details>
<summary><strong>Windows Desktop, Filesystem &amp; Shell (12 tools)</strong></summary>

| Tool | Purpose |
| --- | --- |
| `win_system_info` | CPU, RAM, disk space, monitor geometry, foreground window, and kill-switch status |
| `win_window_manage` | Snap, tile, move across monitors, resize, minimize/maximize, or close windows |
| `win_app_launch` | Launch desktop apps by alias (`chrome`, `code`, `antigravity`, `pwsh`, etc.) or path |
| `win_process_list` | List running Windows processes sorted by memory usage |
| `win_process_kill` | Terminate a process by PID or name (supports tree kill) |
| `win_fs_list` | List directories or recursively search files across allowed drives |
| `win_fs_read` | Read bounded UTF-8 file contents (blocks system and credential folders) |
| `win_fs_write` | Create, append, or overwrite UTF-8 files on allowed paths |
| `win_fs_manage` | Create folders, copy, move, delete, zip, or unzip files safely |
| `win_shell_exec` | Execute PowerShell or CMD commands with working-directory containment and timeout |
| `win_clipboard` | Read, set, or clear Unicode text in the Windows clipboard |
| `win_safety_control` | Inspect kill-switch state or trigger an immediate emergency pause |

</details>

<details>
<summary><strong>Git, Projects &amp; Worktrees (8 tools)</strong></summary>

| Tool | Purpose |
| --- | --- |
| `list_projects` | List project directories inside `ALLOWED_WORKSPACE_ROOT` |
| `create_project` | Create a new project directory with optional Git initialization |
| `git_status` | Concise branch tracking info and porcelain working-tree status |
| `git_diff` | Bounded working-tree or staged diff |
| `git_checkout` | Switch to an existing branch or create and checkout a new branch |
| `list_worktrees` | List all Git worktrees for a project |
| `create_worktree` | Create a new Git worktree validated inside `ALLOWED_WORKSPACE_ROOT` |
| `remove_worktree` | Remove an existing Git worktree safely |

</details>

<details>
<summary><strong>Antigravity Settings, Skills, Rules, Hooks &amp; MCP Config (17 tools)</strong></summary>

| Tool | Purpose |
| --- | --- |
| `get_settings` / `update_model_or_mode` | Read or update Antigravity CLI model and agent mode settings |
| `list_skills` / `add_or_update_skill` / `remove_skill` | Manage global or project `SKILL.md` definitions |
| `list_rules` / `add_or_update_rule` / `remove_rule` | Manage global or project markdown rules |
| `list_hooks` / `add_hook` / `remove_hook` | Manage lifecycle hooks |
| `list_custom_agents` / `add_or_update_custom_agent` / `remove_custom_agent` | Manage custom agent definitions |
| `list_mcp_servers` / `add_mcp_server` / `remove_mcp_server` | Manage stdio and Streamable HTTP MCP server entries |

</details>

---

## Multi-Account Scaling (Optional)

By default, `agy-mcp` runs with `AGY_PROFILE_COUNT=1` using your native Windows `agy` account — no WSL required.

If you have multiple Antigravity CLI accounts and want to dispatch parallel agents from one orchestrator:

1. Run the parameterized WSL setup helper:
   ```powershell
   .\scripts\setup-wsl-agy-users.ps1
   ```
2. Set `AGY_PROFILE_COUNT` and `AGY_PROFILES` in `.env` (see `.env.example` for the exact schema).
3. Use `agy_cli_pool` and `agy_cli_launch_terminal` to coordinate parallel sessions across accounts.

> [!NOTE]
> **Single-monitor users:** You don't need a second screen. `agy-mcp` works cleanly on a single monitor — terminals open in normal Windows tabs/windows, and `restore_focus=true` returns keyboard focus to your active window after sending prompts.

---

## Security & Kill Switch

- **Emergency Kill Switch:** Run `.\kill-switch.ps1` locally (or call `win_safety_control`) to immediately pause remote execution. Remote clients **cannot** resume a paused kill switch — resuming requires local physical access.
- **Filesystem Containment:** `C:\Windows`, `Program Files`, and browser/credential folders are hard-blocked across filesystem tools.
- **OAuth 2.1 + PKCE & Audit Trail:** Remote clients authenticate via OAuth 2.1 + PKCE, and tool invocations are logged locally for review.

See [SECURITY.md](SECURITY.md) for full details and vulnerability reporting instructions.

---

## Contributing & License

Contributions, bug reports, and feature ideas are welcome! Check [CONTRIBUTING.md](CONTRIBUTING.md) before opening a PR.

Licensed under the [MIT License](LICENSE).
