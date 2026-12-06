# AGYMCP v3.0.0 ("Open Grid")

Remote Streamable HTTP **Model Context Protocol (MCP)** server with **OAuth 2.1 + PKCE (`S256`)** that bridges **Google Antigravity CLI (`agy`)**, **Antigravity Desktop**, **1..N isolated multi-account terminal pools**, and **Windows UI Automation / CDP / Workspace control** to remote AI clients (`gemini.google.com`, `gemini.google.com/devmode`, or any Streamable HTTP MCP client).

- **60 MCP Tools** across CLI orchestration, async agent jobs, Git/worktrees, Antigravity customizations, Chromium/Electron CDP, Windows UIA/input automation, and guarded OS/filesystem controls.
- **Zero WSL2 Required Out of the Box**: Defaults to `AGY_PROFILE_COUNT=1` (Windows `primary` profile only) for a 60-second single-profile start, and scales elastically to **1..N isolated profiles** (`AGY_PROFILE_COUNT=N` or custom `AGY_PROFILES=primary,work,client-a`) when you want parallel accounts or automatic quota failover.
- **Aegis Security Model (v2.1.0)**: Hardened OAuth 2.1 + PKCE, Host/proxy DNS-rebinding defense, per-client role & folder ACLs (`role="admin"` vs `role="restricted"`), strict visible execution, credential/OS path blocks, immutable JSONL audit/exchange logs, and a hardware-local kill switch.
- **Prism Modular Architecture (v2.2.0)**: Decomposed ES module codebase (`src/tools/agy-cli/`, `src/oauth/`, `src/security/`, `src/http/`, `src/jobs/`, `src/utils/`) paired with a compiled native .NET Windows GUI helper (`dist/native/agy-gui-helper.exe`).

---

## 60-Second Single-Profile Quick Start (`AGY_PROFILE_COUNT=1`)

Out of the box, AGYMCP runs with **1 native Windows profile (`primary`)** and **no WSL2 setup**.

### Prerequisites (Windows 11)

1. **Node.js >= 20 LTS** (`node -v`)
2. **Git for Windows** (`git --version`)
3. **Google Antigravity CLI (`agy`)** — signed in once on Windows (`agy` / auto-detected at `%USERPROFILE%\.gemini\bin\agy.exe`, or set `AGY_BIN` in `.env`)
4. **Tunnel CLI** (pick one when connecting from Gemini Web):
   - **Cloudflare Quick/Named Tunnel**: `winget install --id Cloudflare.cloudflared`
   - **Tailscale Funnel** *(recommended for a permanent free HTTPS URL)*: `winget install --id Tailscale.Tailscale`

### Install, Build & Start

```powershell
git clone https://github.com/your-org/agy-mcp.git
cd agy-mcp
npm install
npm run build
.\start-bridge.ps1
```

On first run, `.\start-bridge.ps1`:
1. Bootstraps `.env` from `.env.example` with `AGY_PROFILE_COUNT=1`, sets `ALLOWED_WORKSPACE_ROOT` to your chosen folder, and generates a random 64-hex `OAUTH_APPROVAL_SECRET`.
2. Locks `.env` and `data/` permissions to your Windows user (`icacls`).
3. Builds and starts the local MCP server on `http://127.0.0.1:3000` and opens your configured tunnel (`-QuickTunnel` default, `-Tailscale`, `-TunnelName <name>`, or `-NoTunnel` for local-only testing).

### Connect from Gemini or MCP Inspector

- **Gemini Connected Apps (`gemini.google.com`)**: **Settings -> Connected Apps -> Custom apps**, enter `https://<your-tunnel-host>/mcp`, and approve the `/oauth/authorize` consent prompt with `OAUTH_APPROVAL_SECRET` from `.env`.
- **Gemini DevMode (`gemini.google.com/devmode`)**: Add your `https://<your-tunnel-host>/mcp` URL, authorize via OAuth 2.1 + PKCE, and test `health_check` or `list_projects`.
- **Local MCP Inspector**:
  ```powershell
  .\start-bridge.ps1 -NoTunnel
  npx --yes @modelcontextprotocol/inspector
  ```
  Select **Streamable HTTP** -> `http://127.0.0.1:3000/mcp` -> **Connect**.

---

## Agent-Guided Setup & Multi-Account Scaling Prompt

Want your AI coding agent to inspect your PC, pick the safest configuration, and set up either a 1-profile bridge or an N-profile multi-account pool for you?

We recommend **Antigravity CLI / IDE (`agy`)** for the smoothest native experience (this also works great with **Claude Code**, **Cursor**, or **Gemini CLI**):

1. Clone this repository and open the folder in your coding agent:
   ```powershell
   git clone https://github.com/your-org/agy-mcp.git
   cd agy-mcp
   agy
   ```
2. Paste the prompt below directly into your agent. It inspects your machine read-only first, recommends the right profile count and tunnel mode, asks for your confirmation, and verifies the build and tests before finishing.

```text
Inspect this repository (`README.md`, `.env.example`, `start-bridge.ps1`, `scripts/setup-wsl-agy-users.ps1`, `scripts/manage-access.ps1`, `src/config.ts`) and audit my Windows machine READ-ONLY first before changing anything:

1. Environment & Hardware Audit (read-only):
   - Windows version/edition and PowerShell version
   - Node.js (`node -v`, require >= 20), npm, and Git (`git --version`)
   - Google Antigravity CLI (`agy --version`, `agy models`, binary path) and Antigravity Desktop path (`Antigravity.exe`)
   - Physical monitors & resolutions (identify primary vs secondary monitor for `AGY_TERMINAL_MONITOR`)
   - System RAM (total and available GB)
   - WSL2 availability (`wsl --status`, installed distros, whether Ubuntu and Linux users already exist)
   - Tunnel CLIs available (`tailscale`, `cloudflared`) and whether Tailscale Funnel or a Cloudflare tunnel is already configured

2. Ask me for my preferences before editing or provisioning anything:
   - How many Gemini / Antigravity accounts I want connected (`1` for Windows-only zero-WSL quick start, or `N` isolated profiles using `AGY_PROFILE_COUNT=N` or custom names like `AGY_PROFILES=primary,work,client-a`)
   - Which canonical workspace root (`ALLOWED_WORKSPACE_ROOT`) and optional workload lanes (`AGY_ACCOUNT_LANES`) I want
   - Which tunnel option I prefer: Tailscale Funnel (permanent `https://<node>.<tailnet>.ts.net`), Cloudflare Named Tunnel, Cloudflare Quick Tunnel, or local-only (`-NoTunnel`)
   - Whether I want single-admin open local access or multi-client role/folder ACLs (`AGY_ENFORCE_CLIENT_ACLS`)

3. Propose a concrete setup plan based on my RAM, monitors, and account count, and WAIT for my explicit confirmation.

4. After I confirm:
   - Install dependencies and verify `npm install`, `npm run build`, `npx tsc --noEmit --noUnusedLocals --noUnusedParameters`, and `npm test`
   - Create/update `.env` safely (generating a strong `OAUTH_APPROVAL_SECRET` if unset, without overwriting existing secrets unless confirmed)
   - If I chose N > 1 profiles, run `.\scripts\setup-wsl-agy-users.ps1` with `-Count <N>` or `-Users <names>`, then run `-Status` and offer `-OpenLoginWindows` so I can sign each profile into its own Google account once
   - Verify local startup with `.\start-bridge.ps1 -NoTunnel` (`GET /healthz` and `GET /.well-known/oauth-authorization-server`), verify tunnel readiness if chosen, and walk me through approving my first OAuth client (Main Admin) and testing `health_check`.
```

---

## Manual Multi-Profile Setup (Human Guide)

AGYMCP scales cleanly from **1 profile to any number `N` of isolated Antigravity CLI profiles** on a single Windows PC.

> *Author note: I have personally used and tested multi-profile setups in daily workflows, and you can scale to as many profiles as you want—limited only by your Antigravity/Gemini accounts and system RAM, because idle profiles remain completely closed at **0 MB RAM** until claimed.*

### How Profile Resolution Works (`src/config.ts` & `pool-state.ts`)

1. **`AGY_PROFILE_COUNT`** *(default: `1`)*:
   - `AGY_PROFILE_COUNT=1` -> `{ primary: windows }` (Windows host only, zero WSL2).
   - `AGY_PROFILE_COUNT=N` -> `primary` on Windows + `agy2 .. agyN` as isolated WSL2 Linux users.
2. **`AGY_PROFILES`** *(optional comma-separated custom names)*:
   - Example: `AGY_PROFILES=primary,work,client-a`
   - The first profile (or `primary` if listed) runs on Windows; every additional name runs as an isolated WSL2 Linux user in `AGY_WSL_DISTRO` (`Ubuntu` default) with its own `$HOME/.gemini` and `0600` `gnome-keyring`.
   - If you also set `AGY_PROFILE_COUNT` higher than the number of custom names, remaining slots auto-fill as `agy<k>`.
3. **`AGY_ACCOUNT_PROFILES`** *(optional explicit override map, full backward compatibility)*:
   - Shorthand or JSON format when you want custom distros, Linux usernames, or WSL binary paths per profile:
     `AGY_ACCOUNT_PROFILES=primary=windows;work=wsl:Ubuntu:work;client-a=wsl:Ubuntu-24.04:client-a`
4. **`AGY_WSL_ACCOUNTS`** *(backward-compatibility alias)*:
   - Comma-separated WSL account names (e.g. `agy2,agy3`) or count alongside Windows `primary`.
5. **`AGY_ACCOUNT_LANES`** *(optional folder-to-profile & reserve routing)*:
   - Route specific project directories to dedicated profile pools and hold `reserve` profiles at 0 MB RAM until primary lane slots are busy or hit quota:
     ```dotenv
     AGY_ACCOUNT_LANES=dev:accounts=primary,work|folders=C:\Projects\app-a,C:\Projects\app-b;research:accounts=agy3,agy4|folders=C:\Projects\experiments;reserve:accounts=agy5,agy6
     ```

### Provisioning `N` Profiles with `setup-wsl-agy-users.ps1`

1. **Provision numeric pool (`primary` + `agy2..agyN`)**:
   ```powershell
   # Example: 4 total profiles (1 Windows + 3 WSL2 Ubuntu users)
   .\scripts\setup-wsl-agy-users.ps1 -Count 4
   ```
   *(Run from an Administrator PowerShell on first-time WSL2 setup if Windows needs to enable `Microsoft-Windows-Subsystem-Linux` / `VirtualMachinePlatform`, then reboot once if prompted and re-run.)*

2. **Or provision custom named profiles (`primary` + named WSL2 users)**:
   ```powershell
   .\scripts\setup-wsl-agy-users.ps1 -Users work,client-a
   ```
   This updates `.env` with `AGY_PROFILE_COUNT=3`, `AGY_PROFILES=primary,work,client-a`, `AGY_WSL_DISTRO=Ubuntu`, and `AGY_ACCOUNT_PROFILES`, installs `dbus-x11`, `libsecret-1-0`, and `gnome-keyring` (unlocked via per-user `0600 ~/.config/agy-keyring.pass`), and installs `agy` inside each Linux user's `$HOME/.local/bin`.

3. **Check login status & sign into separate Google accounts**:
   ```powershell
   .\scripts\setup-wsl-agy-users.ps1 -Status
   .\scripts\setup-wsl-agy-users.ps1 -Status -OpenLoginWindows
   ```
   `-OpenLoginWindows` opens tabs ONLY for accounts that still need OAuth login. `agy_cli_pool(action="status")` also inspects CLI logs and warns if two profile slots accidentally signed into the same email (`duplicate_email_warnings`).

4. **Recommended WSL2 filesystem isolation (`/etc/wsl.conf`)**:
   Inside your WSL distro (`/etc/wsl.conf`), enable per-user mount permissions so Windows files are not world-readable across Linux users:
   ```ini
   [automount]
   options = "metadata,umask=077"
   ```

### Multi-Window Auto-Tiling & Quota Failover

- **Auto-tiling across your target monitor** (`AGY_TERMINAL_MONITOR=secondary` by default):
  - `1` window -> `maximize`
  - `2` windows -> `left` / `right`
  - `3` windows -> `top_left` / `top_right` / `bottom_left`
  - `4` windows -> 4 quadrants (`top_left`, `top_right`, `bottom_left`, `bottom_right`)
  - `5+` windows -> slots 1–4 stay tiled behind and window `5+` opens `maximize` on top
- **Quota failover (`429` / `RESOURCE_EXHAUSTED`)**:
  Call `agy_cli_pool(action="failover")` (or `agy_cli_launch_terminal(failover=true)`). AGYMCP cleanly kills and closes the exhausted terminal window (0 RAM), puts that slot in cooldown (`AGY_ACCOUNT_COOLDOWN_MINUTES=300`), and launches the next free lane or reserve profile in the same workspace.

---

## Tunnel & Connectivity Options

Configure via `.env` (`PUBLIC_BASE_URL`, `TUNNEL_MODE`, `CLOUDFLARE_TUNNEL_NAME`) or `.\start-bridge.ps1` flags:

| Mode | Command | When to Use |
| --- | --- | --- |
| **Cloudflare Quick Tunnel** | `.\start-bridge.ps1 -QuickTunnel` | Instant testing with ephemeral `https://*.trycloudflare.com` (keep `PUBLIC_BASE_URL=http://127.0.0.1:3000` so OAuth metadata adapts dynamically) |
| **Tailscale Funnel** *(Recommended)* | `.\start-bridge.ps1 -Tailscale` | Permanent `https://<node>.<tailnet>.ts.net` URL with valid TLS and no custom domain (`tailscale funnel --bg 3000` once as Admin; auto-selected when `PUBLIC_BASE_URL` ends in `.ts.net`) |
| **Cloudflare Named Tunnel** | `.\start-bridge.ps1 -TunnelName agy-mcp` | Custom domain (`PUBLIC_BASE_URL=https://agy.example.com`) |
| **Local HTTP Only** | `.\start-bridge.ps1 -NoTunnel` | Local MCP Inspector / loopback clients (`http://127.0.0.1:3000/mcp`) |

---

## Aegis Security Model (v2.1.0)

AGYMCP is hardened fail-closed for exposing a local Windows workstation over an HTTPS tunnel:

1. **OAuth 2.1 + PKCE (`S256` Required)**:
   - Supports RFC 8414 / RFC 9728 metadata discovery, RFC 7591 Dynamic Client Registration (`/oauth/register`, controllable via `OAUTH_ALLOW_DCR`, `OAUTH_DCR_ACCESS_TOKEN`, `OAUTH_MAX_DCR_CLIENTS`), and pre-registered static clients (`OAUTH_STATIC_CLIENT_ID`, `OAUTH_STATIC_CLIENT_SECRET`, `OAUTH_STATIC_REDIRECT_URIS`).
   - Salted `scrypt` client-secret hashing, 5-attempt `/oauth/authorize` approval lockout, refresh-token rotation with family revocation on reuse, and strict `Mcp-Session-Id` client-ID ownership binding (HTTP `403` on cross-client replay).
   - Host-header & proxy validation (`TRUSTED_PROXY_IPS`, `ALLOWED_TUNNEL_HOSTS`) blocks DNS rebinding and untrusted `X-Forwarded-Host` spoofing.
2. **Main Admin vs. Folder-Sandboxed Client ACLs**:
   - `AGY_ENFORCE_CLIENT_ACLS=true` and `defaultPolicy: "first_admin_restrict_others"` by default.
   - `role="admin"` (Main Admin) holds full bridge/OS/GUI/pool permissions and assigns restricted clients via `/oauth/authorize`, `agy_cli_access_control`, or `.\scripts\manage-access.ps1`.
   - `role="restricted"` clients are locked to assigned `allowedFolders` and optional `allowedAccounts`/`assignedAccount`, forced into `--sandbox` with `skip_permissions=false`, restricted from dangerous slash commands/hotkeys, and denied OS shell/GUI/admin tools.
3. **Strict Visible Mode, Guardrails & Local Kill Switch**:
   - `AGY_STRICT_VISIBLE_MODE=true` disables hidden headless `start_agent_task` execution so work stays visible in tiled terminal windows.
   - Blocks `C:\Windows`, `Program Files`, `~/.ssh`, `~/.aws`, `~/.azure`, `~/.gnupg`, `~/.kube`, `~/.docker`, browser profiles, `DATA_DIR`, `AUDIT_LOG_DIR`, `GEMINI_HOME_DIR`, and `.env` across filesystem/shell/launch tools.
   - Rejects `.cmd`/`.bat` shims (`agy.exe` required), uses Win32 `ProcessStartInfo` quoting, enforces Zip-Slip & symlink/reparse checks, redacts secrets (`AIza`, `ya29.`, JWTs, PEMs, `sk-`, etc.) in tool outputs and logs, and keeps CDP locked to loopback (`127.0.0.1` / `::1`).
   - **Emergency Kill Switch**: Pause remotely via `win_safety_control(action="pause")` or locally via `.\kill-switch.ps1 -Pause` / tray hotkey `Ctrl+Alt+K` (`.\kill-switch.ps1 -Tray`). Remote agents **cannot** unpause — resume requires local `.\kill-switch.ps1 -Resume`.
   - Immutable daily JSONL trails in `logs/audit-YYYY-MM-DD.jsonl` and `logs/exchanges-YYYY-MM-DD.jsonl`.

---

## Prism Modular Architecture (v2.2.0)

```text
src/
  index.ts                      # HTTP server lifecycle & graceful shutdown
  app.ts                        # Express app, OAuth middleware, /mcp StreamableHTTP transport & session map
  config.ts                     # Zod-validated env config & 1..N profile / lane resolution
  mcp-server.ts                 # McpServer factory, AsyncLocalStorage caller context, OpenAPI schema sanitizer
  http/
    security-middleware.ts      # Trusted proxy, Host/tunnel allowlist, CORS, IP key extraction
  oauth/
    provider.ts                 # OAuth 2.1 + PKCE token/code lifecycle & rotation
    router.ts                   # /oauth/* & /.well-known/* endpoints + rate limiting
    store.ts                    # Atomic oauth-store.json persistence & scrypt secret hashing
    consent-views.ts            # HTML approval consent UI (with optional ACL folder/account assignment)
    types.ts
  security/
    access-policy.ts            # Client roles, folder/account ACLs & access-policy.json lock
    audit-log.ts                # Daily JSONL audit & prompt-exchange logging
    caller-context.ts           # AsyncLocalStorage request identity binding
    guardrails.ts               # Path confinement, shell command inspection, kill switch, guarded runner
  jobs/
    manager.ts                  # Async `agy -p` job queue & process-tree cancellation
    quota.ts                    # Quota / 429 / RESOURCE_EXHAUSTED detectors
    ring-buffer.ts              # Bounded log ring buffer
    types.ts
  tools/
    agy-cli-tools.ts            # 5 visible CLI & multi-profile pool MCP tools
    agy-cli/
      types.ts                  # Session, pool & runtime schemas
      wsl.ts                    # WSL sanitization, Windows->WSL path & arg translation
      parsers.ts                # Model/effort normalization, in-session switcher, quota/email/CLI parsers
      launcher-script.ts        # Safe PowerShell ProcessStartInfo launcher & trustedWorkspaces pre-seeding
      window-delivery.ts        # Input mutex, auto-tiling, child PID checks, masked log tails, exchange audit
      pool-state.ts             # Pool lock, leases, lane affinity, failover, 0-RAM retirement
      launch-orchestrator.ts    # Account selection, same-window reuse vs fresh launch
      tool-handlers.ts          # Handlers for prompt, info, pool & access control
    agent-tools.ts              # 4 async headless job tools
    config-tools.ts             # 17 Antigravity settings, MCP, hooks, skills, agents & rules tools
    git-tools.ts                # 6 Git & worktree tools (with hook/fsmonitor safety flags)
    gui-tools.ts                # 13 UIA, input & CDP GUI automation tools
    cdp-client.ts               # WebSocket CDP RPC client (loopback-enforced)
    cdp-dom-scripts.ts          # Shadow-DOM & iframe collector scripts
    health-tools.ts             # 1 health diagnostics tool
    project-tools.ts            # 2 workspace project tools
    windows-tools.ts            # 12 Windows app, window, shell, process, FS, clipboard, sysinfo & safety tools
    tool-result.ts              # Shared MCP JSON/error/screenshot response helpers
  utils/
    async-lock.ts               # Promise-chain mutex factory
    fs-safe.ts                  # Atomic writes, symlink-safe .bak backups, icacls/chmod 0600, path checks
    logger.ts                   # Structured stderr JSON logger & secret redaction
    patterns.ts                 # Shared account/WSL regexes & list parsers
    process-kill.ts             # Cross-platform / taskkill /T /F process-tree cleanup
native/
  AgyGuiHelper.cs               # Compiled to dist/native/agy-gui-helper.exe (Win32, UIA, SendInput, GDI+)
scripts/
  build-gui-helper.mjs          # Compiles native/AgyGuiHelper.cs with .NET Framework csc.exe
  setup-wsl-agy-users.ps1       # 1..N profile provisioning, keyring setup & -Status / -OpenLoginWindows
  manage-access.ps1             # CLI admin/restricted ACL manager & JSONL log viewer
```

---

## MCP Tool Reference (60 Tools)

### Health & Diagnostics (1)
- `health_check`: Checks `agy --version`, `agyBin`, `killSwitchPaused`, `auditLogDir`, CDP availability/ports, `allowedWorkspaceRoot`, job counts, and Antigravity config path existence (returns a minimal scrubbed payload to restricted callers).

### Visible Antigravity CLI & Multi-Profile Pool Control (5)
- `agy_cli_launch_terminal`: Launches or reuses a persistent visible `AGY-CLI-<account>` terminal window on `AGY_TERMINAL_MONITOR` (`secondary` default) with automatic 1/2/3/4/5+ tiling, `restore_focus=true`, `trustedWorkspaces` pre-seeding, and live `/effort` or in-place project switching.
- `agy_cli_prompt_terminal`: Atomically sends prompts, slash commands (`/effort`, `/model`, `/plan`, `/boost`, `/goal`, `/swarm`, `/add-dir`, `/compact`, `/clear`, `/diff`), or hotkeys (`["shift","tab"]`, `["ctrl","c"]`, `["y"]`) to a verified live CLI window.
- `agy_cli_info`: Returns `agy --version`, `agy models`, `agy agents`, recent conversations, display screens, active profile/pool state, tracked session log tails, and the Antigravity CLI flag/command reference.
- `agy_cli_pool`: Coordinates 1..N profiles — `status` (leases, RAM state, `auth_email`, duplicate-email warnings, quota log checks), `failover` (closes exhausted window at 0 RAM and launches next free lane/reserve slot), `close`, `shutdown_others`, `mark_exhausted`, `mark_available`, and `reset_all`.
- `agy_cli_access_control`: Caller identity check (`who_am_i`) plus Main Admin controls (`status`, `assign_folders`, `set_client`, `remove_client`, `set_mode`, `logs`).

### Async Headless Agent Jobs (4)
- `start_agent_task` *(Main Admin only; blocked when `AGY_STRICT_VISIBLE_MODE=true`)*, `get_task_status`, `list_tasks`, `cancel_task`.

### Project Workspaces (2)
- `list_projects`, `create_project`.

### Git & Worktrees (6)
- `git_status`, `git_diff`, `git_checkout`, `create_worktree`, `list_worktrees`, `remove_worktree`.

### Antigravity Settings & Customizations (17)
- **Settings (2)**: `get_settings`, `update_model_or_mode`
- **MCP Servers (3)**: `list_mcp_servers`, `add_mcp_server`, `remove_mcp_server`
- **Lifecycle Hooks (3)**: `list_hooks`, `add_hook`, `remove_hook`
- **Skills (3)**: `list_skills`, `add_or_update_skill`, `remove_skill`
- **Custom Agents (3)**: `list_custom_agents`, `add_or_update_custom_agent`, `remove_custom_agent`
- **Rules (3)**: `list_rules`, `add_or_update_rule`, `remove_rule`

### Windows & Antigravity GUI Automation + CDP (13)
Launch Antigravity with `.\launch-antigravity-cdp.ps1 -Restart` (or Chromium/VS Code with `win_app_launch(..., enable_cdp=true)`) for `<10ms` DOM automation across `AGY_CDP_PORTS` (`9222,9223,9224`):
- `agy_gui_list_windows`, `agy_gui_focus_window`, `agy_gui_screenshot`, `agy_gui_inspect_ui`, `agy_gui_ui_action`, `agy_gui_mouse`, `agy_gui_keyboard`, `agy_gui_send_prompt`, `agy_gui_wait_and_capture`, `agy_gui_find_and_act`, `agy_gui_open_and_prompt`, `agy_gui_batch`, `agy_gui_cdp`.

### Windows OS, Filesystem, Process Lifecycle & Safety (12)
- `win_app_launch`, `win_window_manage`, `win_shell_exec`, `win_process_list`, `win_process_kill`, `win_fs_list`, `win_fs_read`, `win_fs_write`, `win_fs_manage`, `win_clipboard`, `win_system_info`, `win_safety_control`.

---

## Development, Typechecking & Tests

```powershell
npm ci
npm run build
npx tsc --noEmit --noUnusedLocals --noUnusedParameters
npm test
```

## License

[MIT](LICENSE) — Copyright (c) 2026 Abhishek Godara.
