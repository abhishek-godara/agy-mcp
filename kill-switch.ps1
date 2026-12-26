[CmdletBinding()]
param(
    [switch]$Pause,
    [switch]$Resume,
    [switch]$Toggle,
    [switch]$Status,
    [switch]$Tray,
    [string]$Reason = 'Paused by local Windows kill switch',
    [switch]$Help
)

$ErrorActionPreference = 'Stop'

if ($Help) {
    Write-Host @"
AGY Windows Control Kill Switch

Usage:
  .\kill-switch.ps1 -Pause [-Reason "..."]   Pause all remote GUI, CDP, shell, and file mutations immediately
  .\kill-switch.ps1 -Resume                  Resume automation after a local pause
  .\kill-switch.ps1 -Toggle                  Toggle paused/active state
  .\kill-switch.ps1 -Status                  Show current kill-switch state
  .\kill-switch.ps1 -Tray                    Start system tray icon + global hotkey (Ctrl+Alt+K) to pause/resume anytime
"@
    exit 0
}

$ScriptDir = if ($PSScriptRoot) { $PSScriptRoot } else { Split-Path -Parent $MyInvocation.MyCommand.Path }
$dataDir = Join-Path $ScriptDir 'data'
$envPath = Join-Path $ScriptDir '.env'

if (Test-Path -LiteralPath $envPath) {
    foreach ($rawLine in (Get-Content -LiteralPath $envPath -Encoding UTF8)) {
        $line = $rawLine.Trim()
        if ($line -match '^\s*DATA_DIR\s*=\s*(.+)$') {
            $rel = $Matches[1].Trim().Trim('"').Trim("'")
            if (-not [string]::IsNullOrWhiteSpace($rel)) {
                $dataDir = if ([System.IO.Path]::IsPathRooted($rel)) { $rel } else { Join-Path $ScriptDir $rel }
            }
            break
        }
    }
}

$statePath = Join-Path $dataDir 'kill-switch.json'
$sentinelPath = Join-Path $dataDir 'PAUSE_CONTROL'

function Get-KillState {
    $sentinel = Test-Path -LiteralPath $sentinelPath
    $jsonPaused = $false
    $curReason = ''
    $updatedAt = ''
    if (Test-Path -LiteralPath $statePath) {
        try {
            $parsed = Get-Content -LiteralPath $statePath -Raw -Encoding UTF8 | ConvertFrom-Json
            $jsonPaused = [bool]$parsed.paused
            $curReason = [string]$parsed.reason
            $updatedAt = [string]$parsed.updatedAt
        }
        catch {
            $jsonPaused = $true
            $curReason = 'Unreadable kill-switch state'
        }
    }
    return [pscustomobject]@{
        Paused = ($sentinel -or $jsonPaused)
        Reason = if ($sentinel -and -not $jsonPaused) { 'Paused via PAUSE_CONTROL sentinel' } else { $curReason }
        UpdatedAt = $updatedAt
        StatePath = $statePath
        SentinelPath = $sentinelPath
    }
}

function Set-KillState {
    [CmdletBinding(SupportsShouldProcess = $true)]
    param([bool]$Paused, [string]$Why)
    $action = if ($Paused) { 'Pause kill switch' } else { 'Resume kill switch' }
    if (-not $PSCmdlet.ShouldProcess($statePath, $action)) {
        return
    }
    if (-not (Test-Path -LiteralPath $dataDir)) {
        New-Item -ItemType Directory -Path $dataDir -Force | Out-Null
    }
    $now = (Get-Date).ToUniversalTime().ToString('o')
    $obj = @{
        paused = $Paused
        reason = $Why
        updatedAt = $now
        updatedBy = 'local-kill-switch.ps1'
    }
    $utf8 = New-Object System.Text.UTF8Encoding($false)
    [System.IO.File]::WriteAllText($statePath, (($obj | ConvertTo-Json -Depth 3) + [Environment]::NewLine), $utf8)
    if ($Paused) {
        [System.IO.File]::WriteAllText($sentinelPath, "Paused at ${now}: ${Why}`n", $utf8)
        Write-Host "[PAUSED] Remote Windows automation is halted ($Why)." -ForegroundColor Red
    }
    else {
        if (Test-Path -LiteralPath $sentinelPath) {
            Remove-Item -LiteralPath $sentinelPath -Force -ErrorAction SilentlyContinue
        }
        Write-Host '[ACTIVE] Remote Windows automation resumed.' -ForegroundColor Green
    }
}

if ($Tray) {
    Add-Type -AssemblyName System.Windows.Forms
    Add-Type -AssemblyName System.Drawing
    Add-Type @"
using System;
using System.Runtime.InteropServices;
using System.Windows.Forms;
public class KillSwitchHotkeyWindow : NativeWindow {
    public const int WM_HOTKEY = 0x0312;
    public event EventHandler HotkeyPressed;
    [DllImport("user32.dll")] public static extern bool RegisterHotKey(IntPtr hWnd, int id, uint fsModifiers, uint vk);
    [DllImport("user32.dll")] public static extern bool UnregisterHotKey(IntPtr hWnd, int id);
    public KillSwitchHotkeyWindow() { CreateHandle(new CreateParams()); }
    protected override void WndProc(ref Message m) {
        if (m.Msg == WM_HOTKEY && HotkeyPressed != null) { HotkeyPressed(this, EventArgs.Empty); }
        base.WndProc(ref m);
    }
}
"@

    $trayIcon = New-Object System.Windows.Forms.NotifyIcon
    $menu = New-Object System.Windows.Forms.ContextMenuStrip
    $toggleItem = $menu.Items.Add('Toggle Pause / Resume (Ctrl+Alt+K)')
    $exitItem = $menu.Items.Add('Exit Kill Switch Tray')
    $trayIcon.ContextMenuStrip = $menu
    $trayIcon.Visible = $true

    $refreshUi = {
        $st = Get-KillState
        if ($st.Paused) {
            $trayIcon.Icon = [System.Drawing.SystemIcons]::Error
            $trayIcon.Text = 'AGY Control: PAUSED (Ctrl+Alt+K to resume)'
        }
        else {
            $trayIcon.Icon = [System.Drawing.SystemIcons]::Shield
            $trayIcon.Text = 'AGY Control: ACTIVE (Ctrl+Alt+K to pause)'
        }
    }

    $doToggle = {
        $st = Get-KillState
        if ($st.Paused) {
            Set-KillState -Paused $false -Why 'Resumed via tray kill switch'
            $trayIcon.ShowBalloonTip(2000, 'AGY Windows Control', 'Automation RESUMED', [System.Windows.Forms.ToolTipIcon]::Info)
        }
        else {
            Set-KillState -Paused $true -Why 'Paused via tray kill switch (Ctrl+Alt+K)'
            $trayIcon.ShowBalloonTip(2000, 'AGY Windows Control', 'Automation PAUSED immediately', [System.Windows.Forms.ToolTipIcon]::Warning)
        }
        & $refreshUi
    }

    $hotkeyWin = New-Object KillSwitchHotkeyWindow
    # MOD_CONTROL (2) | MOD_ALT (1) = 3; VK_K = 0x4B
    $hotkeyRegistered = [KillSwitchHotkeyWindow]::RegisterHotKey($hotkeyWin.Handle, 1, 3, 0x4B)
    $hotkeyWin.add_HotkeyPressed($doToggle)
    $toggleItem.add_Click($doToggle)
    $trayIcon.add_DoubleClick($doToggle)
    $exitItem.add_Click({ [System.Windows.Forms.Application]::Exit() })

    & $refreshUi
    if ($hotkeyRegistered) {
        Write-Host '[tray] Kill switch running in notification area. Global hotkey: Ctrl+Alt+K' -ForegroundColor Cyan
    }
    else {
        Write-Host '[tray] Kill switch tray running (global hotkey Ctrl+Alt+K unavailable; use tray icon).' -ForegroundColor Yellow
    }

    try {
        [System.Windows.Forms.Application]::Run()
    }
    finally {
        [KillSwitchHotkeyWindow]::UnregisterHotKey($hotkeyWin.Handle, 1) | Out-Null
        $trayIcon.Visible = $false
        $trayIcon.Dispose()
        $hotkeyWin.DestroyHandle()
    }
    exit 0
}

if ($Pause) {
    Set-KillState -Paused $true -Why $Reason
    exit 0
}
if ($Resume) {
    Set-KillState -Paused $false -Why 'Resumed by local kill-switch.ps1'
    exit 0
}
if ($Toggle -or (-not $Status)) {
    if ($Toggle) {
        $st = Get-KillState
        Set-KillState -Paused (-not $st.Paused) -Why $(if ($st.Paused) { 'Toggled active by user' } else { $Reason })
        exit 0
    }
}

$cur = Get-KillState
$cur | ConvertTo-Json -Depth 3
