import type { PendingConsentSession } from './types.js';

export interface ConsentErrorPageOptions {
  recoverySteps?: string[];
  retryAfterSeconds?: number;
  errorCode?: string;
}

const SCOPE_DESCRIPTIONS: Readonly<Record<string, string>> = {
  'mcp:tools': 'Run Antigravity MCP tools on your local workspace',
};

export function escapeHtml(value: string): string {
  return value
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

export function formatDuration(totalSeconds: number): string {
  const safeSeconds = Math.max(1, Math.ceil(totalSeconds));
  if (safeSeconds < 60) {
    return safeSeconds === 1 ? '1 second' : `${safeSeconds} seconds`;
  }
  const minutes = Math.ceil(safeSeconds / 60);
  return minutes === 1 ? '1 minute' : `${minutes} minutes`;
}

function formatUtcTime(timestampMs: number): string {
  const date = new Date(timestampMs);
  const hours = String(date.getUTCHours()).padStart(2, '0');
  const minutes = String(date.getUTCMinutes()).padStart(2, '0');
  return `${hours}:${minutes} UTC`;
}

function formatExpiryNotice(expiresAt: number, nowMs = Date.now()): string {
  const remainingMs = expiresAt - nowMs;
  const utcTime = formatUtcTime(expiresAt);
  if (remainingMs <= 0) {
    return `This request has expired (at ${utcTime}).`;
  }
  const remainingText = formatDuration(remainingMs / 1000);
  return `This request expires in ${remainingText} (at ${utcTime}).`;
}

function describeScope(scope: string): string {
  return SCOPE_DESCRIPTIONS[scope] ?? 'Grant the requested MCP server permission';
}

function getSharedPageStyles(): string {
  return `
    :root {
      color-scheme: light dark;
      --bg: #0b1326;
      --card: #131b2e;
      --panel: #0e1628;
      --panel-hover: #111b31;
      --notice-bg: rgba(15, 23, 42, 0.72);
      --input-bg: #0b1326;
      --badge-bg: rgba(30, 41, 59, 0.9);
      --text: #f1f5f9;
      --text-strong: #f8fafc;
      --text-secondary: #cbd5e1;
      --muted: #94a3b8;
      --muted-subtle: #64748b;
      --border: rgba(148, 163, 184, 0.16);
      --border-strong: rgba(148, 163, 184, 0.26);
      --divider: rgba(148, 163, 184, 0.12);
      --accent: #38bdf8;
      --accent-hover: #7dd3fc;
      --accent-text: #020617;
      --accent-ring: rgba(56, 189, 248, 0.35);
      --danger: #f87171;
      --danger-border: rgba(248, 113, 113, 0.35);
      --danger-bg: rgba(248, 113, 113, 0.12);
      --warning: #fbbf24;
      --warning-border: rgba(251, 191, 36, 0.32);
      --warning-bg: rgba(251, 191, 36, 0.1);
      --shadow: 0 24px 64px -12px rgba(2, 6, 23, 0.75);
      --btn-deny-hover: rgba(30, 41, 59, 0.65);
    }
    @media (prefers-color-scheme: light) {
      :root {
        --bg: #f1f5f9;
        --card: #ffffff;
        --panel: #f8fafc;
        --panel-hover: #f1f5f9;
        --notice-bg: #f0f9ff;
        --input-bg: #ffffff;
        --badge-bg: #e2e8f0;
        --text: #0f172a;
        --text-strong: #020617;
        --text-secondary: #334155;
        --muted: #475569;
        --muted-subtle: #64748b;
        --border: #cbd5e1;
        --border-strong: #94a3b8;
        --divider: #e2e8f0;
        --accent: #0284c7;
        --accent-hover: #0369a1;
        --accent-text: #ffffff;
        --accent-ring: rgba(2, 132, 199, 0.25);
        --danger: #b91c1c;
        --danger-border: #fca5a5;
        --danger-bg: #fef2f2;
        --warning: #92400e;
        --warning-border: #fcd34d;
        --warning-bg: #fffbeb;
        --shadow: 0 18px 44px -14px rgba(15, 23, 42, 0.16);
        --btn-deny-hover: #f1f5f9;
      }
    }
    * { box-sizing: border-box; }
    body {
      margin: 0;
      min-height: 100vh;
      font-family: -apple-system, BlinkMacSystemFont, 'Inter', 'Segoe UI', Roboto, sans-serif;
      background: var(--bg);
      color: var(--text);
      display: flex;
      align-items: center;
      justify-content: center;
      padding: 1.5rem;
      -webkit-font-smoothing: antialiased;
    }
    .card {
      width: 100%;
      max-width: 520px;
      background: var(--card);
      border: 1px solid var(--border);
      border-radius: 12px;
      padding: 1.75rem;
      box-shadow: var(--shadow);
    }
    .card-header { margin-bottom: 1.25rem; }
    h1 {
      margin: 0;
      font-size: 1.25rem;
      font-weight: 600;
      letter-spacing: -0.02em;
      color: var(--text-strong);
      line-height: 1.35;
    }
    .subtitle {
      margin: 0.4rem 0 0;
      color: var(--muted);
      font-size: 0.875rem;
      line-height: 1.55;
    }
    .subtitle strong {
      color: var(--text-strong);
      font-weight: 600;
    }
    .mono {
      font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
    }
    .notice-bar {
      display: flex;
      align-items: center;
      gap: 0.625rem;
      border-radius: 8px;
      background: var(--notice-bg);
      border: 1px solid var(--border);
      padding: 0.625rem 0.875rem;
      margin-bottom: 1.25rem;
      font-size: 0.8125rem;
      color: var(--text-secondary);
      line-height: 1.45;
    }
    .notice-bar.warning {
      background: var(--warning-bg);
      border-color: var(--warning-border);
      color: var(--warning);
    }
    .notice-icon {
      width: 16px;
      height: 16px;
      color: var(--accent);
      flex-shrink: 0;
    }
    .notice-bar.warning .notice-icon {
      color: var(--warning);
    }
    .error-banner {
      background: var(--danger-bg);
      color: var(--danger);
      border: 1px solid var(--danger-border);
      border-radius: 8px;
      padding: 0.75rem 0.9rem;
      margin-bottom: 1.25rem;
      font-size: 0.85rem;
      font-weight: 500;
      line-height: 1.45;
    }
    .panel {
      border: 1px solid var(--border);
      border-radius: 8px;
      background: var(--panel);
      padding: 1rem;
      margin-bottom: 1.25rem;
    }
    .panel-title {
      margin: 0 0 0.75rem;
      font-size: 0.75rem;
      font-weight: 600;
      text-transform: uppercase;
      letter-spacing: 0.04em;
      color: var(--muted);
    }
    code {
      font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
      font-size: 0.8125rem;
      word-break: break-all;
    }
  `;
}

export function renderConsentPage(params: {
  session: PendingConsentSession;
  errorMessage?: string;
}): string {
  const { session, errorMessage } = params;
  const expiryNotice = formatExpiryNotice(session.expiresAt);

  const scopeRows =
    session.scopes.length > 0
      ? session.scopes
          .map(
            (scope) => `<div class="scope-item">
          <div class="scope-desc">
            <svg class="check-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
              <polyline points="20 6 9 17 4 12"></polyline>
            </svg>
            <span>${escapeHtml(describeScope(scope))}</span>
          </div>
          <code class="scope-badge">${escapeHtml(scope)}</code>
        </div>`
          )
          .join('\n')
      : `<div class="scope-item">
          <div class="scope-desc">
            <svg class="check-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
              <polyline points="20 6 9 17 4 12"></polyline>
            </svg>
            <span>Run Antigravity MCP tools with default server permissions</span>
          </div>
          <code class="scope-badge">default</code>
        </div>`;

  const errorBanner = errorMessage
    ? `<div class="error-banner" role="alert">${escapeHtml(errorMessage)}</div>`
    : '';

  const resourceRow = session.resource
    ? `<div class="meta-row">
          <span class="meta-key">Target Resource:</span>
          <code class="meta-value">${escapeHtml(session.resource)}</code>
        </div>`
    : '';

  const hiddenState =
    session.state !== undefined
      ? `<input type="hidden" name="state" value="${escapeHtml(session.state)}" />`
      : '';
  const hiddenScope =
    session.scopes.length > 0
      ? `<input type="hidden" name="scope" value="${escapeHtml(session.scopes.join(' '))}" />`
      : '';
  const hiddenResource =
    session.resource !== undefined
      ? `<input type="hidden" name="resource" value="${escapeHtml(session.resource)}" />`
      : '';

  return `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>Authorize MCP Access — AGY MCP</title>
  <style>${getSharedPageStyles()}
    .scope-list {
      display: grid;
      gap: 0.65rem;
      padding-bottom: 0.875rem;
      border-bottom: 1px solid var(--divider);
    }
    .scope-item {
      display: flex;
      align-items: flex-start;
      justify-content: space-between;
      gap: 0.75rem;
    }
    .scope-desc {
      display: flex;
      align-items: flex-start;
      gap: 0.625rem;
      font-size: 0.84375rem;
      color: var(--text);
      line-height: 1.4;
    }
    .check-icon {
      width: 16px;
      height: 16px;
      color: var(--accent);
      margin-top: 0.125rem;
      flex-shrink: 0;
    }
    .scope-badge {
      flex-shrink: 0;
      display: inline-flex;
      align-items: center;
      border-radius: 6px;
      background: var(--badge-bg);
      border: 1px solid var(--border);
      padding: 0.15rem 0.5rem;
      font-size: 0.72rem;
      color: var(--text-secondary);
    }
    .meta-list {
      padding-top: 0.75rem;
      display: grid;
      gap: 0.4rem;
      font-size: 0.75rem;
    }
    .meta-row {
      display: flex;
      align-items: baseline;
      justify-content: space-between;
      gap: 1rem;
    }
    .meta-key {
      color: var(--muted-subtle);
      flex-shrink: 0;
    }
    .meta-value {
      color: var(--text-secondary);
      text-align: right;
      font-size: 0.75rem;
    }
    .field {
      display: grid;
      gap: 0.45rem;
      margin-bottom: 1.25rem;
    }
    .field:last-child {
      margin-bottom: 0;
    }
    .field label {
      font-size: 0.8125rem;
      font-weight: 500;
      color: var(--text);
    }
    .field input,
    .field select {
      width: 100%;
      padding: 0.625rem 0.875rem;
      border-radius: 8px;
      border: 1px solid var(--border-strong);
      background: var(--input-bg);
      color: var(--text);
      font-size: 0.84375rem;
      font-family: inherit;
      transition: border-color 0.15s ease, box-shadow 0.15s ease;
    }
    .field select option {
      background: var(--input-bg);
      color: var(--text);
    }
    .field input::placeholder {
      color: var(--muted-subtle);
    }
    .field input:focus,
    .field select:focus {
      outline: none;
      border-color: var(--accent);
      box-shadow: 0 0 0 2px var(--accent-ring);
    }
    .field-hint {
      margin: 0;
      font-size: 0.75rem;
      color: var(--muted);
      line-height: 1.5;
    }
    .field-hint code {
      font-size: 0.75rem;
      color: var(--text-secondary);
    }
    .disclosure {
      margin-bottom: 1.5rem;
      border-radius: 8px;
      background: var(--panel);
      border: 1px solid var(--border);
      overflow: hidden;
    }
    .disclosure-summary {
      list-style: none;
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 0.75rem;
      padding: 0.75rem 0.875rem;
      cursor: pointer;
      user-select: none;
      transition: background-color 0.15s ease;
    }
    .disclosure-summary::-webkit-details-marker {
      display: none;
    }
    .disclosure-summary:hover {
      background: var(--panel-hover);
    }
    .disclosure-title {
      font-size: 0.8125rem;
      font-weight: 500;
      color: var(--text);
    }
    .disclosure-subtitle {
      margin-top: 0.2rem;
      font-size: 0.75rem;
      color: var(--muted);
      line-height: 1.4;
    }
    .disclosure-chevron {
      width: 16px;
      height: 16px;
      color: var(--muted);
      flex-shrink: 0;
      transition: transform 0.15s ease, color 0.15s ease;
    }
    .disclosure[open] .disclosure-chevron {
      transform: rotate(90deg);
      color: var(--text);
    }
    .disclosure-body {
      padding: 1rem 0.875rem;
      border-top: 1px solid var(--divider);
      display: grid;
      gap: 1rem;
    }
    .disclosure-body .field {
      margin-bottom: 0;
    }
    .actions {
      display: grid;
      grid-template-columns: 1fr 1fr;
      gap: 0.75rem;
    }
    button {
      width: 100%;
      padding: 0.65rem 1rem;
      border-radius: 8px;
      font-size: 0.84375rem;
      font-weight: 600;
      font-family: inherit;
      cursor: pointer;
      transition: background-color 0.15s ease, border-color 0.15s ease;
    }
    .btn-deny {
      background: transparent;
      color: var(--text);
      border: 1px solid var(--border-strong);
      font-weight: 500;
    }
    .btn-deny:hover {
      background: var(--btn-deny-hover);
    }
    .btn-approve {
      background: var(--accent);
      color: var(--accent-text);
      border: 1px solid var(--accent);
    }
    .btn-approve:hover {
      background: var(--accent-hover);
      border-color: var(--accent-hover);
    }
  </style>
</head>
<body>
  <main class="card">
    <header class="card-header">
      <h1>Authorize MCP Access</h1>
      <p class="subtitle">
        <strong>${escapeHtml(session.clientName)}</strong> wants to connect to your local Antigravity MCP server.
      </p>
    </header>
    <div class="notice-bar" role="status">
      <svg class="notice-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
        <circle cx="12" cy="12" r="9"></circle>
        <polyline points="12 7 12 12 15.5 14"></polyline>
      </svg>
      <span>${escapeHtml(expiryNotice)}</span>
    </div>
    ${errorBanner}
    <section class="panel" aria-labelledby="permissions-heading">
      <h2 id="permissions-heading" class="panel-title">Requested permissions</h2>
      <div class="scope-list">
        ${scopeRows}
      </div>
      <div class="meta-list mono">
        <div class="meta-row">
          <span class="meta-key">Client ID:</span>
          <code class="meta-value">${escapeHtml(session.clientId)}</code>
        </div>
        <div class="meta-row">
          <span class="meta-key">Redirect URI:</span>
          <code class="meta-value">${escapeHtml(session.redirectUri)}</code>
        </div>
        ${resourceRow}
      </div>
    </section>
    <form method="POST" action="/oauth/authorize">
      <input type="hidden" name="csrf_token" value="${escapeHtml(session.csrfToken)}" />
      <input type="hidden" name="client_id" value="${escapeHtml(session.clientId)}" />
      <input type="hidden" name="redirect_uri" value="${escapeHtml(session.redirectUri)}" />
      <input type="hidden" name="code_challenge" value="${escapeHtml(session.codeChallenge)}" />
      ${hiddenState}
      ${hiddenScope}
      ${hiddenResource}
      <div class="field">
        <label for="approval_secret">Owner Approval Passphrase</label>
        <input
          id="approval_secret"
          name="approval_secret"
          type="password"
          required
          autocomplete="current-password"
          placeholder="Enter your server approval passphrase"
          autofocus
        />
        <p class="field-hint">
          Found in your server <code>.env</code> file or <code>data/oauth-approval-secret.txt</code>.
        </p>
      </div>
      <details class="disclosure">
        <summary class="disclosure-summary">
          <div>
            <div class="disclosure-title">Advanced access policy (optional)</div>
            <div class="disclosure-subtitle">Set client label, restricted project folders, or CLI accounts.</div>
          </div>
          <svg class="disclosure-chevron" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
            <polyline points="9 18 15 12 9 6"></polyline>
          </svg>
        </summary>
        <div class="disclosure-body">
          <div class="field">
            <label for="client_label">Client Label (optional)</label>
            <input
              id="client_label"
              name="client_label"
              type="text"
              maxlength="80"
              placeholder="e.g. Main Admin, Account-2, ProjectA"
            />
          </div>
          <div class="field">
            <label for="access_role">Folder Access Policy</label>
            <select id="access_role" name="access_role">
              <option value="">Use server default (assign later from Main Admin)</option>
              <option value="admin">Main Admin (full access across workspace and OS controls)</option>
              <option value="restricted">Restricted (only assigned project folders and Antigravity CLI)</option>
            </select>
          </div>
          <div class="field">
            <label for="allowed_folders">Allowed Project Folders (for Restricted access; separate with ; or ,)</label>
            <input
              id="allowed_folders"
              name="allowed_folders"
              type="text"
              maxlength="1000"
              placeholder="e.g. D:\\ProjectA; D:\\ProjectB"
            />
          </div>
          <div class="field">
            <label for="assigned_account">Preferred CLI Account (optional)</label>
            <input
              id="assigned_account"
              name="assigned_account"
              type="text"
              maxlength="48"
              placeholder="e.g. auto, primary, or agy2"
            />
          </div>
          <div class="field">
            <label for="allowed_accounts">Allowed CLI Accounts (optional; comma-separated)</label>
            <input
              id="allowed_accounts"
              name="allowed_accounts"
              type="text"
              maxlength="400"
              placeholder="Leave blank to allow all configured CLI accounts"
            />
          </div>
        </div>
      </details>
      <div class="actions">
        <button class="btn-deny" type="submit" name="decision" value="deny" formnovalidate>Deny</button>
        <button class="btn-approve" type="submit" name="decision" value="approve">Approve Access</button>
      </div>
    </form>
  </main>
</body>
</html>`;
}

export function renderConsentErrorPage(
  title: string,
  message: string,
  options?: ConsentErrorPageOptions
): string {
  const retryAfterSeconds =
    options?.retryAfterSeconds !== undefined && options.retryAfterSeconds > 0
      ? Math.ceil(options.retryAfterSeconds)
      : undefined;

  const waitNotice =
    retryAfterSeconds !== undefined
      ? `<div class="notice-bar warning" role="status">
      <svg class="notice-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
        <circle cx="12" cy="12" r="9"></circle>
        <polyline points="12 7 12 12 15.5 14"></polyline>
      </svg>
      <span>Please wait ${escapeHtml(formatDuration(retryAfterSeconds))} before trying again.</span>
    </div>`
      : '';

  const steps =
    options?.recoverySteps && options.recoverySteps.length > 0
      ? options.recoverySteps
      : ['Return to your MCP client and restart the OAuth authorization flow.'];

  const stepItems = steps
    .map((step) => `<li>${escapeHtml(step)}</li>`)
    .join('\n');

  const errorCodeFooter = options?.errorCode
    ? `<div class="error-meta">Error code: <code>${escapeHtml(options.errorCode)}</code></div>`
    : '';

  return `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>${escapeHtml(title)} — AGY MCP</title>
  <style>${getSharedPageStyles()}
    .error-header {
      display: flex;
      align-items: flex-start;
      gap: 0.75rem;
      margin-bottom: 1.25rem;
    }
    .error-icon-wrap {
      width: 36px;
      height: 36px;
      border-radius: 10px;
      background: var(--danger-bg);
      border: 1px solid var(--danger-border);
      color: var(--danger);
      display: flex;
      align-items: center;
      justify-content: center;
      flex-shrink: 0;
    }
    .error-icon {
      width: 18px;
      height: 18px;
    }
    .recovery-steps {
      margin: 0;
      padding-left: 1.2rem;
      display: grid;
      gap: 0.55rem;
      font-size: 0.84375rem;
      color: var(--text-secondary);
      line-height: 1.5;
    }
    .recovery-steps li::marker {
      color: var(--accent);
      font-weight: 600;
    }
    .error-meta {
      margin-top: 0.25rem;
      font-size: 0.75rem;
      color: var(--muted-subtle);
    }
    .error-meta code {
      font-size: 0.75rem;
      color: var(--muted);
    }
  </style>
</head>
<body>
  <main class="card" role="alert">
    <header class="error-header">
      <div class="error-icon-wrap" aria-hidden="true">
        <svg class="error-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
          <circle cx="12" cy="12" r="10"></circle>
          <line x1="12" y1="8" x2="12" y2="12"></line>
          <line x1="12" y1="16" x2="12.01" y2="16"></line>
        </svg>
      </div>
      <div>
        <h1>${escapeHtml(title)}</h1>
        <p class="subtitle">${escapeHtml(message)}</p>
      </div>
    </header>
    ${waitNotice}
    <section class="panel" aria-labelledby="recovery-heading">
      <h2 id="recovery-heading" class="panel-title">How to recover</h2>
      <ol class="recovery-steps">
        ${stepItems}
      </ol>
    </section>
    ${errorCodeFooter}
  </main>
</body>
</html>`;
}
