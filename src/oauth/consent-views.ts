import type { PendingConsentSession } from './types.js';

export function escapeHtml(value: string): string {
  return value
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

export interface ConsentFormValues {
  clientLabel?: string;
  accessRole?: 'admin' | 'restricted' | '';
  allowedFolders?: string;
  assignedAccount?: string;
  allowedAccounts?: string;
}

export function renderConsentPage(params: {
  session: PendingConsentSession;
  errorMessage?: string;
  formValues?: ConsentFormValues;
  remainingAttempts?: number;
  maxAttempts?: number;
}): string {
  const { session, errorMessage, formValues, remainingAttempts, maxAttempts = 5 } = params;
  const selectedRole: 'admin' | 'restricted' | '' =
    formValues?.accessRole === 'admin' || formValues?.accessRole === 'restricted'
      ? formValues.accessRole
      : '';
  const clientLabelValue = escapeHtml(formValues?.clientLabel ?? '');
  const allowedFoldersValue = escapeHtml(formValues?.allowedFolders ?? '');
  const assignedAccountValue = escapeHtml(formValues?.assignedAccount ?? '');
  const allowedAccountsValue = escapeHtml(formValues?.allowedAccounts ?? '');

  const scopeItems =
    session.scopes.length > 0
      ? session.scopes
          .map((scope) => `<span class="scope-pill">${escapeHtml(scope)}</span>`)
          .join(' ')
      : '<span class="scope-pill scope-default">default access</span>';

  const attemptsSuffix =
    remainingAttempts !== undefined
      ? ` (${remainingAttempts} ${remainingAttempts === 1 ? 'attempt' : 'attempts'} remaining out of ${maxAttempts}.)`
      : '';
  const errorBanner = errorMessage
    ? `<div class="error-banner" role="alert">${escapeHtml(errorMessage)}${escapeHtml(attemptsSuffix)}</div>`
    : '';

  const resourceRow = session.resource
    ? `<div class="detail-row"><span class="label">Target Resource</span><code>${escapeHtml(
        session.resource
      )}</code></div>`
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
  <title>Authorize Application — AGY MCP</title>
  <style>
    :root {
      color-scheme: light dark;
      --bg: #0f172a;
      --card: #1e293b;
      --text: #f8fafc;
      --muted: #94a3b8;
      --border: #334155;
      --accent: #38bdf8;
      --accent-hover: #0ea5e9;
      --danger: #f87171;
      --danger-bg: rgba(248, 113, 113, 0.14);
    }
    @media (prefers-color-scheme: light) {
      :root {
        --bg: #f1f5f9;
        --card: #ffffff;
        --text: #0f172a;
        --muted: #475569;
        --border: #cbd5e1;
        --accent: #0284c7;
        --accent-hover: #0369a1;
        --danger: #b91c1c;
        --danger-bg: #fee2e2;
      }
    }
    * { box-sizing: border-box; }
    body {
      margin: 0;
      min-height: 100vh;
      font-family: system-ui, -apple-system, Segoe UI, Roboto, sans-serif;
      background: var(--bg);
      color: var(--text);
      display: flex;
      align-items: center;
      justify-content: center;
      padding: 1.5rem;
    }
    .card {
      width: 100%;
      max-width: 520px;
      background: var(--card);
      border: 1px solid var(--border);
      border-radius: 12px;
      padding: 1.75rem;
      box-shadow: 0 10px 30px rgba(0, 0, 0, 0.2);
    }
    h1 { margin: 0 0 0.5rem; font-size: 1.35rem; }
    .subtitle { margin: 0 0 1.25rem; color: var(--muted); font-size: 0.95rem; line-height: 1.45; }
    .error-banner {
      background: var(--danger-bg);
      color: var(--danger);
      border: 1px solid var(--danger);
      border-radius: 8px;
      padding: 0.75rem 0.9rem;
      margin-bottom: 1rem;
      font-size: 0.9rem;
      font-weight: 500;
    }
    .details {
      border: 1px solid var(--border);
      border-radius: 8px;
      padding: 0.9rem 1rem;
      margin-bottom: 1.25rem;
      display: grid;
      gap: 0.75rem;
    }
    .detail-row { display: grid; gap: 0.25rem; }
    .label { font-size: 0.78rem; text-transform: uppercase; letter-spacing: 0.04em; color: var(--muted); }
    code {
      font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
      font-size: 0.85rem;
      word-break: break-all;
    }
    .scopes { display: flex; flex-wrap: wrap; gap: 0.4rem; }
    .scope-pill {
      display: inline-block;
      padding: 0.2rem 0.55rem;
      border-radius: 999px;
      font-size: 0.82rem;
      border: 1px solid var(--border);
    }
    .field { display: grid; gap: 0.45rem; margin-bottom: 1.25rem; }
    .field label { font-size: 0.9rem; font-weight: 600; }
    .field input {
      width: 100%;
      padding: 0.65rem 0.8rem;
      border-radius: 8px;
      border: 1px solid var(--border);
      background: transparent;
      color: var(--text);
      font-size: 0.95rem;
    }
    .actions { display: flex; gap: 0.75rem; }
    button {
      flex: 1;
      padding: 0.7rem 1rem;
      border-radius: 8px;
      font-size: 0.95rem;
      font-weight: 600;
      cursor: pointer;
      border: 1px solid var(--border);
    }
    .btn-approve {
      background: var(--accent);
      color: #ffffff;
      border-color: var(--accent);
    }
    .btn-approve:hover { background: var(--accent-hover); }
    .btn-deny { background: transparent; color: var(--text); }
  </style>
</head>
<body>
  <main class="card">
    <h1>Authorize MCP Access</h1>
    <p class="subtitle">
      <strong>${escapeHtml(session.clientName)}</strong> is requesting permission to access your local Antigravity MCP server.
    </p>
    ${errorBanner}
    <section class="details">
      <div class="detail-row">
        <span class="label">Client ID</span>
        <code>${escapeHtml(session.clientId)}</code>
      </div>
      <div class="detail-row">
        <span class="label">Redirect URI</span>
        <code>${escapeHtml(session.redirectUri)}</code>
      </div>
      ${resourceRow}
      <div class="detail-row">
        <span class="label">Requested Scopes</span>
        <div class="scopes">${scopeItems}</div>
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
          placeholder="Enter OAUTH_APPROVAL_SECRET"
          autofocus
        />
      </div>
      <div class="field">
        <label for="client_label">Client Label (optional)</label>
        <input
          id="client_label"
          name="client_label"
          type="text"
          maxlength="80"
          value="${clientLabelValue}"
          placeholder="e.g. Main Admin, Account-2, ProjectA"
        />
      </div>
      <div class="field">
        <label for="access_role">Folder Access Policy</label>
        <select
          id="access_role"
          name="access_role"
          style="width:100%;padding:0.65rem 0.8rem;border-radius:8px;border:1px solid var(--border);background:transparent;color:var(--text);font-size:0.95rem;"
        >
          <option value=""${selectedRole === '' ? ' selected' : ''}>Use server default / assign via Main Admin later</option>
          <option value="admin"${selectedRole === 'admin' ? ' selected' : ''}>Main Admin (full access across workspace and OS controls)</option>
          <option value="restricted"${selectedRole === 'restricted' ? ' selected' : ''}>Restricted (only assigned project folders + visible CLI)</option>
        </select>
      </div>
      <div class="field">
        <label for="allowed_folders">Assigned Project Folders (for Restricted role; separate with ; or ,)</label>
        <input
          id="allowed_folders"
          name="allowed_folders"
          type="text"
          maxlength="2000"
          value="${allowedFoldersValue}"
          placeholder="e.g. D:\\ProjectA; D:\\ProjectB"
        />
      </div>
      <div class="field">
        <label for="assigned_account">Preferred CLI Account Slot (optional)</label>
        <input
          id="assigned_account"
          name="assigned_account"
          type="text"
          maxlength="48"
          value="${assignedAccountValue}"
          placeholder="auto, primary, agy2..agy8"
        />
      </div>
      <div class="field">
        <label for="allowed_accounts">Allowed CLI Account Slots (optional; e.g. agy3,agy4,agy5,agy6,agy7,agy8)</label>
        <input
          id="allowed_accounts"
          name="allowed_accounts"
          type="text"
          maxlength="400"
          value="${allowedAccountsValue}"
          placeholder="Leave blank for all lane accounts, or list allowed slots"
        />
      </div>
      <div class="actions">
        <button class="btn-deny" type="submit" name="decision" value="deny" formnovalidate>Deny</button>
        <button class="btn-approve" type="submit" name="decision" value="approve">Approve</button>
      </div>
    </form>
  </main>
</body>
</html>`;
}

export function renderConsentErrorPage(title: string, message: string): string {
  return `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>${escapeHtml(title)} — AGY MCP</title>
  <style>
    body { font-family: system-ui, sans-serif; margin: 2rem auto; max-width: 520px; padding: 0 1rem; color: #0f172a; }
    .box { border: 1px solid #cbd5e1; border-radius: 10px; padding: 1.5rem; }
    h1 { margin-top: 0; font-size: 1.25rem; color: #b91c1c; }
    p { line-height: 1.5; }
  </style>
</head>
<body>
  <main class="box">
    <h1>${escapeHtml(title)}</h1>
    <p>${escapeHtml(message)}</p>
  </main>
</body>
</html>`;
}
